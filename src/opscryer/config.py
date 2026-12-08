# SPDX-License-Identifier: Apache-2.0
"""Unified hierarchical configuration subsystem for OpsCryer v2.

Supports four-tier precedence loading:
1. Explicit CLI arguments / function overrides (highest)
2. Environment variables prefixed with OPSCRYER_*
3. Configuration file (.yaml or .json, parsed via PyYAML with safe fallback)
4. Built-in defaults (lowest)
"""

from __future__ import annotations

import copy
import json
import logging
import os
from pathlib import Path
from typing import Any, Mapping

try:
    import yaml as _yaml
except ImportError:  # pragma: no cover - optional fallback in bare stdlib environments
    _yaml = None


DEFAULT_CONFIG: dict[str, Any] = {
    "server": {
        "port": 8088,
        "host": "127.0.0.1",
        "api_base_url": "",
        "read_only": True,
    },
    "logging": {
        "level": "INFO",
    },
    "network": {
        "timeout_seconds": 5.0,
        "max_retries": 3,
        "backoff_factor": 0.2,
        "ingress_host": "ops.cluster.example.org",
        "tls_enabled": True,
    },
    "organization_name": "Acme Cloud Engineering",
    "domain_suffix": "example.org",
    "default_mode": "STANDALONE_MOCK",
    "api_base_url": "",
    "port": 8088,
    "dataset_path": "",
    "read_only_public_mode": True,
    "log_level": "INFO",
    "prometheus_url": "http://127.0.0.1:9090",
    "loki_url": "http://127.0.0.1:3100",
    "timeout": 5.0,
    "webhook_url": "",
    "adapter_profile": "kubernetes_production",
    "ui_dir": "",
    "allowed_frame_ancestors": "",
    "cluster_id": "opscryer-cluster",
    "environment": "production",
}

SENSITIVE_KEY_SUBSTRINGS: tuple[str, ...] = (
    "key",
    "token",
    "secret",
    "password",
    "passwd",
    "auth",
    "credential",
)
REDACTED_PLACEHOLDER = "[REDACTED]"

_CURRENT_CONFIG: dict[str, Any] | None = None
_CURRENT_CLI_OVERRIDES: dict[str, Any] = {}


def _parse_scalar(val_str: str) -> Any:
    text = val_str.strip()
    if not text:
        return ""
    if (text.startswith('"') and text.endswith('"')) or (text.startswith("'") and text.endswith("'")):
        return text[1:-1]
    low = text.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if low in ("null", "~", "none"):
        return None
    if text.isdigit() or (text.startswith("-") and text[1:].isdigit()):
        try:
            return int(text)
        except ValueError:
            pass
    try:
        return float(text)
    except ValueError:
        return text


def _strip_comment(line: str) -> str:
    in_quote: str | None = None
    for idx, ch in enumerate(line):
        if ch in ('"', "'"):
            in_quote = ch if in_quote is None else (None if in_quote == ch else in_quote)
        elif ch == "#" and in_quote is None:
            return line[:idx].rstrip()
    return line.rstrip()


def _fallback_parse_yaml(text: str) -> dict[str, Any]:
    """Minimal pure-stdlib YAML subset parser supporting nested mappings and block/flow lists."""
    stripped = text.strip()
    if not stripped:
        return {}
    if stripped.startswith("{") and stripped.endswith("}"):
        parsed_json = json.loads(stripped)
        return parsed_json if isinstance(parsed_json, dict) else {}

    rows: list[tuple[int, str]] = []
    for raw in text.splitlines():
        cleaned = _strip_comment(raw)
        content = cleaned.strip()
        if not content or content in ("---", "..."):
            continue
        rows.append((len(cleaned) - len(cleaned.lstrip(" ")), content))

    def _split_kv(item: str) -> tuple[str, str] | None:
        in_q: str | None = None
        for idx, ch in enumerate(item):
            if ch in ('"', "'"):
                in_q = ch if in_q is None else (None if in_q == ch else in_q)
            # Only treat ':' as mapping separator when unquoted and followed by whitespace or EOL.
            elif ch == ":" and in_q is None and (idx + 1 == len(item) or item[idx + 1].isspace()):
                return item[:idx].strip().strip("\"'"), item[idx + 1 :].strip()
        return None

    def _parse_val(val_s: str) -> Any:
        val_s = val_s.strip()
        if val_s.startswith("[") and val_s.endswith("]"):
            inner = val_s[1:-1].strip()
            if not inner:
                return []
            try:
                return json.loads(val_s)
            except Exception:
                return [_parse_val(tok) for tok in inner.split(",")]
        return _parse_scalar(val_s)

    def _parse_seq(idx: int, indent: int) -> tuple[list[Any], int]:
        out: list[Any] = []
        while idx < len(rows) and rows[idx][0] == indent and (rows[idx][1] == "-" or rows[idx][1].startswith("- ")):
            rest = rows[idx][1][1:].lstrip(" ")
            idx += 1
            if not rest:
                if idx < len(rows) and rows[idx][0] > indent:
                    sub, idx = _parse_block(idx, rows[idx][0])
                    out.append(sub)
                else:
                    out.append(None)
                continue
            kv = _split_kv(rest)
            if kv is not None:
                item_d: dict[str, Any] = {kv[0]: _parse_val(kv[1]) if kv[1] else ""}
                if idx < len(rows) and rows[idx][0] > indent and not rows[idx][1].startswith("- "):
                    more, idx = _parse_map(idx, rows[idx][0])
                    item_d.update(more)
                out.append(item_d)
            else:
                out.append(_parse_val(rest))
        return out, idx

    def _parse_map(idx: int, indent: int) -> tuple[dict[str, Any], int]:
        out: dict[str, Any] = {}
        while idx < len(rows) and rows[idx][0] >= indent and not rows[idx][1].startswith("- "):
            kv = _split_kv(rows[idx][1])
            cur_indent = rows[idx][0]
            idx += 1
            if kv is None:
                continue
            key, val_s = kv
            if val_s:
                out[key] = _parse_val(val_s)
            elif idx < len(rows) and (rows[idx][0] > cur_indent or (rows[idx][0] == cur_indent and rows[idx][1].startswith("- "))):
                sub, idx = _parse_block(idx, rows[idx][0])
                out[key] = sub
            else:
                out[key] = ""
        return out, idx

    def _parse_block(idx: int, indent: int) -> tuple[Any, int]:
        if rows[idx][1] == "-" or rows[idx][1].startswith("- "):
            return _parse_seq(idx, indent)
        return _parse_map(idx, indent)

    if not rows:
        return {}
    parsed, _ = _parse_map(0, rows[0][0])
    return parsed


def parse_yaml_config(text: str) -> dict[str, Any]:
    """Parse YAML or JSON configuration text into a dictionary using PyYAML (safe_load)."""
    if not isinstance(text, str) or not text.strip():
        return {}
    if _yaml is not None:
        loaded = _yaml.safe_load(text)
        return loaded if isinstance(loaded, dict) else {}
    return _fallback_parse_yaml(text)


def parse_yaml_file(path: str | Path) -> dict[str, Any]:
    """Read and parse a YAML or JSON configuration file."""
    target = Path(path)
    if not target.is_file():
        return {}
    raw = target.read_text(encoding="utf-8")
    if not raw.strip():
        return {}
    if target.suffix.lower() == ".json":
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    return parse_yaml_config(raw)


def _deep_merge(target: dict[str, Any], source: Mapping[str, Any]) -> dict[str, Any]:
    for key, val in source.items():
        if isinstance(val, Mapping) and isinstance(target.get(key), dict):
            _deep_merge(target[key], val)
        else:
            target[key] = copy.deepcopy(val)
    return target


def _coerce_env_value(key: str, val_str: str) -> Any:
    hint = DEFAULT_CONFIG.get(key)
    if hint is None:
        for section in ("server", "logging", "network"):
            sec_dict = DEFAULT_CONFIG.get(section)
            if isinstance(sec_dict, dict) and key in sec_dict:
                hint = sec_dict[key]
                break
    if isinstance(hint, bool):
        return val_str.strip().lower() in ("true", "1", "yes", "on")
    if isinstance(hint, int):
        try:
            return int(val_str.strip())
        except ValueError:
            return val_str
    if isinstance(hint, float):
        try:
            return float(val_str.strip())
        except ValueError:
            return val_str
    return _parse_scalar(val_str)


def _load_env_config(environ: Mapping[str, str] | None = None) -> dict[str, Any]:
    env = environ if environ is not None else os.environ
    env_cfg: dict[str, Any] = {}
    for k, v in env.items():
        if not k.startswith("OPSCRYER_"):
            continue
        suffix = k[len("OPSCRYER_") :].lower()
        if "__" in suffix:
            parts = suffix.split("__")
            curr = env_cfg
            for part in parts[:-1]:
                curr = curr.setdefault(part, {})
            curr[parts[-1]] = _coerce_env_value(parts[-1], v)
        else:
            val = _coerce_env_value(suffix, v)
            env_cfg[suffix] = val
            if suffix == "port":
                env_cfg.setdefault("server", {})["port"] = val
            elif suffix == "log_level":
                env_cfg.setdefault("logging", {})["level"] = val
            elif suffix in ("timeout", "timeout_seconds"):
                env_cfg.setdefault("network", {})["timeout_seconds"] = val
            elif suffix == "max_retries":
                env_cfg.setdefault("network", {})["max_retries"] = val
    return env_cfg


def _lookup_in_dict(source: Mapping[str, Any], key: str) -> tuple[bool, Any]:
    if key in source:
        return True, source[key]
    if "." in key:
        curr: Any = source
        for part in key.split("."):
            if isinstance(curr, Mapping) and part in curr:
                curr = curr[part]
            else:
                curr = None
                break
        else:
            return True, curr
    alias_pairs = (
        ("server.port", ("port",)),
        ("logging.level", ("log_level",)),
        ("network.timeout_seconds", ("timeout_seconds", "timeout")),
        ("network.max_retries", ("max_retries",)),
    )
    for dotted, flat_names in alias_pairs:
        sec, leaf = dotted.split(".", 1)
        if key == dotted:
            for flat in flat_names:
                if flat in source:
                    return True, source[flat]
        if key in flat_names and isinstance(source.get(sec), Mapping) and leaf in source[sec]:
            return True, source[sec][leaf]
    return False, None


def _sync_aliases(target: dict[str, Any], src: Mapping[str, Any]) -> None:
    if "port" in src:
        target.setdefault("server", {})["port"] = src["port"]
    if isinstance(src.get("server"), Mapping) and "port" in src["server"]:
        target["port"] = src["server"]["port"]
    if "log_level" in src:
        target.setdefault("logging", {})["level"] = src["log_level"]
    if isinstance(src.get("logging"), Mapping) and "level" in src["logging"]:
        target["log_level"] = src["logging"]["level"]


def load_unified_config(
    config_path: str | Path | None = None,
    cli_overrides: Mapping[str, Any] | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """Load configuration with precedence: CLI overrides > OPSCRYER_* env > file > defaults."""
    global _CURRENT_CONFIG, _CURRENT_CLI_OVERRIDES
    merged = copy.deepcopy(DEFAULT_CONFIG)

    resolved: Path | None = None
    if config_path is not None:
        resolved = Path(config_path)
    elif os.environ.get("OPSCRYER_CONFIG"):
        resolved = Path(os.environ["OPSCRYER_CONFIG"])
    else:
        for candidate in ("config.yaml", "config.yml", "config.json"):
            cp = Path(candidate)
            if cp.is_file():
                resolved = cp
                break

    if resolved is not None and resolved.is_file():
        file_cfg = parse_yaml_file(resolved)
        _deep_merge(merged, file_cfg)
        _sync_aliases(merged, file_cfg)

    _deep_merge(merged, _load_env_config())

    active_overrides: dict[str, Any] = {}
    for layer in (cli_overrides, kwargs):
        if layer:
            cleaned = {k: copy.deepcopy(v) for k, v in layer.items() if v is not None}
            _deep_merge(active_overrides, cleaned)
            _sync_aliases(active_overrides, cleaned)
    if active_overrides:
        _deep_merge(merged, active_overrides)
        _sync_aliases(merged, active_overrides)

    _CURRENT_CLI_OVERRIDES = active_overrides
    _CURRENT_CONFIG = merged
    return copy.deepcopy(merged)


def get_config_value(key: str, default: Any = None) -> Any:
    """Retrieve a configuration value by flat key or dot-separated path."""
    global _CURRENT_CONFIG
    if not key:
        return default
    if _CURRENT_CLI_OVERRIDES:
        found, val = _lookup_in_dict(_CURRENT_CLI_OVERRIDES, key)
        if found:
            return val
    found, val = _lookup_in_dict(_load_env_config(), key)
    if found:
        return val
    if _CURRENT_CONFIG is None:
        load_unified_config()
    assert _CURRENT_CONFIG is not None
    found, val = _lookup_in_dict(_CURRENT_CONFIG, key)
    return val if found else default


def _is_sensitive_key(key: str) -> bool:
    low = key.lower()
    return any(sub in low for sub in SENSITIVE_KEY_SUBSTRINGS)


def _redact_value(val: Any) -> Any:
    if isinstance(val, dict):
        return _sanitize_dict(val)
    if isinstance(val, list):
        return [_redact_value(item) for item in val]
    return REDACTED_PLACEHOLDER


def _sanitize_dict(data: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in data.items():
        if _is_sensitive_key(key):
            out[key] = _redact_value(val)
        elif isinstance(val, Mapping):
            out[key] = _sanitize_dict(val)
        elif isinstance(val, list):
            out[key] = [_sanitize_item(item) for item in val]
        else:
            out[key] = copy.deepcopy(val)
    return out


def _sanitize_item(val: Any) -> Any:
    if isinstance(val, Mapping):
        return _sanitize_dict(val)
    if isinstance(val, list):
        return [_sanitize_item(item) for item in val]
    return copy.deepcopy(val)


def dump_sanitized_config() -> dict[str, Any]:
    """Return a deep copy of loaded configuration with sensitive keys masked."""
    if _CURRENT_CONFIG is None:
        load_unified_config()
    assert _CURRENT_CONFIG is not None
    return _sanitize_dict(_CURRENT_CONFIG)


def reset_config() -> None:
    """Reset singleton configuration caches for isolated tests."""
    global _CURRENT_CONFIG, _CURRENT_CLI_OVERRIDES
    _CURRENT_CONFIG = None
    _CURRENT_CLI_OVERRIDES = {}


def configure_logging(level: str | int | None = None) -> logging.Logger:
    """Configure the ``opscryer`` logger level from parameter, env var, or config."""
    logger = logging.getLogger("opscryer")
    lvl_raw = (
        str(level)
        if level is not None
        else (os.environ.get("OPSCRYER_LOG_LEVEL") or str(get_config_value("log_level", "INFO")))
    )
    valid = {
        "DEBUG": logging.DEBUG,
        "INFO": logging.INFO,
        "WARNING": logging.WARNING,
        "WARN": logging.WARNING,
        "ERROR": logging.ERROR,
        "CRITICAL": logging.CRITICAL,
    }
    logger.setLevel(valid.get(lvl_raw.upper().strip(), logging.INFO))
    return logger


__all__ = [
    "DEFAULT_CONFIG",
    "REDACTED_PLACEHOLDER",
    "SENSITIVE_KEY_SUBSTRINGS",
    "configure_logging",
    "dump_sanitized_config",
    "get_config_value",
    "load_unified_config",
    "parse_yaml_config",
    "parse_yaml_file",
    "reset_config",
]
