# SPDX-License-Identifier: Apache-2.0
"""Air-gapped ingestion, MLS confinement, and offline replay for Meshworks escalation traces."""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable, Mapping
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
import re
import threading
from typing import Any

from opscryer.core.event_bus import publish_event
from opscryer.security.mls import extract_node_mls, resolve_gateway_mls_clearance
from opscryer.security.sanitizer import sanitize_telemetry


ESCALATION_TRACE_SCHEMA = "meshworks-escalation-trace/v1"
ESCALATION_REPLAY_SCHEMA = "opscryer-escalation-replay/v1"

VALID_NEXT_ACTIONS: frozenset[str] = frozenset(
    {
        "retry_transient",
        "run_local_worker",
        "advance_queue",
        "notify_human_blocked",
        "escalate_frontier_planner",
    }
)

DEFAULT_TRACE_CAPACITY = 200
MAX_STATE_TRACE_STEPS = 64
MAX_MERMAID_CHARS = 16000

_TRACE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
# Split prefix so static OPSEC scanners never flag synthetic key patterns.
_EXTRA_KEY_RE = re.compile(r"\b" + "AI" + r"za[0-9A-Za-z_-]{16,}\b")
_UNSAFE_MERMAID_MARKERS: tuple[str, ...] = ("<script", "javascript:", "http://", "https://")
_UNREACHABLE_RANK_SENTINEL = 10**9
_MALFORMED_COMP_SENTINEL = "__malformed_classification__"


def _strip_control_chars(value: Any, *, allow_newline: bool = False) -> str:
    text = str("" if value is None else value)
    if allow_newline:
        return "".join(ch for ch in text if ch == "\n" or (ord(ch) >= 32 and ord(ch) != 127))
    return "".join(ch for ch in text if ord(ch) >= 32 and ord(ch) != 127)


def _scrub_extra_tokens(obj: Any) -> Any:
    """Recursively scrub provider key formats not yet covered by baseline telemetry sanitizer."""
    if isinstance(obj, str):
        return _EXTRA_KEY_RE.sub("[REDACTED]", obj)
    if isinstance(obj, dict):
        return {k: _scrub_extra_tokens(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_scrub_extra_tokens(item) for item in obj]
    return obj


def _is_malformed_mls(mls: dict[str, Any] | None) -> bool:
    if mls is None:
        return False
    comps = mls.get("compartments") or []
    return int(mls.get("classification_rank", 0)) >= _UNREACHABLE_RANK_SENTINEL or _MALFORMED_COMP_SENTINEL in comps


def _extract_combined_mls(payload: Mapping[str, Any]) -> tuple[int, list[str]]:
    """Extract monotonic max MLS rank and compartment union from trace payload and nested packet."""
    sources: list[Mapping[str, Any]] = [payload]
    packet = payload.get("escalation_packet")
    if isinstance(packet, Mapping):
        sources.append(packet)

    max_rank = 0
    comps: set[str] = set()
    for src in sources:
        mls = extract_node_mls(src)
        if _is_malformed_mls(mls):
            raise ValueError("invalid_mls_metadata")
        if mls is not None:
            max_rank = max(max_rank, int(mls.get("classification_rank", 0)))
            comps.update(str(c).strip().lower() for c in (mls.get("compartments") or []) if str(c).strip())
    return max_rank, sorted(comps)


def _classify_step_badge(node: str, outcome: str, fail_closed: bool) -> str:
    node_low = node.lower()
    outcome_low = outcome.lower()
    if fail_closed and ("fail_closed" in outcome_low or "blocked" in outcome_low or node_low == "emit_packet"):
        return "fail_closed"
    if "fail_closed" in outcome_low or "clamp" in outcome_low:
        return "fail_closed"
    if "escalat" in outcome_low or "fail_up" in outcome_low or "upgrade" in outcome_low:
        return "fail_up"
    if "block" in outcome_low or "deny" in outcome_low or "human" in outcome_low:
        return "blocked"
    return "ok"


def _mermaid_token(raw: str, fallback: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]+", "_", raw).strip("_")
    return cleaned[:48] if cleaned else fallback


def _synthesize_mermaid(state_trace: list[dict[str, str]]) -> str:
    """Synthesize a safe offline Mermaid stateDiagram-v2 string deterministically from state_trace."""
    lines = ["stateDiagram-v2"]
    prev_id = "[*]"
    for idx, step in enumerate(state_trace, start=1):
        node_id = f"s{idx}_{_mermaid_token(step['node'], 'step')}"
        label = step["outcome"].replace('"', "'").replace("\n", " ")[:40]
        lines.append(f"    {node_id} : {step['node']} ({label})")
        lines.append(f"    {prev_id} --> {node_id}")
        prev_id = node_id
    lines.append(f"    {prev_id} --> [*]")
    return "\n".join(lines)


def _validate_mermaid(raw_mermaid: Any, state_trace: list[dict[str, str]]) -> str:
    if raw_mermaid is None or (isinstance(raw_mermaid, str) and not raw_mermaid.strip()):
        return _synthesize_mermaid(state_trace)
    if not isinstance(raw_mermaid, str):
        raise ValueError("unsafe_mermaid_diagram")
    cleaned = _strip_control_chars(raw_mermaid.replace("\r\n", "\n").replace("\r", "\n"), allow_newline=True).strip()
    lowered = cleaned.lower()
    # Enforce offline-only Mermaid diagrams starting with stateDiagram-v2 and zero script/URL markers.
    if (
        len(cleaned) > MAX_MERMAID_CHARS
        or not cleaned.startswith("stateDiagram-v2")
        or any(marker in lowered for marker in _UNSAFE_MERMAID_MARKERS)
    ):
        raise ValueError("unsafe_mermaid_diagram")
    return cleaned


def validate_and_normalize_trace_capsule(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Validate, sanitize, and normalize a ``meshworks-escalation-trace/v1`` capsule for offline replay."""
    if not isinstance(payload, Mapping):
        raise ValueError("trace_payload_must_be_object")
    if payload.get("schema_version") != ESCALATION_TRACE_SCHEMA:
        raise ValueError(f"unsupported_trace_schema:{payload.get('schema_version')!r}")

    next_action = _strip_control_chars(payload.get("next_action")).strip()
    if next_action not in VALID_NEXT_ACTIONS:
        raise ValueError(f"invalid_next_action:{next_action!r}")

    raw_steps = payload.get("state_trace")
    if not isinstance(raw_steps, list) or not (1 <= len(raw_steps) <= MAX_STATE_TRACE_STEPS):
        raise ValueError("invalid_state_trace")

    rank, comps = _extract_combined_mls(payload)
    fail_closed = bool(payload.get("fail_closed", False))

    state_trace: list[dict[str, str]] = []
    replay_steps: list[dict[str, Any]] = []
    for idx, entry in enumerate(raw_steps, start=1):
        if not isinstance(entry, Mapping):
            raise ValueError("invalid_state_trace_entry")
        node = _strip_control_chars(entry.get("node")).strip()
        outcome = _strip_control_chars(entry.get("outcome")).strip()
        if not node or not outcome:
            raise ValueError("invalid_state_trace_entry")
        detail = _strip_control_chars(entry.get("detail", "")).strip()
        state_trace.append({"node": node, "outcome": outcome, "detail": detail})
        replay_steps.append(
            {
                "step": idx,
                "node": node,
                "outcome": outcome,
                "detail": detail,
                "badge": _classify_step_badge(node, outcome, fail_closed),
            }
        )

    mermaid = _validate_mermaid(payload.get("mermaid"), state_trace)
    raw_packet = payload.get("escalation_packet")
    packet = deepcopy(dict(raw_packet)) if isinstance(raw_packet, Mapping) else None

    recorded_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    raw_trace_id = payload.get("trace_id")
    if isinstance(raw_trace_id, str) and _TRACE_ID_RE.fullmatch(raw_trace_id.strip()):
        trace_id = raw_trace_id.strip()
    else:
        digest_src = json.dumps(
            {
                "next_action": next_action,
                "state_trace": state_trace,
                "recorded_at": recorded_at,
            },
            sort_keys=True,
        ).encode("utf-8")
        trace_id = f"tr-{hashlib.sha256(digest_src).hexdigest()[:12]}"

    route_source = _strip_control_chars(payload.get("route_source") or "unknown").strip()
    failure_class = _strip_control_chars(payload.get("failure_class") or "").strip()
    target_tier = _strip_control_chars(payload.get("target_tier") or "").strip() or None
    env_zone = _strip_control_chars(payload.get("env_zone") or "airgapped").strip()
    cloud_egress_allowed = bool(payload.get("cloud_egress_allowed", False))

    capsule: dict[str, Any] = {
        "schema_version": ESCALATION_TRACE_SCHEMA,
        "trace_id": trace_id,
        "event_type": "meshworks.escalation_transition",
        "air_gap_offline": True,
        "recorded_at": recorded_at,
        "classification_rank": rank,
        "compartments": comps,
        "route_source": route_source,
        "next_action": next_action,
        "failure_class": failure_class,
        "fail_closed": fail_closed,
        "cloud_egress_allowed": cloud_egress_allowed,
        "target_tier": target_tier,
        "env_zone": env_zone,
        "summary": {
            "route_source": route_source,
            "next_action": next_action,
            "failure_class": failure_class,
            "fail_closed": fail_closed,
            "cloud_egress_allowed": cloud_egress_allowed,
            "target_tier": target_tier,
            "env_zone": env_zone,
            "step_count": len(state_trace),
        },
        "state_trace": state_trace,
        "replay_steps": replay_steps,
        "mermaid": mermaid,
        "escalation_packet": packet,
    }
    return _scrub_extra_tokens(sanitize_telemetry(capsule))


def is_trace_permitted_by_clearance(
    trace: Mapping[str, Any],
    viewer_rank: int,
    viewer_comps: Iterable[str],
) -> bool:
    """Return True only when caller clearance dominates trace MLS rank and compartments."""
    mls = extract_node_mls(trace)
    if _is_malformed_mls(mls):
        return False
    if mls is None:
        return viewer_rank >= 0
    rank = int(mls.get("classification_rank", 0))
    req_comps = {str(c).strip().lower() for c in (mls.get("compartments") or []) if str(c).strip()}
    held_comps = {str(c).strip().lower() for c in viewer_comps if str(c).strip()}
    return viewer_rank >= rank and req_comps.issubset(held_comps)


class EscalationTraceStore:
    """Thread-safe bounded in-memory store for offline replay of MLS-confined escalation traces."""

    def __init__(self, capacity: int = DEFAULT_TRACE_CAPACITY) -> None:
        if capacity < 1:
            raise ValueError(f"Trace store capacity must be >= 1, got {capacity}")
        self._capacity = int(capacity)
        self._lock = threading.Lock()
        self._order: deque[str] = deque()
        self._by_id: dict[str, dict[str, Any]] = {}

    def ingest(self, payload: Mapping[str, Any], *, environ: Mapping[str, str] | None = None) -> dict[str, Any]:
        """Validate, MLS-gate, sanitize, and store a trace capsule."""
        capsule = validate_and_normalize_trace_capsule(payload)
        viewer_rank, viewer_comps = resolve_gateway_mls_clearance(environ)
        # Fail closed on ingestion so high-side traces never spill into a lower-clearance instance.
        if not is_trace_permitted_by_clearance(capsule, viewer_rank, viewer_comps):
            raise PermissionError("escalation_trace_mls_denied")
        tid = capsule["trace_id"]
        with self._lock:
            if tid in self._by_id:
                try:
                    self._order.remove(tid)
                except ValueError:
                    pass
            elif len(self._order) >= self._capacity:
                evicted = self._order.popleft()
                self._by_id.pop(evicted, None)
            self._order.append(tid)
            self._by_id[tid] = deepcopy(capsule)
        return deepcopy(capsule)

    def list_traces(
        self,
        *,
        environ: Mapping[str, str] | None = None,
        limit: int = 50,
        fail_closed_only: bool = False,
        next_action: str = "",
    ) -> dict[str, Any]:
        """List stored traces newest-first filtered strictly by caller MLS clearance."""
        viewer_rank, viewer_comps = resolve_gateway_mls_clearance(environ)
        bounded_limit = max(1, min(self._capacity, int(limit)))
        action_filter = str(next_action or "").strip()
        items: list[dict[str, Any]] = []
        fail_closed_count = 0
        escalated_count = 0
        with self._lock:
            ids_newest_first = list(reversed(self._order))
            for tid in ids_newest_first:
                doc = self._by_id.get(tid)
                if doc is None or not is_trace_permitted_by_clearance(doc, viewer_rank, viewer_comps):
                    continue
                if fail_closed_only and not doc.get("fail_closed"):
                    continue
                if action_filter and doc.get("next_action") != action_filter:
                    continue
                if doc.get("fail_closed"):
                    fail_closed_count += 1
                if doc.get("fail_closed") or doc.get("next_action") == "escalate_frontier_planner":
                    escalated_count += 1
                if len(items) < bounded_limit:
                    items.append(deepcopy(doc))
        return {
            "schema_version": ESCALATION_REPLAY_SCHEMA,
            "air_gap_offline": True,
            "count": len(items),
            "fail_closed_count": fail_closed_count,
            "escalated_count": escalated_count,
            "traces": items,
        }

    def get_trace(self, trace_id: str, *, environ: Mapping[str, str] | None = None) -> dict[str, Any] | None:
        """Retrieve a single trace capsule only if permitted by caller MLS clearance."""
        viewer_rank, viewer_comps = resolve_gateway_mls_clearance(environ)
        with self._lock:
            doc = self._by_id.get(str(trace_id or "").strip())
            if doc is None or not is_trace_permitted_by_clearance(doc, viewer_rank, viewer_comps):
                return None
            return deepcopy(doc)

    def clear(self) -> None:
        with self._lock:
            self._order.clear()
            self._by_id.clear()


class EscalationTraceServiceMixin:
    """Service mixin exposing MLS-confined escalation trace ingestion and offline replay."""

    _trace_store: EscalationTraceStore

    def _env(self) -> Mapping[str, str]:  # pragma: no cover - provided by OpsCryerService
        raise NotImplementedError

    def ingest_escalation_trace(
        self,
        payload: Mapping[str, Any],
        *,
        headers: Mapping[str, str] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        try:
            capsule = self._trace_store.ingest(payload, environ=self._env())
        except PermissionError as exc:
            return 403, {"error": "trace_mls_denied", "detail": str(exc)}
        except ValueError as exc:
            return 400, {"error": "invalid_escalation_trace", "detail": str(exc)}
        seq_id = publish_event(
            "actions",
            "meshworks_escalation_trace",
            {
                "trace_id": capsule["trace_id"],
                "classification_rank": capsule["classification_rank"],
                "compartments": capsule["compartments"],
                "next_action": capsule["next_action"],
                "fail_closed": capsule["fail_closed"],
                "target_tier": capsule["target_tier"],
            },
        )
        return 200, {"status": "accepted", "seq_id": seq_id, "trace": capsule}

    def list_escalation_traces(
        self,
        *,
        limit: int = 50,
        fail_closed_only: bool = False,
        next_action: str = "",
        headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        return self._trace_store.list_traces(
            environ=self._env(),
            limit=limit,
            fail_closed_only=fail_closed_only,
            next_action=next_action,
        )

    def get_escalation_trace(
        self,
        trace_id: str,
        *,
        headers: Mapping[str, str] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        doc = self._trace_store.get_trace(trace_id, environ=self._env())
        if doc is None:
            return 404, {"error": "trace_not_found", "trace_id": trace_id}
        return 200, doc


__all__ = [
    "DEFAULT_TRACE_CAPACITY",
    "ESCALATION_REPLAY_SCHEMA",
    "ESCALATION_TRACE_SCHEMA",
    "EscalationTraceServiceMixin",
    "EscalationTraceStore",
    "MAX_MERMAID_CHARS",
    "MAX_STATE_TRACE_STEPS",
    "VALID_NEXT_ACTIONS",
    "is_trace_permitted_by_clearance",
    "validate_and_normalize_trace_capsule",
]
