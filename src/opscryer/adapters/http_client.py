# SPDX-License-Identifier: Apache-2.0
"""Resilient HTTP client with circuit breaking, retries, and loopback proxy bypass."""

from __future__ import annotations

import ipaddress
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


class CircuitOpenError(RuntimeError):
    """Raised when a circuit breaker is open and rejecting outbound requests."""


class CircuitBreaker:
    """Thread-safe failure counter that opens after consecutive upstream failures."""

    def __init__(self, failure_threshold: int = 3, recovery_timeout: float = 30.0) -> None:
        self.failure_threshold = max(1, int(failure_threshold))
        self.recovery_timeout = max(0.5, float(recovery_timeout))
        self._lock = threading.Lock()
        self._failures = 0
        self._opened_at: float | None = None

    @property
    def state(self) -> str:
        with self._lock:
            if self._opened_at is None:
                return "closed"
            if (time.monotonic() - self._opened_at) >= self.recovery_timeout:
                return "half_open"
            return "open"

    def allow_request(self) -> bool:
        return self.state != "open"

    def record_success(self) -> None:
        with self._lock:
            self._failures = 0
            self._opened_at = None

    def record_failure(self) -> None:
        with self._lock:
            self._failures += 1
            if self._failures >= self.failure_threshold:
                self._opened_at = time.monotonic()

    def reset(self) -> None:
        self.record_success()


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevent HTTP 3xx redirects from pivoting SSRF targets across boundaries."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "HTTP redirects are disabled by OpsCryer outbound transport policy",
            headers,
            fp,
        )


def is_loopback_host(host: str) -> bool:
    """Return True when ``host`` is localhost or a loopback IP literal."""
    cleaned = str(host or "").strip().lower().strip("[]")
    if cleaned in ("localhost", "localhost.localdomain"):
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def is_loopback_url(url: str) -> bool:
    """Return True when the URL targets loopback and must bypass ambient proxies."""
    try:
        parsed = urllib.parse.urlparse(str(url or ""))
    except ValueError:
        return False
    return is_loopback_host(parsed.hostname or "")


def build_opener(url: str, *, allow_redirects: bool = False) -> urllib.request.OpenerDirector:
    """Build a hardened urllib opener with loopback proxy bypass and optional redirect blocking."""
    handlers: list[urllib.request.BaseHandler] = []
    if is_loopback_url(url):
        handlers.append(urllib.request.ProxyHandler({}))
    if not allow_redirects:
        handlers.append(_NoRedirectHandler())
    return urllib.request.build_opener(*handlers)


def urlopen_with_retry(
    request: urllib.request.Request | str,
    *,
    timeout: float = 5.0,
    max_retries: int = 2,
    backoff_factor: float = 0.15,
    max_bytes: int = 4 * 1024 * 1024,
    allow_redirects: bool = False,
    circuit_breaker: CircuitBreaker | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """Perform an HTTP request with bounded retries and safe response size capping."""
    url = request.full_url if isinstance(request, urllib.request.Request) else str(request)
    if circuit_breaker is not None and not circuit_breaker.allow_request():
        raise CircuitOpenError(f"Circuit breaker open for {url}")

    opener = build_opener(url, allow_redirects=allow_redirects)
    attempts = max(1, int(max_retries) + 1)
    last_exc: Exception | None = None

    for attempt in range(attempts):
        try:
            with opener.open(request, timeout=timeout) as resp:
                status = int(getattr(resp, "status", 200))
                headers = {k.lower(): v for k, v in resp.headers.items()}
                raw_cl = str(headers.get("content-length") or "").strip()
                if raw_cl.isascii() and raw_cl.isdigit() and int(raw_cl) > max_bytes:
                    raise ValueError(f"Upstream response Content-Length exceeded {max_bytes} byte limit")
                body = resp.read(max_bytes + 1)
                if len(body) > max_bytes:
                    raise ValueError(f"Upstream response exceeded {max_bytes} byte limit")
                if circuit_breaker is not None:
                    circuit_breaker.record_success()
                return status, headers, body
        except urllib.error.HTTPError as exc:
            # Never retry blocked 3xx redirects or client 4xx errors; only retry transient 5xx responses.
            if 300 <= exc.code < 500 or attempt + 1 >= attempts:
                if exc.code >= 500 and circuit_breaker is not None:
                    circuit_breaker.record_failure()
                raise
            last_exc = exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_exc = exc
            if attempt + 1 >= attempts:
                if circuit_breaker is not None:
                    circuit_breaker.record_failure()
                raise
        time.sleep(min(1.0, backoff_factor * (2**attempt)))

    if circuit_breaker is not None:
        circuit_breaker.record_failure()
    assert last_exc is not None
    raise last_exc


__all__ = [
    "CircuitBreaker",
    "CircuitOpenError",
    "build_opener",
    "is_loopback_host",
    "is_loopback_url",
    "urlopen_with_retry",
]
