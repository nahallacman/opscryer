# SPDX-License-Identifier: Apache-2.0
"""Real-time SSE event bus, monotonic ring buffer, concurrency limiter, and delta compaction."""

from __future__ import annotations

from collections import deque
from contextlib import contextmanager
import copy
import json
import threading
import time
from typing import Any, Callable, Generator, Iterator


PERMITTED_TOPICS = frozenset({"graph", "security", "actions", "system", "metrics"})
DEFAULT_RING_BUFFER_CAPACITY = 1000
MAX_CONCURRENT_SSE_STREAMS = 16
MAX_EVENT_SEQ_ID = (1 << 63) - 1


def parse_last_event_id(raw: Any) -> int:
    """Safely parse an untrusted ``Last-Event-ID`` / ``since_seq`` into ``0..MAX_EVENT_SEQ_ID``."""
    if isinstance(raw, bool) or raw is None:
        return 0
    if isinstance(raw, int):
        return raw if 0 <= raw <= MAX_EVENT_SEQ_ID else 0
    if isinstance(raw, str):
        text = raw.strip()
        # Reject negative, signed, overly long (>19 digits), or non-ASCII-digit sequence IDs.
        if not text or len(text) > 19 or not (text.isascii() and text.isdigit()):
            return 0
        val = int(text)
        return val if val <= MAX_EVENT_SEQ_ID else 0
    return 0


def _sanitize_sse_header_token(value: Any, default: str = "") -> str:
    """Strip CR, LF, NUL, and control characters so SSE frame headers cannot be split."""
    raw = str(default if value is None else value)
    return "".join(ch for ch in raw if ord(ch) >= 32 and ord(ch) != 127).strip()


class EventRingBuffer:
    """Thread-safe monotonic sequence-indexed circular event buffer."""

    def __init__(self, capacity: int = DEFAULT_RING_BUFFER_CAPACITY) -> None:
        if capacity < 1:
            raise ValueError(f"Ring buffer capacity must be >= 1, got {capacity}")
        self._capacity = capacity
        self._lock = threading.Lock()
        self._not_empty = threading.Condition(self._lock)
        self._buffer: deque[dict[str, Any]] = deque(maxlen=capacity)
        self._latest_seq = 0
        self._total_published = 0

    @property
    def capacity(self) -> int:
        return self._capacity

    @property
    def latest_seq(self) -> int:
        with self._lock:
            return self._latest_seq

    @property
    def oldest_seq(self) -> int:
        with self._lock:
            if not self._buffer:
                return 0
            return self._latest_seq - len(self._buffer) + 1

    def append(self, topic: str, event_type: str, data: dict[str, Any] | None = None) -> int:
        """Publish a new event to the ring buffer with a monotonic ``seq_id``."""
        if not isinstance(topic, str) or not topic.strip():
            raise ValueError("topic must be a non-empty string")
        if not isinstance(event_type, str) or not event_type.strip():
            raise ValueError("event_type must be a non-empty string")
        # Reject CR/LF/control chars in topic or event_type to prevent SSE wire-frame injection.
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in topic) or any(
            ord(ch) < 32 or ord(ch) == 127 for ch in event_type
        ):
            raise ValueError("topic and event_type must not contain control characters")
        topic_clean = topic.strip().lower()
        payload = copy.deepcopy(data) if data is not None else {}
        with self._lock:
            self._latest_seq += 1
            seq_id = self._latest_seq
            self._total_published += 1
            self._buffer.append(
                {
                    "seq_id": seq_id,
                    "topic": topic_clean,
                    "event_type": event_type.strip(),
                    "timestamp": time.time(),
                    "data": payload,
                }
            )
            self._not_empty.notify_all()
            return seq_id

    def get_events_since(
        self,
        since_seq: int,
        topics: list[str] | set[str] | None = None,
        max_events: int | None = None,
        inclusive: bool = False,
    ) -> tuple[list[dict[str, Any]], bool, int, int]:
        """Return ``(events, full_resync_required, oldest_seq, latest_seq)``."""
        # Reject booleans, negative values, and oversized integers beyond 64-bit bounds.
        if isinstance(since_seq, bool) or not isinstance(since_seq, int) or since_seq < 0 or since_seq > MAX_EVENT_SEQ_ID:
            raise ValueError("since_seq must be an integer in 0..MAX_EVENT_SEQ_ID")
        if max_events is not None and (isinstance(max_events, bool) or not isinstance(max_events, int) or max_events < 0):
            raise ValueError("max_events must be an integer >= 0")
        topic_filter = {t.lower() for t in topics} if topics else None
        with self._lock:
            latest = self._latest_seq
            count = len(self._buffer)
            oldest = (latest - count + 1) if count > 0 else 0
            if max_events == 0:
                return [], False, oldest, latest
            if since_seq == 0 and not inclusive:
                return [], True, oldest, latest
            if since_seq > latest:
                return [], True, oldest, latest
            min_needed = since_seq if inclusive else (since_seq + 1)
            if count > 0 and min_needed < oldest and not (since_seq == 0 and inclusive):
                return [], True, oldest, latest
            if since_seq == latest and not inclusive:
                return [], False, oldest, latest
            results: list[dict[str, Any]] = []
            for ev in self._buffer:
                sid = ev["seq_id"]
                if (inclusive and sid < since_seq) or (not inclusive and sid <= since_seq):
                    continue
                if topic_filter and ev["topic"] not in topic_filter:
                    continue
                results.append(copy.deepcopy(ev))
                if max_events is not None and len(results) >= max_events:
                    break
            return results, False, oldest, latest

    def clear(self) -> None:
        with self._lock:
            self._buffer.clear()
            self._latest_seq = 0
            self._total_published = 0
            self._not_empty.notify_all()

    def stats(self) -> dict[str, Any]:
        with self._lock:
            count = len(self._buffer)
            oldest = (self._latest_seq - count + 1) if count > 0 else 0
            return {
                "capacity": self._capacity,
                "current_size": count,
                "oldest_seq": oldest,
                "latest_seq": self._latest_seq,
                "total_published": self._total_published,
            }


class SSEStreamSlotManager:
    """Bounded concurrency guard enforcing ``MAX_CONCURRENT_SSE_STREAMS``."""

    def __init__(self, max_streams: int = MAX_CONCURRENT_SSE_STREAMS) -> None:
        self._max_streams = max(1, int(max_streams))
        self._lock = threading.Lock()
        self._active = 0

    @property
    def active(self) -> int:
        with self._lock:
            return self._active

    def acquire(self) -> bool:
        with self._lock:
            if self._active >= self._max_streams:
                return False
            self._active += 1
            return True

    def release(self) -> None:
        with self._lock:
            if self._active > 0:
                self._active -= 1

    @contextmanager
    def slot(self) -> Iterator[bool]:
        """Context manager guaranteeing release of an acquired SSE stream slot."""
        acquired = self.acquire()
        try:
            yield acquired
        finally:
            if acquired:
                self.release()


_DEFAULT_BUFFER = EventRingBuffer()
_DEFAULT_SSE_SLOTS = SSEStreamSlotManager()


def publish_event(topic: str, event_type: str, data: dict[str, Any] | None = None) -> int:
    """Module-level thread-safe publisher."""
    return _DEFAULT_BUFFER.append(topic, event_type, data)


def get_delta(since_seq: int = 0) -> dict[str, Any]:
    """Compute compact graph delta snapshot since ``since_seq``."""
    # Reject booleans, negative values, and integers exceeding signed 64-bit bounds.
    if isinstance(since_seq, bool) or not isinstance(since_seq, int) or since_seq < 0 or since_seq > MAX_EVENT_SEQ_ID:
        raise ValueError(f"since_seq must be an integer in 0..MAX_EVENT_SEQ_ID, got {since_seq}")
    events, full_resync, oldest_seq, latest_seq = _DEFAULT_BUFFER.get_events_since(
        since_seq=since_seq, topics={"graph"}
    )
    if full_resync:
        reason = (
            "Baseline sequence 0 requires initial full catalog sync"
            if since_seq == 0
            else f"Sequence {since_seq} evicted from ring buffer (retained range: {oldest_seq}..{latest_seq})"
            if since_seq < oldest_seq
            else f"Sequence {since_seq} is ahead of server latest sequence {latest_seq}"
        )
        return {
            "schema_version": "1.0-graph-delta-snapshot",
            "since_seq": since_seq,
            "latest_seq": latest_seq,
            "oldest_retained_seq": oldest_seq,
            "full_resync_required": True,
            "reason": reason,
            "resync_url": "/api/v1/graph/catalog",
            "added_nodes": [],
            "updated_nodes": [],
            "removed_nodes": [],
            "events": [],
            "event_count": 0,
        }

    node_pool: dict[str, dict[str, Any]] = {}
    node_lifecycle: dict[str, str] = {}
    removed_nodes: set[str] = set()
    for ev in events:
        etype = ev["event_type"]
        edata = ev.get("data", {})
        if etype == "node_added":
            node = edata.get("node")
            if isinstance(node, dict) and "id" in node:
                nid = str(node["id"])
                node_pool[nid] = copy.deepcopy(node)
                node_lifecycle[nid] = "ADDED"
                removed_nodes.discard(nid)
        elif etype == "node_updated":
            node = edata.get("node")
            if isinstance(node, dict) and "id" in node:
                nid = str(node["id"])
                node_pool[nid] = copy.deepcopy(node)
                if node_lifecycle.get(nid) != "ADDED":
                    node_lifecycle[nid] = "UPDATED"
                removed_nodes.discard(nid)
        elif etype == "node_removed":
            nid = str(
                edata.get("node_id")
                or (edata.get("node", {}).get("id") if isinstance(edata.get("node"), dict) else "")
            )
            if nid:
                was_added = node_lifecycle.get(nid) == "ADDED"
                node_pool.pop(nid, None)
                node_lifecycle.pop(nid, None)
                if not was_added:
                    removed_nodes.add(nid)

    return {
        "schema_version": "1.0-graph-delta-snapshot",
        "since_seq": since_seq,
        "latest_seq": latest_seq,
        "oldest_retained_seq": oldest_seq,
        "full_resync_required": False,
        "added_nodes": [node_pool[nid] for nid, st in node_lifecycle.items() if st == "ADDED"],
        "updated_nodes": [node_pool[nid] for nid, st in node_lifecycle.items() if st == "UPDATED"],
        "removed_nodes": sorted(removed_nodes),
        "events": events,
        "event_count": len(events),
    }


def format_sse_event(event: dict[str, Any]) -> str:
    """Format an event dictionary as a standard W3C Server-Sent Event."""
    seq_id = _sanitize_sse_header_token(event.get("seq_id", ""))
    event_type = _sanitize_sse_header_token(event.get("event_type", "message"), default="message") or "message"
    payload_str = json.dumps(event, separators=(",", ":"), ensure_ascii=False)
    return f"id: {seq_id}\nevent: {event_type}\ndata: {payload_str}\n\n"


def format_sse_comment(comment: str) -> str:
    """Format an SSE heartbeat/ping comment."""
    safe_comment = _sanitize_sse_header_token(comment)
    return f": {safe_comment}\n\n"


def stream_events_generator(
    since_seq: int | None = None,
    topics: list[str] | set[str] | None = None,
    max_events: int | None = None,
    timeout: float = 0.5,
    event_filter: Callable[[str], bool] | None = None,
    slot_manager: SSEStreamSlotManager | None = None,
) -> Generator[str, None, None]:
    """Yield formatted W3C SSE frames with replay, ``Last-Event-ID``, and optional per-event MLS filter."""
    def _emit_if_permitted(frame: str) -> str | None:
        if event_filter is not None and not event_filter(frame):
            return None
        return frame

    acquired_slot = False
    if slot_manager is not None:
        acquired_slot = slot_manager.acquire()
        if not acquired_slot:
            return

    try:
        norm_since = parse_last_event_id(since_seq) if since_seq is not None else None
        if max_events is not None:
            if isinstance(max_events, bool) or not isinstance(max_events, int) or max_events <= 0:
                return
            eff_max = min(max_events, DEFAULT_RING_BUFFER_CAPACITY)
            start_seq = norm_since if (norm_since is not None and norm_since > 0) else 0
            buffered, resync, oldest, latest = _DEFAULT_BUFFER.get_events_since(
                start_seq, topics=topics, max_events=eff_max * 4, inclusive=(start_seq == 0)
            )
            if resync and start_seq > 0:
                frame = format_sse_event(
                    {
                        "seq_id": latest,
                        "topic": "system",
                        "event_type": "resync_required",
                        "timestamp": time.time(),
                        "data": {
                            "reason": "buffer_evicted" if start_seq < oldest else "future_sequence",
                            "oldest_seq": oldest,
                            "latest_seq": latest,
                        },
                    }
                )
                out = _emit_if_permitted(frame)
                if out:
                    yield out
                return

            yielded = 0
            for ev in buffered:
                out = _emit_if_permitted(format_sse_event(ev))
                if out is None:
                    continue
                yield out
                yielded += 1
                if yielded >= eff_max:
                    return
            if yielded == 0:
                yield format_sse_comment("ready")
            return

        current_seq = norm_since
        if current_seq is not None and current_seq > 0:
            buffered, resync, oldest, latest = _DEFAULT_BUFFER.get_events_since(current_seq, topics=topics)
            if resync:
                out = _emit_if_permitted(
                    format_sse_event(
                        {
                            "seq_id": latest,
                            "topic": "system",
                            "event_type": "resync_required",
                            "timestamp": time.time(),
                            "data": {
                                "reason": "buffer_evicted" if current_seq < oldest else "future_sequence",
                                "oldest_seq": oldest,
                                "latest_seq": latest,
                            },
                        }
                    )
                )
                if out:
                    yield out
                current_seq = latest
            else:
                for ev in buffered:
                    out = _emit_if_permitted(format_sse_event(ev))
                    if out:
                        yield out
                    current_seq = ev["seq_id"]
                current_seq = max(current_seq or 0, latest)
        else:
            current_seq = _DEFAULT_BUFFER.latest_seq

        while True:
            with _DEFAULT_BUFFER._lock:
                if _DEFAULT_BUFFER._latest_seq == current_seq:
                    _DEFAULT_BUFFER._not_empty.wait(timeout=timeout)
            new_events, resync, oldest, new_latest = _DEFAULT_BUFFER.get_events_since(
                current_seq if current_seq is not None else 0,
                topics=topics,
                inclusive=(current_seq == 0),
            )
            if resync and current_seq is not None and current_seq > 0:
                out = _emit_if_permitted(
                    format_sse_event(
                        {
                            "seq_id": new_latest,
                            "topic": "system",
                            "event_type": "resync_required",
                            "timestamp": time.time(),
                            "data": {
                                "reason": "buffer_evicted" if current_seq < oldest else "future_sequence",
                                "oldest_seq": oldest,
                                "latest_seq": new_latest,
                            },
                        }
                    )
                )
                if out:
                    yield out
                current_seq = new_latest
            elif new_events:
                for ev in new_events:
                    out = _emit_if_permitted(format_sse_event(ev))
                    if out:
                        yield out
                    current_seq = ev["seq_id"]
                current_seq = max(current_seq or 0, new_latest)
            else:
                current_seq = new_latest
                yield format_sse_comment("ping")
    finally:
        if acquired_slot and slot_manager is not None:
            slot_manager.release()


def reset_event_buffer() -> None:
    """Reset the default event ring buffer for isolated tests."""
    _DEFAULT_BUFFER.clear()


__all__ = [
    "DEFAULT_RING_BUFFER_CAPACITY",
    "MAX_CONCURRENT_SSE_STREAMS",
    "MAX_EVENT_SEQ_ID",
    "PERMITTED_TOPICS",
    "EventRingBuffer",
    "SSEStreamSlotManager",
    "_DEFAULT_SSE_SLOTS",
    "format_sse_comment",
    "format_sse_event",
    "get_delta",
    "parse_last_event_id",
    "publish_event",
    "reset_event_buffer",
    "stream_events_generator",
]
