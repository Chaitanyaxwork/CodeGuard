"""Server-Sent Events: wire formatting and a thread-safe, bounded, replayable event log."""
from __future__ import annotations

import json
import threading
from typing import Any, Optional

from ..core.models import utcnow_iso
from .contract import TERMINAL_STATES

_TERMINAL_EVENTS = {"scan.completed", "scan.failed", "scan.cancelled"}
_DROPPABLE = {"scan.static_progress", "scan.ai_progress"}


def format_sse(event: dict[str, Any]) -> bytes:
    """One SSE frame: id / event / data (single-line JSON) terminated by a blank line."""
    data = json.dumps(event, separators=(",", ":"), ensure_ascii=False)
    return f"id: {event['seq']}\nevent: {event['type']}\ndata: {data}\n\n".encode("utf-8")


def format_comment(text: str = "keep-alive") -> bytes:
    return f": {text.replace(chr(10), ' ')}\n\n".encode("utf-8")


class EventLog:
    """Ordered events with sequence numbers. Reconnecting clients resume with Last-Event-ID / ``after``.

    Bounded: when full, the oldest *progress* events are dropped first (never lifecycle events). A client that
    missed dropped events receives a ``scan.snapshot`` instead of silently losing state.
    """

    def __init__(self, scan_id: str, capacity: int = 2000):
        self.scan_id, self.capacity = scan_id, capacity
        self._events: list[dict[str, Any]] = []
        self._seq = 0
        self._dropped_through = 0
        self._closed = False
        self._cond = threading.Condition()

    def append(self, etype: str, stage: str, data: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        with self._cond:
            self._seq += 1
            event = {"seq": self._seq, "type": etype, "scan_id": self.scan_id, "timestamp": utcnow_iso(), "stage": stage,
                     "data": data or {}}
            self._events.append(event)
            if len(self._events) > self.capacity:
                for i, e in enumerate(self._events):
                    if e["type"] in _DROPPABLE:
                        self._dropped_through = max(self._dropped_through, e["seq"])
                        del self._events[i]
                        break
                else:
                    del self._events[0]
            if etype in _TERMINAL_EVENTS:
                self._closed = True
            self._cond.notify_all()
            return event

    @property
    def last_seq(self) -> int:
        with self._cond:
            return self._seq

    @property
    def closed(self) -> bool:
        with self._cond:
            return self._closed

    def after(self, seq: int) -> tuple[list[dict[str, Any]], bool]:
        """Events with sequence > seq, and whether the client has MISSED dropped events (needs a snapshot)."""
        with self._cond:
            return [e for e in self._events if e["seq"] > seq], seq < self._dropped_through

    def wait_after(self, seq: int, timeout: float) -> tuple[list[dict[str, Any]], bool]:
        """Block up to ``timeout`` seconds for events newer than ``seq`` (used by the SSE stream)."""
        with self._cond:
            if not self._closed and self._seq <= seq:
                self._cond.wait(timeout)
            return [e for e in self._events if e["seq"] > seq], seq < self._dropped_through


def is_terminal_status(status: str) -> bool:
    return status in TERMINAL_STATES
