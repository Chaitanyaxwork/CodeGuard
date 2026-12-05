"""Pure security helpers: short-lived API tokens and Host/Origin validation (no web framework needed)."""
from __future__ import annotations

import hmac
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional

TOKEN_HEADER = "x-codeguard-token"
BOOTSTRAP_HEADER = "x-codeguard-client"
MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


@dataclass(frozen=True)
class IssuedToken:
    value: str
    expires_at: float  # unix time
    ttl_seconds: int


class TokenStore:
    """Per-launch, in-memory, short-lived API tokens. Never persisted; gone when the backend stops."""

    def __init__(self, ttl_seconds: int = 1800, max_tokens: int = 32, clock: Callable[[], float] = time.time):
        self.ttl, self.max_tokens, self._clock = ttl_seconds, max_tokens, clock
        self._tokens: dict[str, float] = {}
        self._lock = threading.Lock()

    def issue(self) -> IssuedToken:
        now = self._clock()
        value = secrets.token_urlsafe(32)
        with self._lock:
            self._purge(now)
            while len(self._tokens) >= self.max_tokens:  # evict the oldest
                self._tokens.pop(min(self._tokens, key=self._tokens.get))
            self._tokens[value] = now + self.ttl
        return IssuedToken(value, now + self.ttl, self.ttl)

    def verify(self, candidate: Optional[str]) -> bool:
        if not candidate or len(candidate) > 256:
            return False
        now = self._clock()
        ok = False
        with self._lock:
            self._purge(now)
            for known, expires in self._tokens.items():  # constant-time compare against every live token
                if hmac.compare_digest(known.encode(), candidate.encode()) and expires > now:
                    ok = True
        return ok

    def _purge(self, now: float) -> None:
        for k in [k for k, exp in self._tokens.items() if exp <= now]:
            del self._tokens[k]


def host_allowed(host_header: Optional[str], allowed: "frozenset[str]") -> bool:
    """Exact (case-insensitive) match of the Host header; blocks DNS-rebinding to attacker-controlled names."""
    if not host_header:
        return False
    return host_header.strip().lower().rstrip(".") in allowed or host_header.strip().lower() in allowed


def origin_allowed(origin: Optional[str], allowed: "frozenset[str]") -> bool:
    return bool(origin) and origin.strip().lower() in allowed
