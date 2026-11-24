"""In-memory, thread-safe rate limiter and concurrency controller for login abuse protection (Phase 10C-4D.2).

Mitigates brute-force credential stuffing and CPU/memory exhaustion via
Argon2id password hashing by tracking failed login attempts per client IP
and enforcing atomic per-IP in-flight authentication reservations.
"""
from enum import Enum
import threading
import time
from typing import Callable, Dict, List, Optional
from fastapi import Request


class ReservationResult(str, Enum):
    """Result of an atomic authentication reservation attempt."""
    ALLOWED = "allowed"
    BLOCKED = "blocked"
    CONCURRENCY_EXCEEDED = "concurrency_exceeded"
    CAPACITY_EXHAUSTED = "capacity_exhausted"


class _RateLimitEntry:
    """Internal entry tracking failed attempt timestamps, in-flight reservations, and block status."""
    __slots__ = ("failures", "blocked_until", "last_updated", "in_flight")

    def __init__(self, now: float):
        self.failures: List[float] = []
        self.blocked_until: float = 0.0
        self.last_updated: float = now
        self.in_flight: int = 0


class LoginRateLimiter:
    """Thread-safe, in-memory rate limiter with atomic in-flight reservation."""

    FALLBACK_CLIENT_IP = "_unknown_client_"

    def __init__(
        self,
        max_failures: int = 5,
        window_seconds: float = 300.0,
        cooldown_seconds: float = 300.0,
        max_concurrent: int = 2,
        max_entries: int = 10000,
        time_func: Optional[Callable[[], float]] = None,
    ):
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self.cooldown_seconds = cooldown_seconds
        self.max_concurrent = max_concurrent
        self.max_entries = max_entries
        self._time_func = time_func or time.monotonic
        self._lock = threading.Lock()
        self._entries: Dict[str, _RateLimitEntry] = {}

    @property
    def time_func(self) -> Callable[[], float]:
        return self._time_func

    @time_func.setter
    def time_func(self, func: Callable[[], float]) -> None:
        self._time_func = func

    def get_client_ip(self, request: Optional[Request]) -> str:
        """
        Extract direct client host IP from the ASGI connection.
        Client-supplied headers such as X-Forwarded-For are deliberately ignored
        to prevent header spoofing and rate limit bypasses.
        """
        if request is not None and getattr(request, "client", None) is not None:
            host = getattr(request.client, "host", None)
            if host and isinstance(host, str) and host.strip():
                return host.strip()
        return self.FALLBACK_CLIENT_IP

    def acquire_reservation(self, client_ip: str) -> ReservationResult:
        """
        Atomically check rate limits, concurrency bounds, and entry capacity,
        reserving one in-flight attempt slot if allowed.
        Must be acquired prior to any database lookup or password verification.
        """
        now = self._time_func()
        with self._lock:
            entry = self._entries.get(client_ip)
            if entry is None:
                # New IP: check global store capacity
                if len(self._entries) >= self.max_entries:
                    self._prune_entries_locked(now)
                    if len(self._entries) >= self.max_entries:
                        return ReservationResult.CAPACITY_EXHAUSTED

                entry = _RateLimitEntry(now=now)
                entry.in_flight = 1
                self._entries[client_ip] = entry
                return ReservationResult.ALLOWED

            # Existing IP: check active cooldown
            if entry.blocked_until > now:
                return ReservationResult.BLOCKED

            # If cooldown elapsed, clear block status and reset failures
            if entry.blocked_until > 0.0 and entry.blocked_until <= now:
                entry.blocked_until = 0.0
                entry.failures.clear()

            # Prune failures outside the sliding window
            cutoff = now - self.window_seconds
            entry.failures = [t for t in entry.failures if t >= cutoff]

            # Check failure threshold
            if len(entry.failures) >= self.max_failures:
                entry.blocked_until = now + self.cooldown_seconds
                return ReservationResult.BLOCKED

            # Check per-IP in-flight capacity
            if entry.in_flight >= self.max_concurrent:
                return ReservationResult.CONCURRENCY_EXCEEDED

            # All checks passed: reserve in-flight slot
            entry.in_flight += 1
            entry.last_updated = now
            return ReservationResult.ALLOWED

    def release_reservation(self, client_ip: str) -> None:
        """
        Release one in-flight reservation for client IP.
        Cleans up empty inactive entries to conserve memory.
        """
        now = self._time_func()
        with self._lock:
            entry = self._entries.get(client_ip)
            if entry is None:
                return
            if entry.in_flight > 0:
                entry.in_flight -= 1
            entry.last_updated = now
            # Clean up entry if no in-flight requests, no failures, and not under cooldown
            if entry.in_flight == 0 and not entry.failures and entry.blocked_until <= now:
                del self._entries[client_ip]

    def is_blocked(self, client_ip: str) -> bool:
        """
        Check whether given client IP is currently blocked (backward compatibility).
        """
        now = self._time_func()
        with self._lock:
            entry = self._entries.get(client_ip)
            if entry is None:
                return False
            if entry.blocked_until > now:
                return True
            if entry.blocked_until > 0.0 and entry.blocked_until <= now:
                entry.blocked_until = 0.0
                entry.failures.clear()
                return False
            cutoff = now - self.window_seconds
            entry.failures = [t for t in entry.failures if t >= cutoff]
            if len(entry.failures) >= self.max_failures:
                entry.blocked_until = now + self.cooldown_seconds
                return True
            return False

    def record_failure(self, client_ip: str) -> None:
        """
        Record a failed login attempt for the client IP.
        Triggers cooldown if max failures reached within the sliding window.
        """
        now = self._time_func()
        with self._lock:
            entry = self._entries.get(client_ip)
            if entry is None:
                if len(self._entries) >= self.max_entries:
                    self._prune_entries_locked(now)
                    if len(self._entries) >= self.max_entries:
                        return
                entry = _RateLimitEntry(now=now)
                self._entries[client_ip] = entry

            cutoff = now - self.window_seconds
            entry.failures = [t for t in entry.failures if t >= cutoff]
            entry.failures.append(now)
            entry.last_updated = now

            if len(entry.failures) >= self.max_failures:
                entry.blocked_until = now + self.cooldown_seconds

    def record_success(self, client_ip: str) -> None:
        """
        Record a successful login. Clears failures and cooldown for the client IP.
        """
        now = self._time_func()
        with self._lock:
            entry = self._entries.get(client_ip)
            if entry is not None:
                entry.failures.clear()
                entry.blocked_until = 0.0
                entry.last_updated = now
                if entry.in_flight == 0:
                    del self._entries[client_ip]

    def reset(self) -> None:
        """
        Clear all rate limit entries. Used for test isolation.
        """
        with self._lock:
            self._entries.clear()

    def _prune_entries_locked(self, now: float) -> None:
        """
        Prune only fully expired entries with 0 in-flight reservations.
        Never evicts entries with active cooldowns, active failures, or in-flight requests.
        """
        cutoff = now - self.window_seconds
        expired = [
            ip
            for ip, entry in self._entries.items()
            if entry.in_flight == 0
            and entry.blocked_until <= now
            and not any(t >= cutoff for t in entry.failures)
        ]
        for ip in expired:
            del self._entries[ip]


# Global singleton instance for application use
login_rate_limiter = LoginRateLimiter()
