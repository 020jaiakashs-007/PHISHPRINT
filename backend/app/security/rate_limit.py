from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Sequence


class BoundedRateLimiter:
    """Process-local sliding-window limits with bounded, non-identifying keys."""

    def __init__(self, maximum_keys: int = 4096) -> None:
        self._maximum_keys = maximum_keys
        self._key = secrets.token_bytes(32)
        self._events: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    def fingerprint(self, *parts: str) -> str:
        message = "\0".join(parts).encode("utf-8")
        return hmac.new(self._key, message, hashlib.sha256).hexdigest()

    def consume(
        self,
        limits: Sequence[tuple[str, int, float]],
    ) -> int | None:
        now = time.monotonic()
        with self._lock:
            active: list[tuple[str, deque[float], int, float]] = []
            retry_after = 0

            for key, limit, window_seconds in limits:
                events = self._events.setdefault(key, deque())
                while events and events[0] <= now - window_seconds:
                    events.popleft()
                self._events.move_to_end(key)
                active.append((key, events, limit, window_seconds))
                if len(events) >= limit:
                    retry_after = max(
                        retry_after,
                        max(1, int(events[0] + window_seconds - now)),
                    )

            if retry_after:
                return retry_after

            for _key, events, _limit, _window in active:
                events.append(now)
            while len(self._events) > self._maximum_keys:
                self._events.popitem(last=False)
            return None

    def reset(self) -> None:
        with self._lock:
            self._events.clear()
