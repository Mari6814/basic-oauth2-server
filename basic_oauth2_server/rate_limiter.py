"""In-memory rate limiter for OAuth endpoints."""

import time

from basic_oauth2_server.events import events


class RateLimiter:
    """
    In-memory sliding-window rate limiter.

    Each instance carries its own state, so creating a new instance gives a
    clean slate — no global variables, no cache clearing needed in tests.

    Once the tracker is full (maxsize IPs), the oldest bucket is evicted so
    the map stays bounded and new addresses still get a fresh bucket.
    """

    def __init__(
        self,
        requests_per_minute: int = 20,
        window_size: int = 60,
        maxsize: int = 1000,
    ):
        self.requests_per_minute = requests_per_minute
        self.window_size = window_size
        self.maxsize = maxsize
        self._trackers: dict[str, list[float]] = {}

    def _get_tracker(self, client_ip: str) -> list[float] | None:
        if client_ip in self._trackers:
            tracker = self._trackers.pop(client_ip)
            self._trackers[client_ip] = tracker
            return tracker
        if self.maxsize > 0 and len(self._trackers) >= self.maxsize:
            self._evict_expired()
            if len(self._trackers) >= self.maxsize:
                events.rate_limit_capacity(ip=client_ip, max_entries=self.maxsize)
                oldest = next(iter(self._trackers))
                del self._trackers[oldest]
        self._trackers[client_ip] = []
        return self._trackers[client_ip]

    def _evict_expired(self) -> None:
        now = time.time()
        expired = [
            ip
            for ip, ts in self._trackers.items()
            if not any(now - t < self.window_size for t in ts)
        ]
        for ip in expired:
            del self._trackers[ip]

    def is_rate_limited(self, client_ip: str) -> bool:
        if self.requests_per_minute <= 0:
            return False
        tracker = self._get_tracker(client_ip)
        if tracker is None:
            return False
        now = time.time()
        tracker[:] = [ts for ts in tracker if now - ts < self.window_size]
        if len(tracker) >= self.requests_per_minute:
            events.rate_limit_exceeded(
                ip=client_ip,
                requests=len(tracker),
                window_seconds=self.window_size,
            )
            return True
        tracker.append(now)
        return False

    def get_remaining(self, client_ip: str) -> int:
        if self.requests_per_minute <= 0:
            return 0
        tracker = self._trackers.get(client_ip, [])
        now = time.time()
        valid = [ts for ts in tracker if now - ts < self.window_size]
        return max(0, self.requests_per_minute - len(valid))

    def get_reset_time(self, client_ip: str) -> int:
        now = time.time()
        if self.requests_per_minute <= 0:
            return int(now)
        tracker = self._trackers.get(client_ip, [])
        valid = [ts for ts in tracker if now - ts < self.window_size]
        if not valid:
            return int(now)
        return int(min(valid) + self.window_size)
