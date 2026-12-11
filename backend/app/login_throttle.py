"""Per-source login rate limiting, used alongside the per-account lockout in the login endpoint.

Two in-memory limits, both counting *failed* sign-ins inside a sliding window:

* source + username (default 5 failures / 15 min): stops one source from guessing one account's password,
  without locking that account for everyone else;
* source alone (default 20 failures / 15 min): stops one source from spraying guesses across many usernames.

When a limit is reached, that key is blocked for the block period and the endpoint answers 429. Unknown
usernames are counted exactly like real ones, so a block never reveals whether an account exists.
The account-wide lockout in ``main.py`` remains as the backstop against guesses spread over many sources.

State is kept in process memory: it is per backend instance and resets when the backend restarts, which
suits the single-instance deployment this project uses.
"""
from __future__ import annotations

import os
import threading
import time

MAX_TRACKED_KEYS = 50_000


def settings() -> dict:
    def number(name, default):
        return max(1, int(os.getenv(name, str(default))))
    return {
        'per_source_account': number('LOGIN_RATE_MAX_FAILURES_PER_ACCOUNT', 5),
        'per_source': number('LOGIN_RATE_MAX_FAILURES_PER_SOURCE', 20),
        'window_seconds': number('LOGIN_RATE_WINDOW_MINUTES', 15) * 60,
        'block_seconds': number('LOGIN_RATE_BLOCK_MINUTES', 15) * 60,
    }


class LoginThrottle:
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self._lock = threading.Lock()
        self._failures: dict[tuple, list[float]] = {}
        self._blocked: dict[tuple, float] = {}

    @staticmethod
    def _keys(source: str, username: str) -> tuple[tuple, tuple]:
        return ('source', source), ('account', source, username.strip().lower())

    def _prune(self, now: float, window: float) -> None:
        for key in [k for k, until in self._blocked.items() if until <= now]:
            del self._blocked[key]
        for key in list(self._failures):
            recent = [t for t in self._failures[key] if now - t < window]
            if recent: self._failures[key] = recent
            else: del self._failures[key]
        self._cap()

    def _cap(self) -> None:
        if len(self._failures) > MAX_TRACKED_KEYS:  # bound memory under a flood of distinct sources: forget the stalest
            for key in sorted(self._failures, key=lambda k: self._failures[k][-1])[:len(self._failures) - MAX_TRACKED_KEYS]:
                del self._failures[key]

    def retry_after(self, source: str, username: str) -> int:
        """Seconds until this source may try this username again (0 = not blocked)."""
        with self._lock:
            now = self.clock(); self._prune(now, settings()['window_seconds'])
            return max((int(self._blocked[k] - now) + 1 for k in self._keys(source, username) if k in self._blocked), default=0)

    def record_failure(self, source: str, username: str) -> list[str]:
        """Count a failed sign-in; returns the limits that this failure triggered ('source+account', 'source')."""
        cfg = settings(); triggered = []
        with self._lock:
            now = self.clock(); self._prune(now, cfg['window_seconds'])
            source_key, account_key = self._keys(source, username)
            for key, limit, name in ((account_key, cfg['per_source_account'], 'source+account'), (source_key, cfg['per_source'], 'source')):
                hits = self._failures.setdefault(key, []); hits.append(now)
                if len(hits) >= limit and key not in self._blocked:
                    self._blocked[key] = now + cfg['block_seconds']; self._failures.pop(key, None); triggered.append(name)
            self._cap()
        return triggered

    def record_success(self, source: str, username: str) -> None:
        """A correct password from this source clears its count for that account (not its source-wide count)."""
        with self._lock:
            _, account_key = self._keys(source, username)
            self._failures.pop(account_key, None); self._blocked.pop(account_key, None)

    def reset(self) -> None:
        with self._lock:
            self._failures.clear(); self._blocked.clear()


throttle = LoginThrottle()
