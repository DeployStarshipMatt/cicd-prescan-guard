"""API Rate Limiting & Abuse Protection Guard for cicd-prescan-guard.

Pure-stdlib, zero-dependency abuse protection providing:
1. Thread-safe, bounded-memory sliding-window rate limiting with capped
   exponential backoff and standard HTTP rate-limit response headers.
2. Fail-closed scan resource quotas (`.prescan-quotas.json` or explicit CLI
   config) capping file counts, per-file/total bytes, per-line length, and
   total findings to defend CI/CD and pre-push scans against resource
   exhaustion (NSA-RATE-01).
"""

from __future__ import annotations

from collections import OrderedDict, deque
from collections.abc import Callable
from dataclasses import dataclass
import math
from pathlib import Path
import threading
import time

from rate_limit_guard_quota import (
    DEFAULT_QUOTA_FILE,
    QuotaMatch,
    ScanQuotaConfig,
    _ALLOWED_RATE_LIMIT_KEYS,
    _ALLOWED_TOP_KEYS,
    default_quota_config_path,
    load_quota_config_with_validators,
)
from rate_limit_guard_quota_tracker import ScanQuotaTracker, check_invocation_rate

MAX_KEY_LENGTH = 256


def _require_int_at_least(value: object, name: str, minimum: int) -> int:
    """Return `value` if it is a non-bool int >= `minimum`, else raise ValueError."""
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}")
    return value


def _require_positive_int(value: object, name: str) -> int:
    return _require_int_at_least(value, name, 1)


def _require_finite_number(value: object, name: str, *, allow_zero: bool = False) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite number")
    num = float(value)
    if not math.isfinite(num):
        raise ValueError(f"{name} must be a finite number")
    if allow_zero:
        if num < 0.0:
            raise ValueError(f"{name} must be >= 0")
    elif num <= 0.0:
        raise ValueError(f"{name} must be > 0")
    return num


def _require_backoff_bounds(base: object, cap: object, *, base_name: str, cap_name: str) -> tuple[float, float]:
    """Validate a (base, cap) backoff pair: each finite and >= 0, and cap >= base."""
    base_num = _require_finite_number(base, base_name, allow_zero=True)
    cap_num = _require_finite_number(cap, cap_name, allow_zero=True)
    if cap_num < base_num:
        raise ValueError(f"{cap_name} must be >= {base_name}")
    return base_num, cap_num


def _seconds_until_expiry(timestamp: float, window: float, current: float) -> float:
    """Seconds until `timestamp` leaves a `window`-second window, clamped at zero."""
    return max(0.0, (timestamp + window) - current)


def _validate_key(key: object) -> str:
    if not isinstance(key, str):
        raise ValueError("rate limit key must be a non-empty string")
    if "\x00" in key:
        raise ValueError("rate limit key must not contain a NUL byte")
    stripped = key.strip()
    if not stripped:
        raise ValueError("rate limit key must be a non-empty string")
    if len(stripped) > MAX_KEY_LENGTH:
        raise ValueError(f"rate limit key exceeds maximum length ({MAX_KEY_LENGTH})")
    return stripped


def compute_backoff_seconds(
    attempt: int,
    *,
    base_seconds: float = 1.0,
    max_seconds: float = 60.0,
) -> float:
    """Return deterministic capped exponential backoff in seconds for 1-based `attempt`."""
    _require_int_at_least(attempt, "attempt", 0)
    base, cap = _require_backoff_bounds(base_seconds, max_seconds, base_name="base_seconds", cap_name="max_seconds")
    if attempt == 0 or base == 0.0 or cap == 0.0:
        return 0.0
    exponent = attempt - 1
    # Guard against float overflow on arbitrarily large attempt counts.
    if exponent >= 60:
        return cap
    delay = base * (2.0**exponent)
    return cap if (not math.isfinite(delay) or delay > cap) else delay


@dataclass(frozen=True)
class RateLimitPolicy:
    """Validated sliding-window rate-limit policy with bounded key tracking."""

    max_requests: int
    window_seconds: float
    max_tracked_keys: int = 1024
    backoff_base_seconds: float = 1.0
    backoff_max_seconds: float = 60.0

    def __post_init__(self) -> None:
        _require_positive_int(self.max_requests, "max_requests")
        _require_finite_number(self.window_seconds, "window_seconds", allow_zero=False)
        _require_positive_int(self.max_tracked_keys, "max_tracked_keys")
        _require_backoff_bounds(
            self.backoff_base_seconds,
            self.backoff_max_seconds,
            base_name="backoff_base_seconds",
            cap_name="backoff_max_seconds",
        )


@dataclass(frozen=True)
class RateLimitDecision:
    """Outcome of a single rate-limit evaluation."""

    allowed: bool
    key: str
    limit: int
    remaining: int
    reset_after_seconds: float
    retry_after_seconds: float
    strikes: int
    reason: str

    def to_headers(self) -> dict[str, str]:
        """Serialize decision into standard HTTP rate-limit headers."""
        reset_int = max(0, int(math.ceil(self.reset_after_seconds)))
        headers = {
            "X-RateLimit-Limit": str(self.limit),
            "X-RateLimit-Remaining": str(max(0, self.remaining)),
            "X-RateLimit-Reset": str(reset_int),
        }
        if not self.allowed:
            headers["Retry-After"] = str(max(1, int(math.ceil(self.retry_after_seconds))))
        return headers


class SlidingWindowRateLimiter:
    """Thread-safe, bounded-memory sliding-window rate limiter with strike backoff."""

    def __init__(
        self,
        policy: RateLimitPolicy,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not isinstance(policy, RateLimitPolicy):
            raise ValueError("policy must be a RateLimitPolicy instance")
        self._policy = policy
        self._clock = clock
        self._lock = threading.Lock()
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()
        self._strikes: dict[str, int] = {}

    @property
    def policy(self) -> RateLimitPolicy:
        return self._policy

    @property
    def tracked_key_count(self) -> int:
        with self._lock:
            return len(self._buckets)

    def _forget(self, key: str) -> None:
        """Drop a key's bucket and strike count together so no stale strikes outlive it."""
        self._buckets.pop(key, None)
        self._strikes.pop(key, None)

    def _evict_if_needed(self, key: str) -> None:
        if key in self._buckets:
            self._buckets.move_to_end(key)
            return
        while len(self._buckets) >= self._policy.max_tracked_keys:
            # The first key in insertion/touch order is the least recently used.
            self._forget(next(iter(self._buckets)))
        self._buckets[key] = deque()

    @staticmethod
    def _prune_expired(bucket: deque[float], cutoff: float) -> None:
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

    def _next_strike_backoff(self, key: str) -> tuple[int, float]:
        strikes = self._strikes.get(key, 0) + 1
        self._strikes[key] = strikes
        backoff = compute_backoff_seconds(
            strikes,
            base_seconds=self._policy.backoff_base_seconds,
            max_seconds=self._policy.backoff_max_seconds,
        )
        return strikes, backoff

    def _deny(
        self,
        norm_key: str,
        *,
        limit: int,
        remaining: int,
        reset_after: float,
        window_wait: float,
        reason: str,
    ) -> RateLimitDecision:
        strikes, backoff = self._next_strike_backoff(norm_key)
        return RateLimitDecision(
            allowed=False,
            key=norm_key,
            limit=limit,
            remaining=remaining,
            reset_after_seconds=reset_after,
            retry_after_seconds=max(window_wait, backoff),
            strikes=strikes,
            reason=reason,
        )

    def _allow(
        self,
        norm_key: str,
        bucket: deque[float],
        *,
        req_cost: int,
        current: float,
        window: float,
        limit: int,
    ) -> RateLimitDecision:
        for _ in range(req_cost):
            bucket.append(current)
        self._strikes.pop(norm_key, None)
        remaining = limit - len(bucket)
        reset_after = _seconds_until_expiry(bucket[0], window, current) if bucket else 0.0
        return RateLimitDecision(
            allowed=True,
            key=norm_key,
            limit=limit,
            remaining=remaining,
            reset_after_seconds=reset_after,
            retry_after_seconds=0.0,
            strikes=0,
            reason="allowed",
        )

    def _deny_over_budget(
        self,
        norm_key: str,
        bucket: deque[float],
        *,
        req_cost: int,
        current: float,
        window: float,
        limit: int,
    ) -> RateLimitDecision:
        """Deny a request that fits the limit but not the slots currently free."""
        # Oldest timestamp whose expiry frees enough slots for `req_cost`.
        slots_needed = (len(bucket) + req_cost) - limit
        release_ts = bucket[min(slots_needed - 1, len(bucket) - 1)]
        return self._deny(
            norm_key,
            limit=limit,
            remaining=max(0, limit - len(bucket)),
            reset_after=_seconds_until_expiry(bucket[0], window, current),
            window_wait=_seconds_until_expiry(release_ts, window, current),
            reason="rate-limit-exceeded",
        )

    def check(self, key: str, *, cost: int = 1, now: float | None = None) -> RateLimitDecision:
        """Consume `cost` units for `key` if within budget, or deny with retry/backoff timing."""
        norm_key = _validate_key(key)
        req_cost = _require_positive_int(cost, "cost")
        current = _require_finite_number(
            self._clock() if now is None else now,
            "now",
            allow_zero=True,
        )
        window = float(self._policy.window_seconds)
        limit = self._policy.max_requests

        with self._lock:
            self._evict_if_needed(norm_key)
            bucket = self._buckets[norm_key]
            self._prune_expired(bucket, current - window)

            if req_cost > limit:
                return self._deny(
                    norm_key,
                    limit=limit,
                    remaining=0,
                    reset_after=window,
                    window_wait=window,
                    reason="cost-exceeds-limit",
                )

            fits = len(bucket) + req_cost <= limit
            settle = self._allow if fits else self._deny_over_budget
            return settle(norm_key, bucket, req_cost=req_cost, current=current, window=window, limit=limit)

    def reset(self, key: str | None = None) -> None:
        """Reset rate-limit state for one key, or all keys when `key` is None."""
        with self._lock:
            if key is None:
                self._buckets.clear()
                self._strikes.clear()
                return
            self._forget(_validate_key(key))


def load_quota_config(path: Path) -> ScanQuotaConfig:
    """Load and strictly validate a JSON scan-quota/rate-limit file (fail-closed)."""
    return load_quota_config_with_validators(
        path,
        policy_cls=RateLimitPolicy,
        require_positive_int=_require_positive_int,
        require_finite_number=_require_finite_number,
    )


def build_rate_limiter(
    config: ScanQuotaConfig,
    *,
    clock: Callable[[], float] = time.monotonic,
) -> SlidingWindowRateLimiter | None:
    """Build a SlidingWindowRateLimiter from `config.rate_limit`, or None if unconfigured."""
    if config.rate_limit is None:
        return None
    return SlidingWindowRateLimiter(config.rate_limit, clock=clock)


__all__ = [
    "DEFAULT_QUOTA_FILE",
    "MAX_KEY_LENGTH",
    "QuotaMatch",
    "RateLimitDecision",
    "RateLimitPolicy",
    "ScanQuotaConfig",
    "ScanQuotaTracker",
    "SlidingWindowRateLimiter",
    "_ALLOWED_RATE_LIMIT_KEYS",
    "_ALLOWED_TOP_KEYS",
    "build_rate_limiter",
    "check_invocation_rate",
    "compute_backoff_seconds",
    "default_quota_config_path",
    "load_quota_config",
]
