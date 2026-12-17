"""Characterization tests for rate_limit_guard backoff, policy, and sliding-window limiter.

Core unit tests live in test_rate_limit_guard.py; CLI/installer integration tests
live in test_rate_limit_guard_cli.py.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path
import sys
import unittest

TESTS_DIR = Path(__file__).resolve().parent
ROOT = TESTS_DIR.parent
for _p in (str(ROOT), str(TESTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import rate_limit_guard  # noqa: E402


class TestRateLimitGuardCharacterization(unittest.TestCase):
    """Pins exact messages, check order, and every decision field of the limiter."""

    def _assert_error(self, message: str, fn: object, *args: object, **kwargs: object) -> None:
        with self.assertRaises(ValueError) as ctx:
            fn(*args, **kwargs)  # type: ignore[operator]
        self.assertEqual(str(ctx.exception), message)

    def test_backoff_values_types_and_cap_boundaries(self) -> None:
        backoff = rate_limit_guard.compute_backoff_seconds
        cases = [
            ((0,), {"base_seconds": 5.0, "max_seconds": 5.0}, 0.0),
            ((2,), {"base_seconds": 1, "max_seconds": 60}, 2.0),
            ((2,), {"base_seconds": 0.25, "max_seconds": 10.0}, 0.5),
            ((3,), {"base_seconds": 0.5, "max_seconds": 1.5}, 1.5),
            ((3,), {"base_seconds": 0.5, "max_seconds": 2.0}, 2.0),
            ((1,), {"base_seconds": 0.0, "max_seconds": 0.0}, 0.0),
            ((4,), {"base_seconds": 1.0, "max_seconds": 1.0}, 1.0),
            ((60,), {"base_seconds": 1e-30, "max_seconds": 1e300}, 1e-30 * 2.0**59),
            ((61,), {"base_seconds": 1e-30, "max_seconds": 1e300}, 1e300),
            ((1,), {}, 1.0),
            ((7,), {}, 60.0),
        ]
        for args, kwargs, expected in cases:
            with self.subTest(args=args, kwargs=kwargs):
                value = backoff(*args, **kwargs)
                self.assertIs(type(value), float)
                self.assertEqual(value, expected)

    def test_backoff_and_policy_error_text_and_first_failure_order(self) -> None:
        backoff = rate_limit_guard.compute_backoff_seconds
        nan, inf = float("nan"), float("inf")
        backoff_cases = [
            ("attempt must be an integer >= 0", (-1,), {"base_seconds": nan}),
            ("attempt must be an integer >= 0", (1.0,), {}),
            ("base_seconds must be a finite number", (1,), {"base_seconds": nan, "max_seconds": nan}),
            ("base_seconds must be a finite number", (1,), {"base_seconds": "1"}),
            ("base_seconds must be >= 0", (1,), {"base_seconds": -1.0, "max_seconds": -5.0}),
            ("max_seconds must be a finite number", (1,), {"base_seconds": 1.0, "max_seconds": inf}),
            ("max_seconds must be >= 0", (1,), {"base_seconds": 1.0, "max_seconds": -1}),
            ("max_seconds must be >= base_seconds", (0,), {"base_seconds": 10.0, "max_seconds": 5.0}),
        ]
        for message, args, kwargs in backoff_cases:
            with self.subTest(message=message, args=args, kwargs=kwargs):
                self._assert_error(message, backoff, *args, **kwargs)

        policy = rate_limit_guard.RateLimitPolicy
        policy_cases = [
            ("max_requests must be an integer >= 1", {"max_requests": 0, "window_seconds": nan, "max_tracked_keys": 0}),
            ("window_seconds must be a finite number", {"max_requests": 1, "window_seconds": nan, "max_tracked_keys": 0}),
            ("window_seconds must be > 0", {"max_requests": 1, "window_seconds": 0, "max_tracked_keys": 0}),
            ("max_tracked_keys must be an integer >= 1", {"max_requests": 1, "window_seconds": 1.0, "max_tracked_keys": 0, "backoff_base_seconds": nan}),
            ("backoff_base_seconds must be a finite number", {"max_requests": 1, "window_seconds": 1.0, "backoff_base_seconds": nan, "backoff_max_seconds": nan}),
            ("backoff_base_seconds must be >= 0", {"max_requests": 1, "window_seconds": 1.0, "backoff_base_seconds": -0.5, "backoff_max_seconds": -1.0}),
            ("backoff_max_seconds must be a finite number", {"max_requests": 1, "window_seconds": 1.0, "backoff_max_seconds": True}),
            ("backoff_max_seconds must be >= 0", {"max_requests": 1, "window_seconds": 1.0, "backoff_base_seconds": 0.0, "backoff_max_seconds": -1.0}),
            ("backoff_max_seconds must be >= backoff_base_seconds", {"max_requests": 1, "window_seconds": 1.0, "backoff_base_seconds": 3, "backoff_max_seconds": 2}),
        ]
        for message, kwargs in policy_cases:
            with self.subTest(message=message, kwargs=kwargs):
                self._assert_error(message, policy, **kwargs)
        # Equal backoff bounds are accepted and stored unchanged.
        ok = policy(max_requests=1, window_seconds=2, backoff_base_seconds=3, backoff_max_seconds=3)
        self.assertEqual((ok.window_seconds, ok.backoff_base_seconds, ok.backoff_max_seconds), (2, 3, 3))

    def test_check_and_reset_error_text_and_order(self) -> None:
        limiter = rate_limit_guard.SlidingWindowRateLimiter(rate_limit_guard.RateLimitPolicy(max_requests=2, window_seconds=5.0))
        cases = [
            ("rate limit key must be a non-empty string", (7,), {"cost": 0, "now": -1.0}),
            ("rate limit key must not contain a NUL byte", (" \x00 ",), {"cost": 0}),
            ("rate limit key must be a non-empty string", ("\t \n",), {"cost": 0}),
            ("rate limit key exceeds maximum length (256)", ("y" * 257,), {"cost": 0}),
            ("cost must be an integer >= 1", ("ok",), {"cost": 0, "now": -1.0}),
            ("now must be a finite number", ("ok",), {"now": float("nan")}),
            ("now must be >= 0", ("ok",), {"now": -0.001}),
        ]
        for message, args, kwargs in cases:
            with self.subTest(message=message):
                self._assert_error(message, limiter.check, *args, **kwargs)
        self.assertEqual(limiter.tracked_key_count, 0)
        self._assert_error("rate limit key must be a non-empty string", limiter.reset, "  ")
        self._assert_error("policy must be a RateLimitPolicy instance", rate_limit_guard.SlidingWindowRateLimiter, object())
        # A key of exactly MAX_KEY_LENGTH after stripping is accepted and normalized.
        self.assertEqual(limiter.check(" " + "z" * 256 + " ", now=0.0).key, "z" * 256)

    def test_full_decision_fields_for_allow_partial_release_and_backoff(self) -> None:
        policy = rate_limit_guard.RateLimitPolicy(max_requests=3, window_seconds=10.0, backoff_base_seconds=1.0, backoff_max_seconds=8.0)
        limiter = rate_limit_guard.SlidingWindowRateLimiter(policy)
        steps = [
            (" a ", 1, 0.0, (True, "a", 3, 2, 10.0, 0.0, 0, "allowed")),
            ("a", 1, 1.0, (True, "a", 3, 1, 9.0, 0.0, 0, "allowed")),
            ("a", 1, 2.0, (True, "a", 3, 0, 8.0, 0.0, 0, "allowed")),
            # Needs 2 slots: the second-oldest timestamp (1.0) frees them at 11.0.
            ("a", 2, 5.0, (False, "a", 3, 0, 5.0, 6.0, 1, "rate-limit-exceeded")),
            ("a", 4, 5.0, (False, "a", 3, 0, 10.0, 10.0, 2, "cost-exceeds-limit")),
            ("a", 1, 9.5, (False, "a", 3, 0, 0.5, 4.0, 3, "rate-limit-exceeded")),
            ("a", 1, 9.75, (False, "a", 3, 0, 0.25, 8.0, 4, "rate-limit-exceeded")),
            ("a", 1, 10.0, (True, "a", 3, 0, 1.0, 0.0, 0, "allowed")),
            # Backward clock skew: waits are measured from the earlier `now`, never pruned early.
            ("a", 3, 0.0, (False, "a", 3, 0, 11.0, 20.0, 1, "rate-limit-exceeded")),
            ("b", 3, 30.0, (True, "b", 3, 0, 10.0, 0.0, 0, "allowed")),
            ("b", 1, 45.0, (True, "b", 3, 2, 10.0, 0.0, 0, "allowed")),
            # Over budget with free slots left: `remaining` reports them (2), not 0.
            ("b", 3, 46.0, (False, "b", 3, 2, 9.0, 9.0, 1, "rate-limit-exceeded")),
        ]
        for key, cost, now, expected in steps:
            with self.subTest(key=key, cost=cost, now=now):
                decision = limiter.check(key, cost=cost, now=now)
                self.assertEqual(dataclasses.astuple(decision), expected)

    def test_headers_rounding_and_retry_after_floor(self) -> None:
        decision = rate_limit_guard.RateLimitDecision
        allowed = decision(True, "k", 5, -2, 2.1, 0.0, 0, "allowed")
        self.assertEqual(allowed.to_headers(), {"X-RateLimit-Limit": "5", "X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "3"})
        denied = decision(False, "k", 5, 0, -4.0, 0.2, 1, "rate-limit-exceeded")
        self.assertEqual(
            list(denied.to_headers().items()),
            [("X-RateLimit-Limit", "5"), ("X-RateLimit-Remaining", "0"), ("X-RateLimit-Reset", "0"), ("Retry-After", "1")],
        )
        self.assertEqual(decision(False, "k", 5, 0, 0.0, 7.01, 1, "x").to_headers()["Retry-After"], "8")

    def test_eviction_and_reset_forget_strikes_and_lru_touch(self) -> None:
        policy = rate_limit_guard.RateLimitPolicy(max_requests=1, window_seconds=100.0, max_tracked_keys=2, backoff_base_seconds=1.0, backoff_max_seconds=64.0)
        limiter = rate_limit_guard.SlidingWindowRateLimiter(policy)
        self.assertTrue(limiter.check("a", now=0.0).allowed)
        self.assertEqual(limiter.check("a", now=1.0).strikes, 1)
        self.assertEqual(limiter.check("a", now=2.0).strikes, 2)
        self.assertTrue(limiter.check("b", now=3.0).allowed)
        # Touching "a" makes "b" the least recently used key.
        self.assertEqual(limiter.check("a", now=4.0).strikes, 3)
        self.assertTrue(limiter.check("c", now=5.0).allowed)
        self.assertTrue(limiter.check("b", now=6.0).allowed)  # "b" was evicted, so its bucket is fresh.
        # "a" was evicted when "b" returned: bucket and strike count both start over.
        self.assertEqual(dataclasses.astuple(limiter.check("a", now=7.0)), (True, "a", 1, 0, 100.0, 0.0, 0, "allowed"))
        self.assertEqual(limiter.check("a", now=8.0).strikes, 1)
        limiter.reset(" a ")
        self.assertEqual(limiter.tracked_key_count, 1)
        self.assertTrue(limiter.check("a", now=9.0).allowed)
        self.assertEqual(limiter.check("a", now=10.0).strikes, 1)
        limiter.reset("never-seen")
        limiter.reset()
        self.assertEqual(limiter.tracked_key_count, 0)
        self.assertEqual(limiter.check("a", now=11.0).strikes, 0)

    def test_evicted_or_reset_key_restarts_strikes_even_when_first_return_is_denied(self) -> None:
        policy = rate_limit_guard.RateLimitPolicy(max_requests=1, window_seconds=100.0, max_tracked_keys=1)
        limiter = rate_limit_guard.SlidingWindowRateLimiter(policy)
        self.assertEqual([limiter.check("a", cost=2, now=0.0).strikes for _ in range(3)], [1, 2, 3])
        self.assertTrue(limiter.check("b", now=1.0).allowed)  # evicts "a"
        self.assertEqual(limiter.check("a", cost=2, now=2.0).strikes, 1)
        self.assertEqual(limiter.check("a", cost=2, now=3.0).strikes, 2)
        limiter.reset("a")
        self.assertEqual(limiter.check("a", cost=2, now=4.0).strikes, 1)
        limiter.reset()
        self.assertEqual(limiter.check("a", cost=2, now=5.0).strikes, 1)


if __name__ == "__main__":
    unittest.main()
