"""Unit tests for API Rate Limiting & Abuse Protection (NSA-RATE-01).

CLI, run_prescan and installer integration tests live in test_rate_limit_guard_cli.py.
"""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

import rate_limit_guard  # noqa: E402


def write_quota_config(directory: Path, payload: dict[str, object] | str, filename: str = rate_limit_guard.DEFAULT_QUOTA_FILE) -> Path:
    """Write a JSON quota configuration file (dict or raw text) and return its path."""
    cfg_path = directory / filename
    cfg_path.write_text(payload if isinstance(payload, str) else json.dumps(payload), encoding="utf-8")
    return cfg_path


class TestBackoffAndPolicyValidation(unittest.TestCase):
    def test_compute_backoff_seconds_boundaries_and_overflow_cap(self) -> None:
        self.assertEqual(rate_limit_guard.compute_backoff_seconds(0, base_seconds=1.0, max_seconds=30.0), 0.0)
        self.assertEqual(rate_limit_guard.compute_backoff_seconds(1, base_seconds=1.0, max_seconds=30.0), 1.0)
        self.assertEqual(rate_limit_guard.compute_backoff_seconds(2, base_seconds=1.0, max_seconds=30.0), 2.0)
        self.assertEqual(rate_limit_guard.compute_backoff_seconds(3, base_seconds=1.0, max_seconds=30.0), 4.0)
        self.assertEqual(rate_limit_guard.compute_backoff_seconds(10, base_seconds=1.0, max_seconds=30.0), 30.0)
        # Huge attempt must cap cleanly without OverflowError.
        self.assertEqual(rate_limit_guard.compute_backoff_seconds(10_000, base_seconds=1.0, max_seconds=30.0), 30.0)
        self.assertEqual(rate_limit_guard.compute_backoff_seconds(3, base_seconds=0.0, max_seconds=10.0), 0.0)

    def test_compute_backoff_and_policy_reject_invalid_types_and_bounds(self) -> None:
        with self.assertRaises(ValueError):
            rate_limit_guard.compute_backoff_seconds(-1)
        with self.assertRaises(ValueError):
            rate_limit_guard.compute_backoff_seconds(True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            rate_limit_guard.compute_backoff_seconds(1, base_seconds=10.0, max_seconds=5.0)
        with self.assertRaises(ValueError):
            rate_limit_guard.compute_backoff_seconds(1, base_seconds=float("nan"))

        bad_policies = [
            {"max_requests": 0, "window_seconds": 10.0},
            {"max_requests": -2, "window_seconds": 10.0},
            {"max_requests": True, "window_seconds": 10.0},
            {"max_requests": 5, "window_seconds": 0.0},
            {"max_requests": 5, "window_seconds": float("inf")},
            {"max_requests": 5, "window_seconds": False},
            {"max_requests": 5, "window_seconds": 10.0, "max_tracked_keys": 0},
            {"max_requests": 5, "window_seconds": 10.0, "backoff_base_seconds": -1.0},
            {"max_requests": 5, "window_seconds": 10.0, "backoff_base_seconds": 10.0, "backoff_max_seconds": 2.0},
        ]
        for kwargs in bad_policies:
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                rate_limit_guard.RateLimitPolicy(**kwargs)  # type: ignore[arg-type]


class TestSlidingWindowRateLimiter(unittest.TestCase):
    def test_window_allowance_denial_headers_strikes_and_recovery(self) -> None:
        policy = rate_limit_guard.RateLimitPolicy(
            max_requests=2,
            window_seconds=10.0,
            backoff_base_seconds=1.0,
            backoff_max_seconds=8.0,
        )
        limiter = rate_limit_guard.SlidingWindowRateLimiter(policy)

        d1 = limiter.check("client-a", now=100.0)
        self.assertTrue(d1.allowed)
        self.assertEqual(d1.remaining, 1)
        self.assertEqual(d1.strikes, 0)
        self.assertEqual(d1.to_headers()["X-RateLimit-Limit"], "2")
        self.assertEqual(d1.to_headers()["X-RateLimit-Remaining"], "1")
        self.assertNotIn("Retry-After", d1.to_headers())

        # Same-timestamp burst fills remaining slot.
        d2 = limiter.check("client-a", now=100.0)
        self.assertTrue(d2.allowed)
        self.assertEqual(d2.remaining, 0)

        # Third request in same window is denied with Retry-After and strike 1.
        d3 = limiter.check("client-a", now=101.0)
        self.assertFalse(d3.allowed)
        self.assertEqual(d3.strikes, 1)
        self.assertEqual(d3.reason, "rate-limit-exceeded")
        self.assertGreaterEqual(d3.retry_after_seconds, 9.0)
        headers = d3.to_headers()
        self.assertEqual(headers["X-RateLimit-Remaining"], "0")
        self.assertEqual(headers["Retry-After"], "9")

        # Repeated denial increments strikes.
        d4 = limiter.check("client-a", now=102.0)
        self.assertFalse(d4.allowed)
        self.assertEqual(d4.strikes, 2)

        # After window elapses, requests succeed again and strikes reset.
        d5 = limiter.check("client-a", now=110.0)
        self.assertTrue(d5.allowed)
        self.assertEqual(d5.remaining, 1)
        self.assertEqual(d5.strikes, 0)

    def test_cost_over_limit_clock_skew_lru_eviction_and_reset(self) -> None:
        policy = rate_limit_guard.RateLimitPolicy(
            max_requests=3,
            window_seconds=10.0,
            max_tracked_keys=2,
            backoff_base_seconds=0.5,
            backoff_max_seconds=4.0,
        )
        limiter = rate_limit_guard.SlidingWindowRateLimiter(policy)

        # Cost > limit is denied deterministically.
        over = limiter.check("k1", cost=4, now=50.0)
        self.assertFalse(over.allowed)
        self.assertEqual(over.reason, "cost-exceeds-limit")
        self.assertEqual(over.strikes, 1)

        # Multi-unit cost consumption + minor backward clock skew never produces negative waits.
        ok = limiter.check("k1", cost=2, now=50.0)
        self.assertTrue(ok.allowed)
        self.assertEqual(ok.remaining, 1)
        skewed = limiter.check("k1", cost=2, now=49.0)
        self.assertFalse(skewed.allowed)
        self.assertGreaterEqual(skewed.retry_after_seconds, 0.0)
        self.assertGreaterEqual(skewed.reset_after_seconds, 0.0)

        # Bounded key table evicts least-recently-used key when full.
        self.assertTrue(limiter.check("k2", now=51.0).allowed)
        self.assertEqual(limiter.tracked_key_count, 2)
        self.assertTrue(limiter.check("k3", now=52.0).allowed)
        self.assertEqual(limiter.tracked_key_count, 2)
        # k1 was evicted so it gets a fresh bucket.
        fresh_k1 = limiter.check("k1", cost=3, now=52.0)
        self.assertTrue(fresh_k1.allowed)
        self.assertEqual(fresh_k1.remaining, 0)

        limiter.reset("k1")
        self.assertTrue(limiter.check("k1", cost=3, now=52.0).allowed)
        limiter.reset()
        self.assertEqual(limiter.tracked_key_count, 0)

    def test_rejects_malformed_keys_cost_and_now(self) -> None:
        limiter = rate_limit_guard.SlidingWindowRateLimiter(rate_limit_guard.RateLimitPolicy(max_requests=2, window_seconds=5.0))
        for bad_key in ("", "   ", "bad\x00key", "x" * 257, 123, None):
            with self.assertRaises(ValueError):
                limiter.check(bad_key, now=1.0)  # type: ignore[arg-type]
        for bad_cost in (0, -1, True, False, 1.5):
            with self.assertRaises(ValueError):
                limiter.check("ok", cost=bad_cost, now=1.0)  # type: ignore[arg-type]
        for bad_now in (-1.0, float("nan"), float("inf"), True):
            with self.assertRaises(ValueError):
                limiter.check("ok", now=bad_now)  # type: ignore[arg-type]

    def test_thread_safety_enforces_exact_cap_under_concurrency(self) -> None:
        limiter = rate_limit_guard.SlidingWindowRateLimiter(rate_limit_guard.RateLimitPolicy(max_requests=5, window_seconds=60.0))
        results: list[bool] = []
        results_lock = threading.Lock()
        barrier = threading.Barrier(12)

        def worker() -> None:
            barrier.wait()
            decision = limiter.check("shared-key", now=10.0)
            with results_lock:
                results.append(decision.allowed)

        threads = [threading.Thread(target=worker) for _ in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(results.count(True), 5)
        self.assertEqual(results.count(False), 7)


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


class TestQuotaConfigLoadingAndTracker(unittest.TestCase):
    def _assert_denied_category(self, result: tuple[bool, rate_limit_guard.QuotaMatch | None], category: str) -> None:
        allowed, match = result
        self.assertFalse(allowed)
        self.assertIsNotNone(match)
        assert match is not None
        self.assertEqual(match.category, category)

    def test_load_quota_config_valid_and_build_limiter(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = write_quota_config(
                Path(td),
                {
                    "maxFiles": 10,
                    "maxFileBytes": 2048,
                    "maxTotalBytes": 8192,
                    "maxLineBytes": 512,
                    "maxFindings": 25,
                    "rateLimit": {
                        "maxRequests": 4,
                        "windowSeconds": 30,
                        "maxTrackedKeys": 64,
                        "backoffBaseSeconds": 0.5,
                        "backoffMaxSeconds": 10,
                    },
                },
            )
            cfg = rate_limit_guard.load_quota_config(cfg_path)
            self.assertFalse(cfg.is_empty)
            self.assertEqual(cfg.max_files, 10)
            self.assertEqual(cfg.max_file_bytes, 2048)
            self.assertEqual(cfg.max_total_bytes, 8192)
            self.assertEqual(cfg.max_line_bytes, 512)
            self.assertEqual(cfg.max_findings, 25)
            limiter = rate_limit_guard.build_rate_limiter(cfg)
            self.assertIsNotNone(limiter)
            assert limiter is not None
            self.assertEqual(limiter.policy.max_requests, 4)

    def test_load_quota_config_fails_closed_on_invalid_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with self.assertRaises(ValueError):
                rate_limit_guard.load_quota_config(root / "missing.json")
            with self.assertRaises(ValueError):
                rate_limit_guard.load_quota_config(Path("bad\x00path.json"))
            (root / "dir.json").mkdir()
            with self.assertRaises(ValueError):
                rate_limit_guard.load_quota_config(root / "dir.json")

            bad_payloads = [
                "{invalid",
                "[]",
                json.dumps({"maxFile": 5}),
                json.dumps({"maxFiles": 0}),
                json.dumps({"maxFiles": -3}),
                json.dumps({"maxFiles": True}),
                json.dumps({"maxFileBytes": "1024"}),
                json.dumps({"rateLimit": "bad"}),
                json.dumps({"rateLimit": {"maxRequests": 5}}),
                json.dumps({"rateLimit": {"maxRequests": 5, "windowSeconds": 10, "unknown": 1}}),
                json.dumps({"rateLimit": {"maxRequests": True, "windowSeconds": 10}}),
                json.dumps({"rateLimit": {"maxRequests": 5, "windowSeconds": 0}}),
            ]
            for idx, payload in enumerate(bad_payloads):
                p = write_quota_config(root, payload, filename=f"bad_{idx}.json")
                with self.subTest(payload=payload), self.assertRaises(ValueError):
                    rate_limit_guard.load_quota_config(p)

    def test_tracker_enforces_file_byte_total_line_and_findings_caps(self) -> None:
        cfg = rate_limit_guard.ScanQuotaConfig(
            max_files=2,
            max_file_bytes=100,
            max_total_bytes=120,
            max_line_bytes=16,
            max_findings=2,
        )
        tracker = rate_limit_guard.ScanQuotaTracker(cfg)

        # File 1: ok (80 bytes)
        self.assertEqual(tracker.check_file("a.py", 80), (True, None))
        # File 2: exceeds maxFileBytes (150 > 100) -> skipped with match
        self._assert_denied_category(tracker.check_file("big.py", 150), "quota-max-file-bytes")
        # File 3: exceeds maxFiles (2 scanned already) -> breach reported once, subsequent files still denied
        self._assert_denied_category(tracker.check_file("c.py", 10), "quota-max-files")
        self.assertEqual(tracker.check_file("d.py", 10), (False, None))

        # Total bytes cap stops further reads cleanly.
        total_tracker = rate_limit_guard.ScanQuotaTracker(rate_limit_guard.ScanQuotaConfig(max_total_bytes=50))
        self.assertEqual(total_tracker.check_file("f1.py", 40), (True, None))
        self._assert_denied_category(total_tracker.check_file("f2.py", 20), "quota-max-total-bytes")
        self.assertEqual(total_tracker.check_file("f3.py", 1), (False, None))

        # Multibyte UTF-8 line length check
        self.assertIsNone(tracker.check_line_length("a.py", 1, "short line"))
        lm = tracker.check_line_length("a.py", 2, "é" * 10)  # 20 UTF-8 bytes > 16
        self.assertIsNotNone(lm)
        assert lm is not None
        self.assertEqual(lm.category, "quota-max-line-bytes")

        # Findings cap truncates and appends one NSA-RATE-01 summary finding.
        raw_findings = [{"ruleId": "NSA-TLS-01", "severity": "high", "file": "x.py", "line": i, "message": "m"} for i in range(1, 6)]
        capped = tracker.apply_findings_cap(raw_findings)
        self.assertEqual(len(capped), 3)
        self.assertEqual(capped[-1]["ruleId"], "NSA-RATE-01")
        self.assertIn("omitted=3", capped[-1]["message"])

        with self.assertRaises(ValueError):
            tracker.check_file("neg.py", -1)
        with self.assertRaises(ValueError):
            tracker.check_file("bool.py", True)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
