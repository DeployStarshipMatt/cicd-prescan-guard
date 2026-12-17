"""Unit tests for API Rate Limiting & Abuse Protection (NSA-RATE-01).

Limiter characterization tests live in test_rate_limit_guard_characterization.py;
CLI, run_prescan and installer integration tests live in test_rate_limit_guard_cli.py.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest

TESTS_DIR = Path(__file__).resolve().parent
ROOT = TESTS_DIR.parent
for _p in (str(ROOT), str(TESTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import rate_limit_guard  # noqa: E402
from rate_limit_guard_test_helpers import write_quota_config  # noqa: E402, F401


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
