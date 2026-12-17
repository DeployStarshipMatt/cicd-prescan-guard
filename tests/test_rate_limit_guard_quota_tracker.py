"""Unit and characterization tests for rate_limit_guard_quota_tracker.py.

Quota config loading and schema characterization tests live in test_rate_limit_guard_quota.py.
"""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

TESTS_DIR = Path(__file__).resolve().parent
ROOT = TESTS_DIR.parent
for _p in (str(ROOT), str(TESTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import rate_limit_guard  # noqa: E402
import rate_limit_guard_quota as quota  # noqa: E402
import rate_limit_guard_quota_tracker as quota_tracker  # noqa: E402


class TestScanQuotaTrackerAndRateCheck(unittest.TestCase):
    def test_check_file_rejects_invalid_size_and_enforces_file_count_once(self) -> None:
        tracker = quota_tracker.ScanQuotaTracker(quota.ScanQuotaConfig(max_files=2))
        for bad_size in (-1, True, "5"):
            with self.subTest(bad_size=bad_size), self.assertRaises(ValueError):
                tracker.check_file("a.py", bad_size)  # type: ignore[arg-type]

        self.assertEqual(tracker.check_file("a.py", 10), (True, None))
        self.assertEqual(tracker.check_file("b.py", 15), (True, None))
        allowed_3, match_3 = tracker.check_file("c.py", 20)
        self.assertFalse(allowed_3)
        self.assertIsNotNone(match_3)
        assert match_3 is not None
        self.assertEqual(match_3.rule_id, "NSA-RATE-01")
        self.assertEqual(match_3.category, "quota-max-files")
        self.assertEqual(match_3.file, "c.py")

        allowed_4, match_4 = tracker.check_file("d.py", 20)
        self.assertFalse(allowed_4)
        self.assertIsNone(match_4)
        self.assertEqual(tracker.files_scanned, 2)
        self.assertEqual(tracker.total_bytes_scanned, 25)

    def test_check_file_enforces_single_file_and_cumulative_byte_quotas(self) -> None:
        tracker = quota_tracker.ScanQuotaTracker(quota.ScanQuotaConfig(max_file_bytes=20, max_total_bytes=30))
        self.assertEqual(tracker.check_file("small.py", 20), (True, None))

        allowed_big, match_big = tracker.check_file("big.py", 21)
        self.assertFalse(allowed_big)
        self.assertIsNotNone(match_big)
        assert match_big is not None
        self.assertEqual(match_big.category, "quota-max-file-bytes")

        allowed_over, match_over = tracker.check_file("over.py", 15)
        self.assertFalse(allowed_over)
        self.assertIsNotNone(match_over)
        assert match_over is not None
        self.assertEqual(match_over.category, "quota-max-total-bytes")

        self.assertEqual(tracker.check_file("still_over.py", 1), (False, None))

    def test_check_line_length_counts_utf8_bytes(self) -> None:
        tracker = quota_tracker.ScanQuotaTracker(quota.ScanQuotaConfig(max_line_bytes=5))
        self.assertIsNone(tracker.check_line_length("a.py", 1, "hello"))
        match = tracker.check_line_length("a.py", 7, "\u00e9\u00e9\u00e9")
        self.assertIsNotNone(match)
        assert match is not None
        self.assertEqual(match.category, "quota-max-line-bytes")
        self.assertEqual(match.line, 7)

        unbounded = quota_tracker.ScanQuotaTracker(quota.ScanQuotaConfig())
        self.assertIsNone(unbounded.check_line_length("a.py", 1, "x" * 1000))

    def test_apply_findings_cap_truncates_and_appends_notice(self) -> None:
        tracker = quota_tracker.ScanQuotaTracker(quota.ScanQuotaConfig(max_findings=2))
        two = [{"id": 1}, {"id": 2}]
        self.assertIs(tracker.apply_findings_cap(two), two)

        four = [{"id": 1}, {"id": 2}, {"id": 3}, {"id": 4}]
        capped = tracker.apply_findings_cap(four, report_file="scan.json")
        self.assertEqual(len(capped), 3)
        self.assertEqual(capped[:2], [{"id": 1}, {"id": 2}])
        self.assertEqual(capped[2]["ruleId"], "NSA-RATE-01")
        self.assertEqual(capped[2]["file"], "scan.json")
        self.assertIn("omitted=2", capped[2]["message"])

    def test_check_invocation_rate_converts_denial_to_quota_match(self) -> None:
        limiter = rate_limit_guard.SlidingWindowRateLimiter(
            rate_limit_guard.RateLimitPolicy(max_requests=1, window_seconds=10.0, backoff_base_seconds=2.0)
        )
        d1, m1 = quota_tracker.check_invocation_rate("ci-runner", limiter, now=100.0)
        self.assertTrue(d1.allowed)
        self.assertIsNone(m1)

        d2, m2 = quota_tracker.check_invocation_rate("ci-runner", limiter, now=101.0)
        self.assertFalse(d2.allowed)
        self.assertIsNotNone(m2)
        assert m2 is not None
        self.assertEqual(m2.rule_id, "NSA-RATE-01")
        self.assertEqual(m2.file, quota.DEFAULT_QUOTA_FILE)
        self.assertIn("retryAfter=", m2.message)
        self.assertIn("strikes=1", m2.message)


class TestQuotaTrackerExactContracts(unittest.TestCase):
    """Pin exact tracker finding text, latch state, findings-cap notice, and rate denial text."""

    def test_exact_tracker_finding_text_and_latch_state(self) -> None:
        tracker = quota_tracker.ScanQuotaTracker(quota.ScanQuotaConfig(max_files=1, max_line_bytes=3))
        self.assertEqual(tracker.check_file("a", 5), (True, None))
        self.assertEqual(
            tracker.check_file("b", 1),
            (
                False,
                quota.QuotaMatch(
                    "NSA-RATE-01", "high", "quota-max-files", "b", 1,
                    "Scan file quota exceeded (maxFiles=1); remaining files skipped to prevent resource exhaustion (NSA-RATE-01).",
                ),
            ),
        )
        self.assertEqual(
            tracker.check_line_length("x", 4, "abcd"),
            quota.QuotaMatch(
                "NSA-RATE-01", "high", "quota-max-line-bytes", "x", 4,
                "Line length (4 bytes) exceeds maxLineBytes=3; line skipped to prevent regex CPU abuse (NSA-RATE-01).",
            ),
        )
        self.assertIsNone(tracker.check_line_length("x", 5, "abc"))

        bytes_tracker = quota_tracker.ScanQuotaTracker(quota.ScanQuotaConfig(max_file_bytes=10, max_total_bytes=15))
        results = [bytes_tracker.check_file(name, size) for name, size in (("a", 10), ("b", 11), ("c", 6), ("d", 0))]
        self.assertEqual(results[0], (True, None))
        self.assertEqual(
            results[1][1],
            quota.QuotaMatch(
                "NSA-RATE-01", "high", "quota-max-file-bytes", "b", 1,
                "File size (11 bytes) exceeds maxFileBytes=10; file skipped to prevent resource exhaustion (NSA-RATE-01).",
            ),
        )
        self.assertEqual(
            results[2][1],
            quota.QuotaMatch(
                "NSA-RATE-01", "high", "quota-max-total-bytes", "c", 1,
                "Cumulative scan byte quota exceeded (maxTotalBytes=15); "
                "remaining files skipped to prevent resource exhaustion (NSA-RATE-01).",
            ),
        )
        # Once the cumulative cap trips, even a zero-byte file is skipped silently.
        self.assertEqual(results[3], (False, None))
        self.assertEqual(
            (
                bytes_tracker.files_scanned,
                bytes_tracker.total_bytes_scanned,
                bytes_tracker.file_limit_exceeded,
                bytes_tracker.total_bytes_exceeded,
            ),
            (4, 10, False, True),
        )

    def test_exact_findings_cap_notice_and_rate_denial_text(self) -> None:
        capped = quota_tracker.ScanQuotaTracker(quota.ScanQuotaConfig(max_findings=1)).apply_findings_cap([{"a": 1}, {"b": 2}, {"c": 3}])
        self.assertEqual(
            capped,
            [
                {"a": 1},
                {
                    "ruleId": "NSA-RATE-01",
                    "severity": "high",
                    "file": quota.DEFAULT_QUOTA_FILE,
                    "line": 1,
                    "message": "Findings cap exceeded (maxFindings=1, omitted=2); output truncated to prevent report abuse (NSA-RATE-01).",
                },
            ],
        )

        limiter = rate_limit_guard.SlidingWindowRateLimiter(rate_limit_guard.RateLimitPolicy(max_requests=1, window_seconds=2.5))
        quota_tracker.check_invocation_rate("k", limiter, now=10.0)
        decision, match = quota_tracker.check_invocation_rate("k", limiter, now=10.2)
        self.assertFalse(decision.allowed)
        self.assertEqual(
            match,
            quota.QuotaMatch(
                "NSA-RATE-01", "high", "rate-limit-exceeded", quota.DEFAULT_QUOTA_FILE, 1,
                "API/scan rate limit exceeded for 'k' (limit=1/2.5s, retryAfter=3s, strikes=1) (NSA-RATE-01).",
            ),
        )


class TestQuotaTrackerCharacterization(unittest.TestCase):
    """Pin quota tracker boundary semantics, precedence, state invariants, and rate checks."""

    def test_initial_state_and_unbounded_tracking(self) -> None:
        cfg = quota.ScanQuotaConfig()
        tracker = quota_tracker.ScanQuotaTracker(cfg)
        self.assertIs(tracker.config, cfg)
        self.assertEqual(
            (tracker.files_scanned, tracker.total_bytes_scanned, tracker.file_limit_exceeded, tracker.total_bytes_exceeded),
            (0, 0, False, False),
        )
        self.assertEqual(tracker.check_file("empty.py", 0), (True, None))
        self.assertEqual(tracker.check_file("large.py", 1_000_000), (True, None))
        self.assertEqual((tracker.files_scanned, tracker.total_bytes_scanned), (2, 1_000_000))
        self.assertEqual((tracker.file_limit_exceeded, tracker.total_bytes_exceeded), (False, False))

    def test_invalid_size_bytes_raises_before_mutating_state_or_checking_caps(self) -> None:
        tracker = quota_tracker.ScanQuotaTracker(quota.ScanQuotaConfig(max_files=1))
        self.assertEqual(tracker.check_file("a.py", 4), (True, None))
        # Trip max_files first so file_limit_exceeded is latched.
        allowed, match = tracker.check_file("b.py", 1)
        self.assertFalse(allowed)
        self.assertIsNotNone(match)

        for bad_size in (-100, -1, False, True, 0.0, 1.5, "0", None):
            with self.subTest(bad_size=bad_size):
                with self.assertRaisesRegex(ValueError, r"^size_bytes must be an integer >= 0$"):
                    tracker.check_file("c.py", bad_size)  # type: ignore[arg-type]

        self.assertEqual(
            (tracker.files_scanned, tracker.total_bytes_scanned, tracker.file_limit_exceeded, tracker.total_bytes_exceeded),
            (1, 4, True, False),
        )

    def test_check_file_quota_precedence_and_repeat_per_file_reporting(self) -> None:
        # Per-file byte cap beats cumulative byte cap and does not latch total_bytes_exceeded.
        tracker = quota_tracker.ScanQuotaTracker(quota.ScanQuotaConfig(max_files=4, max_file_bytes=10, max_total_bytes=12))
        for name in ("big1.py", "big2.py"):
            allowed, match = tracker.check_file(name, 20)
            self.assertFalse(allowed)
            self.assertIsNotNone(match)
            assert match is not None
            self.assertEqual(match.category, "quota-max-file-bytes")
            self.assertEqual(match.file, name)
        self.assertEqual(
            (tracker.files_scanned, tracker.total_bytes_scanned, tracker.file_limit_exceeded, tracker.total_bytes_exceeded),
            (2, 0, False, False),
        )

        # Exact cumulative boundary is allowed; next file exceeding cumulative cap latches once.
        self.assertEqual(tracker.check_file("ok1.py", 10), (True, None))
        self.assertEqual(tracker.check_file("ok2.py", 2), (True, None))
        self.assertEqual((tracker.files_scanned, tracker.total_bytes_scanned), (4, 12))

        # File-count cap beats both byte caps when files_scanned reaches max_files.
        allowed_over, match_over = tracker.check_file("fifth.py", 999)
        self.assertFalse(allowed_over)
        self.assertIsNotNone(match_over)
        assert match_over is not None
        self.assertEqual(match_over.category, "quota-max-files")
        self.assertTrue(tracker.file_limit_exceeded)
        self.assertFalse(tracker.total_bytes_exceeded)
        self.assertEqual(tracker.files_scanned, 4)

    def test_check_line_length_handles_empty_exact_boundary_and_lone_surrogates(self) -> None:
        tracker = quota_tracker.ScanQuotaTracker(quota.ScanQuotaConfig(max_line_bytes=4))
        self.assertIsNone(tracker.check_line_length("a.py", 1, ""))
        # 4-byte UTF-8 sequence (emoji) is exactly at limit.
        self.assertIsNone(tracker.check_line_length("a.py", 2, "\U0001f600"))
        # Lone surrogates are ignored by utf-8(errors="ignore") instead of raising UnicodeEncodeError.
        self.assertIsNone(tracker.check_line_length("a.py", 3, "\ud800" * 10 + "abcd"))
        over = tracker.check_line_length("a.py", 9, "\U0001f600x")
        self.assertEqual(
            over,
            quota.QuotaMatch(
                "NSA-RATE-01",
                "high",
                "quota-max-line-bytes",
                "a.py",
                9,
                "Line length (5 bytes) exceeds maxLineBytes=4; line skipped to prevent regex CPU abuse (NSA-RATE-01).",
            ),
        )

    def test_apply_findings_cap_preserves_input_list_and_unbounded_identity(self) -> None:
        unbounded = quota_tracker.ScanQuotaTracker(quota.ScanQuotaConfig())
        items = [{"id": 1}, {"id": 2}]
        self.assertIs(unbounded.apply_findings_cap(items), items)

        bounded = quota_tracker.ScanQuotaTracker(quota.ScanQuotaConfig(max_findings=2))
        empty: list[dict] = []
        self.assertIs(bounded.apply_findings_cap(empty), empty)

        original = [{"id": 1}, {"id": 2}, {"id": 3}]
        capped = bounded.apply_findings_cap(original)
        self.assertIsNot(capped, original)
        self.assertEqual(original, [{"id": 1}, {"id": 2}, {"id": 3}])
        self.assertEqual(len(capped), 3)
        self.assertEqual(capped[:2], [{"id": 1}, {"id": 2}])
        self.assertEqual(capped[2]["file"], quota.DEFAULT_QUOTA_FILE)
        self.assertEqual(capped[2]["line"], 1)
        self.assertIn("maxFindings=2, omitted=1", capped[2]["message"])

    def test_check_invocation_rate_forwards_cost_rounds_retry_and_formats_window(self) -> None:
        limiter = rate_limit_guard.SlidingWindowRateLimiter(
            rate_limit_guard.RateLimitPolicy(
                max_requests=2,
                window_seconds=10.0,
                backoff_base_seconds=0.0,
                backoff_max_seconds=0.0,
            )
        )
        # Cost > limit reports cost-exceeds-limit and integer window formatting (:g -> 10s).
        d_cost, m_cost = quota_tracker.check_invocation_rate("job", limiter, cost=3, now=5.0)
        self.assertFalse(d_cost.allowed)
        self.assertEqual(
            m_cost,
            quota.QuotaMatch(
                "NSA-RATE-01",
                "high",
                "cost-exceeds-limit",
                quota.DEFAULT_QUOTA_FILE,
                1,
                "API/scan rate limit exceeded for 'job' (limit=2/10s, retryAfter=10s, strikes=1) (NSA-RATE-01).",
            ),
        )

        # Tiny remaining retry delay clamps up to retryAfter=1s.
        d_ok, m_ok = quota_tracker.check_invocation_rate("job2", limiter, cost=2, now=10.0)
        self.assertTrue(d_ok.allowed)
        self.assertIsNone(m_ok)
        d_tiny, m_tiny = quota_tracker.check_invocation_rate("job2", limiter, cost=1, now=19.99)
        self.assertFalse(d_tiny.allowed)
        self.assertEqual(
            m_tiny,
            quota.QuotaMatch(
                "NSA-RATE-01",
                "high",
                "rate-limit-exceeded",
                quota.DEFAULT_QUOTA_FILE,
                1,
                "API/scan rate limit exceeded for 'job2' (limit=2/10s, retryAfter=1s, strikes=1) (NSA-RATE-01).",
            ),
        )

    def test_tracker_helpers_and_acyclic_rate_limit_import(self) -> None:
        import ast
        from typing import get_type_hints

        # Tracker module must not statically import rate_limit_guard (prevents circular edge).
        tracker_src = Path(quota_tracker.__file__).read_text(encoding="utf-8")
        tree = ast.parse(tracker_src)
        imported_modules: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported_modules.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported_modules.add(node.module.split(".")[0])
        self.assertNotIn("rate_limit_guard", imported_modules)
        self.assertIn("return", get_type_hints(quota_tracker.check_invocation_rate))

        # Helper boundary checks: 0, positive, negative, bool, lone surrogates, and retry clamping.
        self.assertEqual(quota_tracker._validate_size_bytes(0), 0)
        self.assertEqual(quota_tracker._validate_size_bytes(42), 42)
        for bad in (-1, True, False, 1.0, "1"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                quota_tracker._validate_size_bytes(bad)

        self.assertEqual(quota_tracker._utf8_byte_length(""), 0)
        self.assertEqual(quota_tracker._utf8_byte_length("\u00e9\ud800"), 2)

        sample = quota.QuotaMatch("NSA-RATE-01", "high", "quota-max-findings", "r.json", 1, "truncated")
        self.assertEqual(
            quota_tracker._finding_dict(sample),
            {"ruleId": "NSA-RATE-01", "severity": "high", "file": "r.json", "line": 1, "message": "truncated"},
        )

        zero_retry = rate_limit_guard.RateLimitDecision(
            allowed=False,
            key="api",
            limit=5,
            remaining=0,
            reset_after_seconds=0.0,
            retry_after_seconds=0.0,
            strikes=2,
            reason="rate-limit-exceeded",
        )
        self.assertEqual(
            quota_tracker._rate_limit_denial_match(zero_retry, 60.0),
            quota.QuotaMatch(
                "NSA-RATE-01",
                "high",
                "rate-limit-exceeded",
                quota.DEFAULT_QUOTA_FILE,
                1,
                "API/scan rate limit exceeded for 'api' (limit=5/60s, retryAfter=1s, strikes=2) (NSA-RATE-01).",
            ),
        )


if __name__ == "__main__":
    unittest.main()
