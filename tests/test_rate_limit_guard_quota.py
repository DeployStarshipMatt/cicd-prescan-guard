"""Unit and characterization tests for rate_limit_guard_quota.py."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from test_rate_limit_guard import write_quota_config  # noqa: E402
import rate_limit_guard  # noqa: E402
import rate_limit_guard_quota as quota  # noqa: E402
import rate_limit_guard_quota_tracker as quota_tracker  # noqa: E402


def _load(path: Path) -> quota.ScanQuotaConfig:
    return quota.load_quota_config_with_validators(
        path,
        policy_cls=rate_limit_guard.RateLimitPolicy,
        require_positive_int=rate_limit_guard._require_positive_int,
        require_finite_number=rate_limit_guard._require_finite_number,
    )


class TestScanQuotaConfigLoading(unittest.TestCase):
    def test_is_empty_reflects_limits_and_rate_limit(self) -> None:
        self.assertTrue(quota.ScanQuotaConfig().is_empty)
        self.assertFalse(quota.ScanQuotaConfig(max_files=1).is_empty)
        self.assertFalse(quota.ScanQuotaConfig(max_file_bytes=64).is_empty)
        self.assertFalse(quota.ScanQuotaConfig(max_total_bytes=128).is_empty)
        self.assertFalse(quota.ScanQuotaConfig(max_line_bytes=80).is_empty)
        self.assertFalse(quota.ScanQuotaConfig(max_findings=5).is_empty)
        policy = rate_limit_guard.RateLimitPolicy(max_requests=2, window_seconds=10.0)
        self.assertFalse(quota.ScanQuotaConfig(rate_limit=policy).is_empty)

    def test_loads_valid_config_with_all_fields_and_rate_limit_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = write_quota_config(
                Path(tmp),
                {
                    "maxFiles": 12,
                    "maxFileBytes": 2048,
                    "maxTotalBytes": 8192,
                    "maxLineBytes": 256,
                    "maxFindings": 15,
                    "rateLimit": {
                        "maxRequests": 4,
                        "windowSeconds": 30,
                    },
                },
                filename=quota.DEFAULT_QUOTA_FILE,
            )
            cfg = _load(cfg_path)
            self.assertFalse(cfg.is_empty)
            self.assertEqual(cfg.max_files, 12)
            self.assertEqual(cfg.max_file_bytes, 2048)
            self.assertEqual(cfg.max_total_bytes, 8192)
            self.assertEqual(cfg.max_line_bytes, 256)
            self.assertEqual(cfg.max_findings, 15)
            self.assertEqual(cfg.source_path, str(cfg_path))
            self.assertIsNotNone(cfg.rate_limit)
            assert cfg.rate_limit is not None
            self.assertEqual(cfg.rate_limit.max_requests, 4)
            self.assertEqual(cfg.rate_limit.window_seconds, 30.0)
            self.assertEqual(cfg.rate_limit.max_tracked_keys, 1024)
            self.assertEqual(cfg.rate_limit.backoff_base_seconds, 1.0)
            self.assertEqual(cfg.rate_limit.backoff_max_seconds, 60.0)

    def test_rejects_malformed_paths_json_unknown_keys_and_bad_rate_limit(self) -> None:
        with self.assertRaises(ValueError):
            _load(Path("/tmp/bad\x00.json"))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(ValueError):
                _load(root / "missing.json")

            for name, payload in (
                ("bad.json", "{not-json"),
                ("arr.json", "[1, 2]"),
                ("unknown_top.json", {"maxFiles": 5, "extraKey": 1}),
                ("bad_field.json", {"maxFiles": True}),
            ):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    _load(write_quota_config(root, payload, filename=name))

            for rate_payload in (
                "not-a-dict",
                {"maxRequests": 1, "windowSeconds": 10, "bogus": 2},
                {"maxRequests": 1},
                {"maxRequests": 0, "windowSeconds": 10},
                {"maxRequests": 2, "windowSeconds": 0},
            ):
                rl_path = write_quota_config(root, {"rateLimit": rate_payload}, filename="rl.json")
                with self.subTest(rate_payload=rate_payload), self.assertRaises(ValueError):
                    _load(rl_path)

    def test_default_quota_config_path_handles_absent_regular_and_broken_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertIsNone(quota.default_quota_config_path(root))

            broken = root / quota.DEFAULT_QUOTA_FILE
            os.symlink(root / "nonexistent-target.json", broken)
            self.assertEqual(quota.default_quota_config_path(root), broken)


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


class TestQuotaExactContracts(unittest.TestCase):
    """Pin exact error text, validation order, defaults, and finding text."""

    def _error_for(self, payload: dict) -> str:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = write_quota_config(Path(tmp), payload, filename="c.json")
            with self.assertRaises(ValueError) as ctx:
                _load(cfg_path)
            return str(ctx.exception).replace(str(cfg_path), "<CFG>")

    def test_exact_error_messages_and_first_failure_wins(self) -> None:
        cases = (
            # Top-level limits are validated in declaration order: maxFiles before maxFindings.
            ({"maxFiles": 0, "maxFindings": 0}, "invalid quota field 'maxFiles' in <CFG>: maxFiles must be an integer >= 1"),
            # rateLimit is validated before any top-level limit.
            (
                {"maxFindings": -1, "rateLimit": {"maxRequests": 0, "windowSeconds": 1}},
                "invalid rateLimit policy in <CFG>: rateLimit.maxRequests must be an integer >= 1",
            ),
            ({"maxFileBytes": "x"}, "invalid quota field 'maxFileBytes' in <CFG>: maxFileBytes must be an integer >= 1"),
            ({"maxTotalBytes": 0}, "invalid quota field 'maxTotalBytes' in <CFG>: maxTotalBytes must be an integer >= 1"),
            ({"maxLineBytes": 1.5}, "invalid quota field 'maxLineBytes' in <CFG>: maxLineBytes must be an integer >= 1"),
            (
                {"rateLimit": {"maxRequests": 1, "windowSeconds": 1, "maxTrackedKeys": 0}},
                "invalid rateLimit policy in <CFG>: rateLimit.maxTrackedKeys must be an integer >= 1",
            ),
            (
                {"rateLimit": {"maxRequests": 1, "windowSeconds": 1, "backoffBaseSeconds": -1}},
                "invalid rateLimit policy in <CFG>: rateLimit.backoffBaseSeconds must be >= 0",
            ),
            (
                {"rateLimit": {"maxRequests": 1, "windowSeconds": 1, "backoffMaxSeconds": "5"}},
                "invalid rateLimit policy in <CFG>: rateLimit.backoffMaxSeconds must be a finite number",
            ),
            (
                {"rateLimit": {"maxRequests": 1, "windowSeconds": 1, "backoffBaseSeconds": 5, "backoffMaxSeconds": 2}},
                "invalid rateLimit policy in <CFG>: backoff_max_seconds must be >= backoff_base_seconds",
            ),
            ({"rateLimit": {"windowSeconds": 1}}, "quota field 'rateLimit' in <CFG> requires 'maxRequests' and 'windowSeconds'"),
            ({"rateLimit": []}, "quota field 'rateLimit' in <CFG> must be a JSON object"),
            ({"rateLimit": {"maxRequests": 1, "windowSeconds": 1, "z": 1, "a": 2}}, "unknown rateLimit field(s) in <CFG>: a, z"),
            ({"zeta": 1, "alpha": 2}, "unknown quota config field(s) in <CFG>: alpha, zeta"),
        )
        for payload, expected in cases:
            with self.subTest(payload=payload):
                self.assertEqual(self._error_for(payload), expected)

    def test_top_level_limits_fail_in_documented_order(self) -> None:
        order = ("maxFiles", "maxFileBytes", "maxTotalBytes", "maxLineBytes", "maxFindings")
        for index, key in enumerate(order):
            # Every key from `index` onward is invalid; the earliest one must be reported.
            payload = {later: 0 for later in reversed(order[index:])}
            with self.subTest(first_invalid=key):
                self.assertEqual(
                    self._error_for(payload),
                    f"invalid quota field '{key}' in <CFG>: {key} must be an integer >= 1",
                )

    def test_limit_field_table_matches_allowed_keys_and_config_fields(self) -> None:
        import dataclasses

        json_keys = {key for _field, key in quota._LIMIT_FIELDS}
        self.assertEqual(json_keys | {"rateLimit"}, set(quota._ALLOWED_TOP_KEYS))
        config_fields = {f.name for f in dataclasses.fields(quota.ScanQuotaConfig)}
        self.assertEqual({field for field, _key in quota._LIMIT_FIELDS} | {"rate_limit", "source_path"}, config_fields)

    def test_null_fields_are_unset_and_rate_limit_defaults_follow_backoff_base(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            empty = _load(write_quota_config(root, {"maxFiles": None, "rateLimit": None}, filename="n.json"))
            self.assertTrue(empty.is_empty)

            cases = (
                # backoffMaxSeconds defaults to max(60, backoffBaseSeconds).
                ({"backoffBaseSeconds": 90}, (1024, 90.0, 90.0)),
                ({"backoffBaseSeconds": 0, "maxTrackedKeys": None}, (1024, 0.0, 60.0)),
                ({"backoffBaseSeconds": 0, "backoffMaxSeconds": 0, "maxTrackedKeys": 7}, (7, 0.0, 0.0)),
                ({"backoffBaseSeconds": None, "backoffMaxSeconds": None}, (1024, 1.0, 60.0)),
            )
            for extra, (keys, base, cap) in cases:
                with self.subTest(extra=extra):
                    section = {"maxRequests": 3, "windowSeconds": 2.5, **extra}
                    cfg = _load(write_quota_config(root, {"rateLimit": section}, filename="r.json"))
                    assert cfg.rate_limit is not None
                    self.assertEqual(
                        (cfg.rate_limit.max_tracked_keys, cfg.rate_limit.backoff_base_seconds, cfg.rate_limit.backoff_max_seconds),
                        (keys, base, cap),
                    )
                    self.assertEqual((cfg.rate_limit.max_requests, cfg.rate_limit.window_seconds), (3, 2.5))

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


class TestQuotaConfigCharacterization(unittest.TestCase):
    """Pin quota config loader I/O errors, schema boundaries, and helper contracts."""

    def test_load_rejects_nul_missing_directory_broken_symlink_unreadable_and_non_object_json(self) -> None:
        with self.assertRaisesRegex(ValueError, r"^quota config path contains a NUL byte$"):
            _load(Path("/tmp/bad\x00.json"))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            missing = root / "missing.json"
            with self.assertRaisesRegex(ValueError, rf"^quota config file does not exist: {re.escape(str(missing))}$"):
                _load(missing)

            directory = root / "dir.json"
            directory.mkdir()
            with self.assertRaisesRegex(ValueError, rf"^quota config file does not exist: {re.escape(str(directory))}$"):
                _load(directory)

            broken = root / "broken.json"
            os.symlink(root / "target-does-not-exist.json", broken)
            with self.assertRaisesRegex(ValueError, rf"^quota config file does not exist: {re.escape(str(broken))}$"):
                _load(broken)

            unreadable = write_quota_config(root, {"maxFiles": 1}, filename="unreadable.json")
            with mock.patch.object(Path, "read_text", side_effect=OSError("permission denied")):
                with self.assertRaisesRegex(
                    ValueError,
                    rf"^unable to read quota config file {re.escape(str(unreadable))}: permission denied$",
                ):
                    _load(unreadable)

            bad_json = write_quota_config(root, "{not-valid-json", filename="bad.json")
            with self.assertRaisesRegex(ValueError, rf"^invalid JSON in quota config file {re.escape(str(bad_json))}: "):
                _load(bad_json)

            for raw_text in ("[]", "123", '"hello"', "true", "null"):
                with self.subTest(raw_text=raw_text):
                    non_obj = write_quota_config(root, raw_text, filename="non_obj.json")
                    with self.assertRaisesRegex(
                        ValueError,
                        rf"^quota config file {re.escape(str(non_obj))} must contain a JSON object$",
                    ):
                        _load(non_obj)

    def test_load_empty_object_and_explicit_rate_limit_values(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            empty_path = write_quota_config(root, {}, filename="empty.json")
            empty_cfg = _load(empty_path)
            self.assertTrue(empty_cfg.is_empty)
            self.assertEqual(empty_cfg.source_path, str(empty_path))
            self.assertIsNone(empty_cfg.rate_limit)

            explicit_path = write_quota_config(
                root,
                {
                    "rateLimit": {
                        "maxRequests": 7,
                        "windowSeconds": 12.5,
                        "maxTrackedKeys": 16,
                        "backoffBaseSeconds": 0.25,
                        "backoffMaxSeconds": 4.5,
                    }
                },
                filename="explicit.json",
            )
            explicit_cfg = _load(explicit_path)
            self.assertFalse(explicit_cfg.is_empty)
            assert explicit_cfg.rate_limit is not None
            self.assertEqual(
                (
                    explicit_cfg.rate_limit.max_requests,
                    explicit_cfg.rate_limit.window_seconds,
                    explicit_cfg.rate_limit.max_tracked_keys,
                    explicit_cfg.rate_limit.backoff_base_seconds,
                    explicit_cfg.rate_limit.backoff_max_seconds,
                ),
                (7, 12.5, 16, 0.25, 4.5),
            )

    def test_rate_limit_required_fields_null_and_type_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for payload in ({}, {"maxRequests": 1}, {"windowSeconds": 10}):
                cfg_path = write_quota_config(root, {"rateLimit": payload}, filename="req.json")
                with self.subTest(payload=payload):
                    with self.assertRaisesRegex(
                        ValueError,
                        rf"^quota field 'rateLimit' in {re.escape(str(cfg_path))} requires 'maxRequests' and 'windowSeconds'$",
                    ):
                        _load(cfg_path)

            for bad_section in (123, True, "fast", []):
                cfg_path = write_quota_config(root, {"rateLimit": bad_section}, filename="type.json")
                with self.subTest(bad_section=bad_section):
                    with self.assertRaisesRegex(
                        ValueError,
                        rf"^quota field 'rateLimit' in {re.escape(str(cfg_path))} must be a JSON object$",
                    ):
                        _load(cfg_path)

            for bad_values in (
                {"maxRequests": None, "windowSeconds": 10},
                {"maxRequests": 1, "windowSeconds": None},
                {"maxRequests": True, "windowSeconds": 10},
                {"maxRequests": 1, "windowSeconds": False},
                {"maxRequests": 1, "windowSeconds": 10, "maxTrackedKeys": True},
                {"maxRequests": 1, "windowSeconds": 10, "backoffBaseSeconds": False},
                {"maxRequests": 1, "windowSeconds": 10, "backoffMaxSeconds": True},
            ):
                cfg_path = write_quota_config(root, {"rateLimit": bad_values}, filename="vals.json")
                with self.subTest(bad_values=bad_values):
                    with self.assertRaisesRegex(ValueError, rf"^invalid rateLimit policy in {re.escape(str(cfg_path))}: "):
                        _load(cfg_path)

    def test_default_quota_config_path_detects_regular_file_and_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            regular = write_quota_config(root, {}, filename=quota.DEFAULT_QUOTA_FILE)
            self.assertEqual(quota.default_quota_config_path(root), regular)

            regular.unlink()
            directory = root / quota.DEFAULT_QUOTA_FILE
            directory.mkdir()
            self.assertEqual(quota.default_quota_config_path(root), directory)

    def test_internal_match_and_optional_field_helpers(self) -> None:
        match = quota._quota_match("quota-test", "a.py", "msg", line=42)
        self.assertEqual(
            match,
            quota.QuotaMatch("NSA-RATE-01", "high", "quota-test", "a.py", 42, "msg"),
        )
        self.assertEqual(quota._deny("quota-test", "a.py", "msg", line=3), (False, quota.QuotaMatch("NSA-RATE-01", "high", "quota-test", "a.py", 3, "msg")))
        self.assertEqual(quota._skipped("file"), "file skipped to prevent resource exhaustion (NSA-RATE-01).")

        # Absent and explicit None return default; falsy non-None values still invoke parse.
        self.assertEqual(quota._optional_field({}, "k", lambda v: int(v) + 1, 99), 99)
        self.assertEqual(quota._optional_field({"k": None}, "k", lambda v: int(v) + 1, 99), 99)
        self.assertEqual(quota._optional_field({"k": 0}, "k", lambda v: int(v) + 1, 99), 1)
        self.assertEqual(quota._optional_field({"k": ""}, "k", lambda v: f"<{v}>", "default"), "<>")

    def test_quota_module_helpers_and_acyclic_rate_limit_import(self) -> None:
        import ast
        from typing import get_type_hints

        # Quota module must not statically import rate_limit_guard (breaks circular edge).
        quota_src = Path(quota.__file__).read_text(encoding="utf-8")
        tree = ast.parse(quota_src)
        imported_modules: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported_modules.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported_modules.add(node.module.split(".")[0])
        self.assertNotIn("rate_limit_guard", imported_modules)

        # Runtime type hints resolve without TYPE_CHECKING imports.
        self.assertIn("rate_limit", get_type_hints(quota.ScanQuotaConfig))
        self.assertIn("return", get_type_hints(quota._parse_rate_limit_section))
        self.assertIn("return", get_type_hints(quota.load_quota_config_with_validators))

        # Direct helper boundary checks.
        quota._reject_unknown_keys({"a": 1}, frozenset({"a", "b"}), label="demo", source=Path("x.json"))
        with self.assertRaisesRegex(ValueError, r"^unknown demo field\(s\) in x\.json: c, d$"):
            quota._reject_unknown_keys({"d": 1, "a": 2, "c": 3}, frozenset({"a"}), label="demo", source=Path("x.json"))

        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = write_quota_config(Path(tmp), {"maxFiles": 3, "maxFindings": None}, filename="h.json")
            raw_obj = quota._read_quota_json_object(cfg_path)
            self.assertEqual(raw_obj, {"maxFiles": 3, "maxFindings": None})
            limits = quota._parse_top_level_limits(
                raw_obj,
                cfg_path,
                require_positive_int=rate_limit_guard._require_positive_int,
            )
            self.assertEqual(
                limits,
                {
                    "max_files": 3,
                    "max_file_bytes": None,
                    "max_total_bytes": None,
                    "max_line_bytes": None,
                    "max_findings": None,
                },
            )


if __name__ == "__main__":
    unittest.main()
