"""Unit and characterization tests for rate_limit_guard_quota.py."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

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


if __name__ == "__main__":
    unittest.main()
