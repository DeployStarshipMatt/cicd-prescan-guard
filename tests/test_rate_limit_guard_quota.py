"""Unit and characterization tests for rate_limit_guard_quota.py.

ScanQuotaTracker and invocation-rate enforcement tests live in
test_rate_limit_guard_quota_tracker.py.
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
ROOT = TESTS_DIR.parent
for _p in (str(ROOT), str(TESTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from rate_limit_guard_test_helpers import write_quota_config  # noqa: E402
import rate_limit_guard  # noqa: E402
import rate_limit_guard_quota as quota  # noqa: E402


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
