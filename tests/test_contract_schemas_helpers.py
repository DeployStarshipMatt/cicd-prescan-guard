#!/usr/bin/env python3
"""Direct unit tests for contract_schemas_helpers.py."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import contract_schemas_helpers as helpers  # noqa: E402


class TestContractSchemasHelpers(unittest.TestCase):
    def test_is_strict_int_accepts_ints_and_rejects_booleans_and_non_ints(self) -> None:
        for ok in (-5, 0, 1, 42):
            with self.subTest(value=ok):
                self.assertTrue(helpers.is_strict_int(ok))
        for bad in (True, False, 1.0, "1", None, [], {}):
            with self.subTest(value=bad):
                self.assertFalse(helpers.is_strict_int(bad))

    def test_is_non_empty_str_and_require_non_empty_strings(self) -> None:
        self.assertTrue(helpers.is_non_empty_str("abc"))
        self.assertTrue(helpers.is_non_empty_str(" a "))
        for bad in ("", "   ", "\t\n", None, 123, ["a"]):
            with self.subTest(value=bad):
                self.assertFalse(helpers.is_non_empty_str(bad))

        errors: list[str] = []
        helpers.require_non_empty_strings({"a": "ok", "b": "  ", "c": None}, ("a", "b", "c", "d"), errors)
        self.assertEqual(
            errors,
            [
                "b must be a non-empty string",
                "c must be a non-empty string",
                "d must be a non-empty string",
            ],
        )

    def test_check_hex64_accepts_lowercase_64_hex_and_rejects_boundaries(self) -> None:
        errors: list[str] = []
        helpers.check_hex64("a" * 64, "digest", errors)
        self.assertEqual(errors, [])

        for bad in ("a" * 63, "a" * 65, "A" * 64, "g" * 64, "a" * 64 + "\n", None, 123):
            with self.subTest(value=bad):
                errs: list[str] = []
                helpers.check_hex64(bad, "digest", errs)
                self.assertEqual(errs, ["digest must be a 64-char lowercase hex string"])

    def test_check_non_negative_int(self) -> None:
        errors: list[str] = []
        self.assertTrue(helpers.check_non_negative_int(0, "count", errors))
        self.assertTrue(helpers.check_non_negative_int(5, "count", errors))
        self.assertEqual(errors, [])

        for bad in (-1, True, False, 1.5, "0", None):
            with self.subTest(value=bad):
                errs: list[str] = []
                self.assertFalse(helpers.check_non_negative_int(bad, "count", errs))
                self.assertEqual(errs, ["count must be a non-negative integer"])

    def test_check_count_parity_both_modes(self) -> None:
        errs: list[str] = []
        self.assertTrue(helpers.check_count_parity([], 0, "items", "count", errs))
        self.assertEqual(errs, [])

        errs_mismatch: list[str] = []
        self.assertTrue(helpers.check_count_parity(["x"], 2, "items", "count", errs_mismatch))
        self.assertEqual(errs_mismatch, ["count must equal len(items)"])

        errs_non_empty: list[str] = []
        self.assertTrue(
            helpers.check_count_parity([], 0, "files", "fileCount", errs_non_empty, require_non_empty=True)
        )
        self.assertEqual(
            errs_non_empty,
            ["files must be a non-empty list", "fileCount must be a positive integer"],
        )

        errs_bad_type: list[str] = []
        self.assertFalse(
            helpers.check_count_parity("not-a-list", True, "files", "fileCount", errs_bad_type, require_non_empty=True)
        )
        self.assertEqual(
            errs_bad_type,
            ["files must be a non-empty list", "fileCount must be a positive integer"],
        )

    def test_is_safe_single_filename_and_has_valid_original_path(self) -> None:
        self.assertTrue(helpers.is_safe_single_filename("manifest.json"))
        for bad in ("", "  ", ".", "..", "a/b", "a\\b", "../x", None, 7):
            with self.subTest(filename=bad):
                self.assertFalse(helpers.is_safe_single_filename(bad))

        self.assertTrue(helpers.has_valid_original_path("dir/file.txt"))
        self.assertTrue(helpers.has_valid_original_path("file.txt"))
        for bad in ("", "   ", "/", ".", "..", "a/..", None, 9):
            with self.subTest(path=bad):
                self.assertFalse(helpers.has_valid_original_path(bad))


if __name__ == "__main__":
    unittest.main()
