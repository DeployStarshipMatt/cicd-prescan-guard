#!/usr/bin/env python3
"""Unit tests for contract_schemas.py (Machine-Validated Data Contracts)."""

from __future__ import annotations

import json
import pathlib
import tempfile
import unittest

import backup_recovery
import contract_schemas as cs
import prescan_guard


class TestContractSchemas(unittest.TestCase):
    def _assert_errors_include(self, errs: list[str], expected: tuple[str, ...]) -> None:
        for message in expected:
            self.assertIn(message, errs)

    def _assert_non_object_validator_errors(self) -> None:
        self.assertEqual(cs.validate_prescan_report("nope"), ["Report must be a JSON object"])
        self.assertEqual(cs.validate_sarif_report("nope"), ["SARIF payload must be a JSON object"])
        self.assertEqual(cs.validate_backup_manifest("nope"), ["Backup manifest must be a JSON object"])
        self.assertEqual(cs.validate_audit_event("nope"), ["Audit event must be a JSON object"])

    def _assert_prescan_report_error_branches(self) -> None:
        errs = cs.validate_prescan_report({
            "schemaVersion": "",
            "toolVersion": "  ",
            "mode": "unknown",
            "status": "BOGUS",
            "findings": ["not-a-dict", {"ruleId": "", "severity": "bogus", "message": ""}],
            "findingCount": 1,
            "severityCounts": "bad",
        })
        self._assert_errors_include(errs, (
            "schemaVersion must be a non-empty string",
            "toolVersion must be a non-empty string",
            "findingCount must equal len(findings)",
            "severityCounts must be a JSON object",
            "findings[0] must be an object",
            "findings[1] missing ruleId",
            "findings[1] missing message",
        ))

    def _assert_sarif_report_error_branches(self) -> None:
        sarif_errs = cs.validate_sarif_report(
            {"version": "2.0", "runs": ["bad", {"tool": {}, "results": "no"}]}
        )
        self._assert_errors_include(sarif_errs, (
            "SARIF version must be '2.1.0'",
            "runs[0] must be an object",
            "runs[1].tool.driver.name must be a non-empty string",
            "runs[1].results must be a list",
        ))
        self.assertIn(
            "SARIF runs must be a non-empty list",
            cs.validate_sarif_report({"version": "2.1.0", "runs": []}),
        )

    def _assert_backup_manifest_error_branches(self) -> None:
        bm_errs = cs.validate_backup_manifest({
            "schemaVersion": "",
            "snapshotName": "",
            "createdAtUtc": "",
            "files": [
                "bad",
                {"storedName": "..", "originalPath": "..", "sha256": "Z" * 64, "byteLength": -1},
            ],
            "fileCount": 1,
        })
        self._assert_errors_include(bm_errs, (
            "schemaVersion must be a non-empty string",
            "snapshotName must be a non-empty string",
            "createdAtUtc must be a non-empty string",
            "fileCount must equal len(files)",
            "files[0] must be an object",
            "files[1].storedName must be a safe single filename",
            "files[1].originalPath must be a valid file path",
            "files[1].sha256 must be a 64-char lowercase hex string",
            "files[1].byteLength must be a non-negative integer",
        ))

    def _assert_audit_event_error_branches(self) -> None:
        ae_errs = cs.validate_audit_event(
            {"seq": 0, "prev_hash": "bad", "entry_hash": 123, "action": "", "timestamp_utc": ""}
        )
        self._assert_errors_include(ae_errs, (
            "seq must be a positive integer",
            "prev_hash must be a 64-char lowercase hex string",
            "entry_hash must be a 64-char lowercase hex string",
            "action/event must be a non-empty string",
            "timestamp_utc must be a non-empty string",
        ))
        with self.assertRaises(ValueError):
            cs.validate_contract("unknown-kind", {})

    def test_validates_live_prescan_report_and_sarif_output(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td)
            (repo / "ok.py").write_text("x = 1\n", encoding="utf-8")
            report = prescan_guard.run_prescan(repo, mode="full")
            self.assertEqual(cs.validate_prescan_report(report), [])
            sarif = prescan_guard.to_sarif(report)
            self.assertEqual(cs.validate_sarif_report(sarif), [])

    def test_prescan_report_rejects_bool_counts_and_mismatched_length(self) -> None:
        bad = {
            "schemaVersion": "1.0",
            "toolVersion": "0.1.0",
            "mode": "full",
            "status": "PASS",
            "findingCount": True,
            "findings": [],
            "severityCounts": {"critical": False, "high": 0, "medium": 0, "low": 0},
        }
        errs = cs.validate_prescan_report(bad)
        self.assertTrue(any("findingCount" in e for e in errs))
        self.assertTrue(any("severityCounts.critical" in e for e in errs))

    def test_validates_live_backup_manifest_and_rejects_bad_sha(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            src = root / "state.json"
            src.write_text('{"a":1}\n', encoding="utf-8")
            created = backup_recovery.create_backup([src], root / "backups", label="contract")
            self.assertEqual(cs.validate_backup_manifest(created["manifest"]), [])

            corrupt = json.loads(json.dumps(created["manifest"]))
            corrupt["files"][0]["sha256"] = "not-hex"
            corrupt["files"][0]["storedName"] = "../escape.json"
            corrupt["files"][0]["originalPath"] = "/"
            errs = cs.validate_backup_manifest(corrupt)
            self.assertTrue(any("sha256" in e for e in errs))
            self.assertTrue(any("storedName" in e for e in errs))
            self.assertTrue(any("originalPath" in e for e in errs))

    def test_audit_event_contract_and_cli(self) -> None:
        valid_event = {
            "seq": 1,
            "prev_hash": "0" * 64,
            "entry_hash": "a" * 64,
            "action": "prescan.run",
            "timestamp_utc": "2026-12-08T12:00:00Z",
        }
        self.assertEqual(cs.validate_audit_event(valid_event), [])
        bad_event = {**valid_event, "seq": True}
        self.assertTrue(any("seq" in e for e in cs.validate_audit_event(bad_event)))

        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "event.json"
            p.write_text(json.dumps(valid_event), encoding="utf-8")
            self.assertEqual(cs.main(["audit-event", str(p)]), 0)
            p.write_text(json.dumps(bad_event), encoding="utf-8")
            self.assertEqual(cs.main(["audit-event", str(p)]), 1)

    def test_characterize_all_validator_error_branches(self) -> None:
        self._assert_non_object_validator_errors()
        self._assert_prescan_report_error_branches()
        self._assert_sarif_report_error_branches()
        self._assert_backup_manifest_error_branches()
        self._assert_audit_event_error_branches()


if __name__ == "__main__":
    unittest.main()
