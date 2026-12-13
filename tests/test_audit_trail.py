"""Unit and CLI integration tests for audit_trail.py (Immutable Decision & Action Audit Trail).

Detailed `verify_log` and `append_event` characterization tests live in
tests/test_audit_trail_characterization.py.
"""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import audit_trail
import prescan_guard


ANCHOR_SECRET = "audit-trail-anchor-secret-at-least-32-bytes"


class TestAuditTrailCore(unittest.TestCase):
    def _append_anchored(self, log_path: Path, anchor_path: Path, action: str) -> dict:
        return audit_trail.append_event(
            log_path,
            actor="alice",
            action=action,
            resource="repo:app",
            outcome="PASS",
            anchor_path=anchor_path,
            anchor_secret=ANCHOR_SECRET,
        )

    def _assert_append_refused_before_log_creation(
        self, log_path: Path, expected_regex: str, **anchor_kwargs: object
    ) -> None:
        with self.assertRaisesRegex(ValueError, expected_regex):
            audit_trail.append_event(
                log_path,
                actor="a",
                action="scan:run",
                resource="r",
                outcome="PASS",
                **anchor_kwargs,  # type: ignore[arg-type]
            )
        self.assertFalse(log_path.exists())

    def test_append_verify_and_query_hash_chain(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "audit.jsonl"
            e1 = audit_trail.append_event(
                log_path,
                actor="dev-alice",
                action="scan:run",
                resource="repo:demo",
                outcome="PASS",
                details={"findingCount": 0},
                timestamp_utc="2026-12-08T12:00:00Z",
            )
            e2 = audit_trail.append_event(
                log_path,
                actor="view-bob",
                action="rim:generate",
                resource="repo:demo",
                outcome="DENY",
                details={"reason": "insufficient role"},
                timestamp_utc="2026-12-08T12:01:00Z",
            )
            self.assertEqual(e1["prevHash"], audit_trail.GENESIS_PREV_HASH)
            self.assertEqual(e2["prevHash"], e1["entryHash"])

            res = audit_trail.verify_log(log_path)
            self.assertTrue(res.ok, res.errors)
            self.assertEqual(res.event_count, 2)
            self.assertEqual(res.head_hash, e2["entryHash"])

            denies = audit_trail.query_events(log_path, outcome="DENY")
            self.assertEqual(len(denies), 1)
            self.assertEqual(denies[0]["actor"], "view-bob")

    def test_tamper_deletion_reordering_and_malformed_inputs_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "audit.jsonl"
            audit_trail.append_event(log_path, actor="a", action="scan:run", resource="r", outcome="PASS")
            audit_trail.append_event(log_path, actor="b", action="scan:run", resource="r", outcome="FAIL")
            lines = log_path.read_text(encoding="utf-8").splitlines()

            # Tamper field
            tampered = Path(td) / "tampered.jsonl"
            tampered.write_text("\n".join([lines[0].replace('"PASS"', '"FAIL"'), lines[1]]) + "\n", encoding="utf-8")
            self.assertFalse(audit_trail.verify_log(tampered).ok)
            with self.assertRaises(ValueError):
                audit_trail.query_events(tampered)

            # Reorder lines
            reordered = Path(td) / "reordered.jsonl"
            reordered.write_text("\n".join([lines[1], lines[0]]) + "\n", encoding="utf-8")
            self.assertFalse(audit_trail.verify_log(reordered).ok)

            # Delete first line
            deleted = Path(td) / "deleted.jsonl"
            deleted.write_text(lines[1] + "\n", encoding="utf-8")
            self.assertFalse(audit_trail.verify_log(deleted).ok)

            # Malformed UTF-8
            bad_utf8 = Path(td) / "bad_utf8.jsonl"
            bad_utf8.write_bytes(b"\xff\xfe\x00")
            self.assertFalse(audit_trail.verify_log(bad_utf8).ok)

            # Duplicate JSON key
            dup_key = Path(td) / "dup.jsonl"
            dup_key.write_text('{"seq":1,"seq":2}\n', encoding="utf-8")
            self.assertFalse(audit_trail.verify_log(dup_key).ok)

    def test_external_hmac_anchor_detects_whole_file_replacement_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "audit.jsonl"
            anchor_path = Path(td) / "audit.anchor.json"
            self._append_anchored(log_path, anchor_path, "scan:run")
            snapshot_1 = log_path.read_text(encoding="utf-8")
            self._append_anchored(log_path, anchor_path, "rim:generate")
            self.assertTrue(
                audit_trail.verify_log(log_path, anchor_path=anchor_path, anchor_secret=ANCHOR_SECRET).ok
            )

            # Rollback log to snapshot_1 while anchor still expects 2 events
            log_path.write_text(snapshot_1, encoding="utf-8")
            res = audit_trail.verify_log(log_path, anchor_path=anchor_path, anchor_secret=ANCHOR_SECRET)
            self.assertFalse(res.ok)
            self.assertTrue(any("anchor mismatch" in err for err in res.errors))

    def test_invalid_inputs_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "audit.jsonl"
            with self.assertRaises(ValueError):
                audit_trail.append_event(log_path, actor="", action="scan:run", resource="r", outcome="PASS")
            with self.assertRaises(ValueError):
                audit_trail.append_event(
                    log_path, actor="a", action="scan:run", resource="r", outcome="PASS", details={"bad": float("nan")}
                )

            # Invalid anchor secret or missing anchor pair must fail BEFORE mutating log_path
            anchor_path = Path(td) / "anchor.json"
            self._assert_append_refused_before_log_creation(
                log_path, "at least 16 bytes", anchor_path=anchor_path, anchor_secret="short"
            )
            self._assert_append_refused_before_log_creation(
                log_path, "both anchor_path and anchor_secret", anchor_path=anchor_path
            )

            # Symlinked anchor_path must fail closed
            real_anchor = Path(td) / "real.anchor.json"
            real_anchor.write_text("{}\n", encoding="utf-8")
            sym_anchor = Path(td) / "sym.anchor.json"
            os.symlink(real_anchor, sym_anchor)
            self._assert_append_refused_before_log_creation(
                log_path, "must not be a symlink", anchor_path=sym_anchor, anchor_secret=ANCHOR_SECRET
            )

    def test_boolean_seq_and_anchor_count_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "bool.jsonl"
            body = {
                "seq": True,
                "timestampUtc": "2026-12-08T00:00:00Z",
                "actor": "a",
                "action": "scan:run",
                "resource": "r",
                "outcome": "PASS",
                "details": {},
                "prevHash": audit_trail.GENESIS_PREV_HASH,
            }
            entry = {**body, "entryHash": audit_trail._compute_entry_hash(body)}
            lp.write_text(audit_trail._canonical_json(entry) + "\n", encoding="utf-8")
            res = audit_trail.verify_log(lp)
            self.assertFalse(res.ok)
            self.assertTrue(any("sequence mismatch" in e for e in res.errors))

            valid_lp = Path(td) / "valid.jsonl"
            e1 = audit_trail.append_event(valid_lp, actor="a", action="scan:run", resource="r", outcome="PASS")
            bad_anchor = Path(td) / "bad.anchor.json"
            mac = audit_trail._compute_anchor_mac(e1["entryHash"], 1, ANCHOR_SECRET)
            bad_anchor.write_text(
                audit_trail._canonical_json({"count": True, "headHash": e1["entryHash"], "mac": mac}) + "\n",
                encoding="utf-8",
            )
            res2 = audit_trail.verify_log(valid_lp, anchor_path=bad_anchor, anchor_secret=ANCHOR_SECRET)
            self.assertFalse(res2.ok)
            self.assertTrue(any("anchor mismatch" in e for e in res2.errors))


class TestPrescanGuardAuditLogIntegration(unittest.TestCase):
    def test_cli_audit_log_records_scan_and_rbac_deny_in_verified_chain(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
            (repo / ".prescan-rbac.json").write_text(
                json.dumps(
                    {
                        "bindings": [
                            {"actor": "dev-alice", "roles": ["developer"], "resources": ["repo:*"]},
                            {"actor": "view-bob", "roles": ["viewer"], "resources": ["repo:*"]},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            audit_path = Path(td) / "audit.jsonl"

            with mock.patch("sys.stdout", io.StringIO()):
                rc1 = prescan_guard.main(
                    ["--repo", str(repo), "--actor", "dev-alice", "--audit-log", str(audit_path), "--strict", "--json"]
                )
            self.assertEqual(rc1, 0)

            with mock.patch("sys.stderr", io.StringIO()):
                rc2 = prescan_guard.main(
                    ["--repo", str(repo), "--actor", "view-bob", "--audit-log", str(audit_path), "--strict", "--json"]
                )
            self.assertEqual(rc2, 2)

            ver = audit_trail.verify_log(audit_path)
            self.assertTrue(ver.ok, ver.errors)
            self.assertEqual(ver.event_count, 2)
            events = audit_trail.query_events(audit_path)
            self.assertEqual([e["outcome"] for e in events], ["PASS", "DENY"])

    def test_cli_relative_symlink_audit_log_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
            target = Path(td) / "outside.jsonl"
            target.write_text("", encoding="utf-8")
            os.symlink(target, repo / "link_audit.jsonl")

            err = io.StringIO()
            with mock.patch("sys.stderr", err):
                rc = prescan_guard.main(["--repo", str(repo), "--audit-log", "link_audit.jsonl", "--strict", "--json"])
            self.assertEqual(rc, 2)
            self.assertIn("must not be a symlink", err.getvalue())
            self.assertEqual(target.read_text(encoding="utf-8"), "")


if __name__ == "__main__":
    unittest.main()
