#!/usr/bin/env python3
"""Unit tests for backup_recovery.py (Automated Backups & Disaster Recovery)."""

from __future__ import annotations

import json
import pathlib
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

import backup_recovery as br


class TestBackupRecovery(unittest.TestCase):
    def test_clamp_max_snapshots_handles_bounds_and_bool(self) -> None:
        self.assertEqual(br.clamp_max_snapshots(None), br.DEFAULT_MAX_SNAPSHOTS)
        self.assertEqual(br.clamp_max_snapshots(True), br.DEFAULT_MAX_SNAPSHOTS)
        self.assertEqual(br.clamp_max_snapshots(0), br.MIN_SNAPSHOTS)
        self.assertEqual(br.clamp_max_snapshots(999), br.MAX_SNAPSHOTS)
        self.assertEqual(br.clamp_max_snapshots(5), 5)

    def test_roundtrip_backup_verify_and_restore_with_pre_restore_safety(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            src_audit = root / "audit.jsonl"
            src_policy = root / "rbac.json"
            src_audit.write_text('{"seq":1,"event":"scan"}\n', encoding="utf-8")
            src_policy.write_text('{"version":"1"}\n', encoding="utf-8")
            backup_dir = root / "backups"
            target_dir = root / "restored"
            pre_dir = root / "pre-restore"

            created = br.create_backup([src_audit, src_policy], backup_dir, label="nightly")
            snap_dir = pathlib.Path(created["snapshotDir"])
            verified = br.verify_backup(snap_dir)
            self.assertTrue(verified["ok"])
            self.assertEqual(verified["verifiedFiles"], 2)

            target_dir.mkdir()
            (target_dir / "audit.jsonl").write_text("stale-content\n", encoding="utf-8")
            restored = br.restore_backup(snap_dir, target_dir, pre_restore_backup_dir=pre_dir)
            self.assertTrue(restored["restored"])
            self.assertIsNotNone(restored["preRestoreSnapshot"])
            self.assertEqual((target_dir / "audit.jsonl").read_text(encoding="utf-8"), '{"seq":1,"event":"scan"}\n')
            self.assertEqual((target_dir / "rbac.json").read_text(encoding="utf-8"), '{"version":"1"}\n')
            pre_verify = br.verify_backup(pathlib.Path(restored["preRestoreSnapshot"]))
            self.assertTrue(pre_verify["ok"])

    def test_verify_and_restore_fail_closed_on_tampering_or_missing_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            src = root / "state.json"
            src.write_text('{"ok":true}\n', encoding="utf-8")
            created = br.create_backup([src], root / "backups", label="tamper-test")
            snap_dir = pathlib.Path(created["snapshotDir"])

            # Tamper with stored file
            stored = snap_dir / created["manifest"]["files"][0]["storedName"]
            stored.write_text('{"ok":false}\n', encoding="utf-8")
            res = br.verify_backup(snap_dir)
            self.assertFalse(res["ok"])
            self.assertTrue(any("SHA-256 mismatch" in e for e in res["errors"]))
            with self.assertRaisesRegex(ValueError, "RESTORE_VERIFICATION_FAILED"):
                br.restore_backup(snap_dir, root / "out")

            # Missing manifest
            (snap_dir / "manifest.json").unlink()
            res2 = br.verify_backup(snap_dir)
            self.assertFalse(res2["ok"])

    def test_rejects_symlinks_and_empty_sources(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real = root / "real.txt"
            real.write_text("secret", encoding="utf-8")
            link = root / "link.txt"
            link.symlink_to(real)
            with self.assertRaisesRegex(ValueError, "BACKUP_SOURCES_EMPTY"):
                br.create_backup([], root / "backups")
            with self.assertRaisesRegex(ValueError, "SYMLINK_REJECTED"):
                br.create_backup([link], root / "backups")

    def test_retention_pruning_keeps_max_snapshots(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            src = root / "audit.jsonl"
            src.write_text("line1\n", encoding="utf-8")
            backup_dir = root / "backups"
            base = datetime(2026, 12, 8, 12, 0, 0, tzinfo=timezone.utc)
            for i in range(4):
                br.create_backup([src], backup_dir, label=f"snap-{i}", max_snapshots=2, now=base + timedelta(seconds=i))
            remaining = [p for p in backup_dir.iterdir() if p.is_dir()]
            self.assertEqual(len(remaining), 2)

    def test_cli_backup_verify_restore_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            src = root / "policy.json"
            src.write_text('{"strict":true}\n', encoding="utf-8")
            backup_dir = root / "backups"
            target_dir = root / "restored"

            rc = br.main(["backup", "--backup-dir", str(backup_dir), "--label", "cli", str(src)])
            self.assertEqual(rc, 0)
            snaps = [p for p in backup_dir.iterdir() if p.is_dir()]
            self.assertEqual(len(snaps), 1)
            self.assertEqual(br.main(["verify", str(snaps[0])]), 0)
            self.assertEqual(br.main(["restore", str(snaps[0]), "--target-dir", str(target_dir)]), 0)
            self.assertEqual(json.loads((target_dir / "policy.json").read_text(encoding="utf-8")), {"strict": True})

    def test_verify_rejects_non_object_manifest_and_filecount_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            src = root / "state.json"
            src.write_text('{"ok":true}\n', encoding="utf-8")
            created = br.create_backup([src], root / "backups", label="bad-manifest")
            snap_dir = pathlib.Path(created["snapshotDir"])
            manifest_path = snap_dir / "manifest.json"

            # Non-object JSON root must return ok=False without raising AttributeError
            manifest_path.write_text("[]\n", encoding="utf-8")
            res = br.verify_backup(snap_dir)
            self.assertFalse(res["ok"])
            self.assertTrue(any("JSON object" in e for e in res["errors"]))

            # Tampered fileCount (including bool True) must fail verification
            bad = dict(created["manifest"])
            bad["fileCount"] = True
            manifest_path.write_text(json.dumps(bad), encoding="utf-8")
            res_bool = br.verify_backup(snap_dir)
            self.assertFalse(res_bool["ok"])
            self.assertTrue(any("fileCount" in e for e in res_bool["errors"]))

            bad["fileCount"] = 99
            manifest_path.write_text(json.dumps(bad), encoding="utf-8")
            res_num = br.verify_backup(snap_dir)
            self.assertFalse(res_num["ok"])

    def test_verify_rejects_invalid_original_path(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            src = root / "state.json"
            src.write_text('{"ok":true}\n', encoding="utf-8")
            created = br.create_backup([src], root / "backups", label="bad-orig")
            snap_dir = pathlib.Path(created["snapshotDir"])
            manifest_path = snap_dir / "manifest.json"

            for bad_orig in ("", "/", "..", None):
                tampered = json.loads(json.dumps(created["manifest"]))
                tampered["files"][0]["originalPath"] = bad_orig
                manifest_path.write_text(json.dumps(tampered), encoding="utf-8")
                res = br.verify_backup(snap_dir)
                self.assertFalse(res["ok"], f"Expected failure for originalPath={bad_orig!r}")
                with self.assertRaisesRegex(ValueError, "RESTORE_VERIFICATION_FAILED"):
                    br.restore_backup(snap_dir, root / "out")

    def test_restore_rejects_duplicate_basename_collision(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            a_dir = root / "a"
            b_dir = root / "b"
            a_dir.mkdir()
            b_dir.mkdir()
            (a_dir / "config.json").write_text('{"from":"a"}\n', encoding="utf-8")
            (b_dir / "config.json").write_text('{"from":"b"}\n', encoding="utf-8")
            created = br.create_backup([a_dir / "config.json", b_dir / "config.json"], root / "backups")
            with self.assertRaisesRegex(ValueError, "RESTORE_FILENAME_COLLISION"):
                br.restore_backup(pathlib.Path(created["snapshotDir"]), root / "restored")

    def test_restore_preflight_symlink_prevents_partial_writes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            f1 = root / "alpha.json"
            f2 = root / "beta.json"
            f1.write_text('{"v":1}\n', encoding="utf-8")
            f2.write_text('{"v":2}\n', encoding="utf-8")
            created = br.create_backup([f1, f2], root / "backups")
            target = root / "target"
            target.mkdir()
            decoy = root / "decoy.json"
            decoy.write_text("decoy", encoding="utf-8")
            (target / "beta.json").symlink_to(decoy)

            with self.assertRaisesRegex(ValueError, "SYMLINK_REJECTED"):
                br.restore_backup(pathlib.Path(created["snapshotDir"]), target)
            # alpha.json must NOT have been partially written before beta.json symlink check failed
            self.assertFalse((target / "alpha.json").exists())

    def test_create_backup_rejects_non_regular_source_directory(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            subdir = root / "subdir"
            subdir.mkdir()
            with self.assertRaisesRegex(ValueError, "NON_REGULAR_FILE_REJECTED"):
                br.create_backup([subdir], root / "backups")


if __name__ == "__main__":
    unittest.main()
