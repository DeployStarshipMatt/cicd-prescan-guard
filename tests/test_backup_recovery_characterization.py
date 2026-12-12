#!/usr/bin/env python3
"""Characterization of backup_recovery.create_backup and verify_backup.

Pins the exact results, error texts and their order, stored-name collision
handling, manifest shape and rollback, so the two functions can be split
into helpers and checked against them.
"""

from __future__ import annotations

import json
import os
import pathlib
import tempfile
import unittest
from datetime import datetime, timezone

import backup_recovery as br

NOW = datetime(2026, 3, 4, 5, 6, 7, 890123, tzinfo=timezone.utc)


class CreateBackupCharacterization(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.out = self.root / "backups"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _file(self, rel: str, data: bytes) -> pathlib.Path:
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return p

    def test_manifest_and_result_shape(self) -> None:
        a = self._file("a/config.json", b"{}\n")
        b = self._file("b/config.json", b"xyz")
        r = br.create_backup([a, b, a], self.out, label="Nightly run!", now=NOW)
        snap = self.out / "20260304T050607890123Z-Nightly-run"
        self.assertEqual(r["snapshotDir"], str(snap))
        self.assertEqual(r["manifestPath"], str(snap / "manifest.json"))
        self.assertEqual(r["prunedSnapshots"], [])
        m = r["manifest"]
        self.assertEqual(
            {k: v for k, v in m.items() if k != "files"},
            {"schemaVersion": "1.0", "snapshotName": snap.name, "createdAtUtc": "2026-03-04T05:06:07Z", "fileCount": 3},
        )
        self.assertEqual([f["storedName"] for f in m["files"]], ["00-config.json", "01-config.json", "02-config.json"])
        self.assertEqual([f["byteLength"] for f in m["files"]], [3, 3, 3])
        self.assertEqual(m["files"][0]["originalPath"], str(a.resolve()))
        self.assertEqual(m["files"][0]["sha256"], m["files"][2]["sha256"])
        on_disk = (snap / "manifest.json").read_text(encoding="utf-8")
        self.assertEqual(on_disk, json.dumps(m, indent=2, sort_keys=True) + "\n")
        self.assertEqual(sorted(p.name for p in snap.iterdir()), ["00-config.json", "01-config.json", "02-config.json", "manifest.json"])

    def test_index_prefix_keeps_stored_names_unique(self) -> None:
        # Every stored name carries its own two-digit index, so a base name that
        # looks like another entry's prefixed name still cannot collide with it.
        first = self._file("x/01-a", b"1")
        second = self._file("y/a", b"2")
        r = br.create_backup([first, second, second], self.out, now=NOW)
        self.assertEqual([f["storedName"] for f in r["manifest"]["files"]], ["00-01-a", "01-a", "02-a"])

    def test_errors_and_rollback(self) -> None:
        with self.assertRaises(ValueError) as ctx:
            br.create_backup([], self.out, now=NOW)
        self.assertEqual(str(ctx.exception), "BACKUP_SOURCES_EMPTY: at least one source file is required")
        self.assertFalse(self.out.exists())
        good = self._file("good.txt", b"g")
        with self.assertRaises(FileNotFoundError) as ctx:
            br.create_backup([good, self.root / "missing.txt"], self.out, label="r", now=NOW)
        self.assertTrue(str(ctx.exception).startswith("BACKUP_SOURCE_MISSING: "))
        self.assertEqual(list(self.out.iterdir()), [])
        link = self.root / "link.txt"
        os.symlink(good, link)
        with self.assertRaises(ValueError) as ctx:
            br.create_backup([link], self.out, now=NOW)
        self.assertTrue(str(ctx.exception).startswith("SYMLINK_REJECTED: source must not be a symlink: "))
        with self.assertRaises(ValueError) as ctx:
            br.create_backup([self.root], self.out, now=NOW)
        self.assertTrue(str(ctx.exception).startswith("NON_REGULAR_FILE_REJECTED: source must be a regular file: "))
        self.assertEqual(list(self.out.iterdir()), [])
        br.create_backup([good], self.out, label="r", now=NOW)
        with self.assertRaises(FileExistsError):
            br.create_backup([good], self.out, label="r", now=NOW)

    def test_prunes_older_snapshots(self) -> None:
        good = self._file("good.txt", b"g")
        names = []
        for sec in range(3):
            r = br.create_backup([good], self.out, now=NOW.replace(second=sec), max_snapshots=2)
            snap = pathlib.Path(r["snapshotDir"])
            os.utime(snap, (1_000_000 + sec, 1_000_000 + sec))
            names.append(snap.name)
        self.assertEqual(r["prunedSnapshots"], [names[0]])
        self.assertEqual(sorted(p.name for p in self.out.iterdir()), names[1:])


class VerifyBackupCharacterization(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        src = []
        for i, data in enumerate((b"alpha", b"beta", b"gamma")):
            p = self.root / f"src{i}" / f"f{i}.txt"
            p.parent.mkdir()
            p.write_bytes(data)
            src.append(p)
        r = br.create_backup(src, self.root / "out", now=NOW)
        self.snap = pathlib.Path(r["snapshotDir"])
        self.manifest = r["manifest"]

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _write_manifest(self, m) -> None:
        (self.snap / "manifest.json").write_text(json.dumps(m), encoding="utf-8")

    def _early(self, errors, snap=None):
        return {"ok": False, "snapshotDir": str(snap or self.snap), "verifiedFiles": 0, "errors": errors}

    def test_ok(self) -> None:
        self.assertEqual(br.verify_backup(self.snap), {"ok": True, "snapshotDir": str(self.snap), "verifiedFiles": 3, "errors": []})

    def test_early_failures(self) -> None:
        missing = self.root / "nope"
        self.assertEqual(br.verify_backup(missing), self._early(["Snapshot directory missing or symlink"], missing))
        link = self.root / "snaplink"
        os.symlink(self.snap, link)
        self.assertEqual(br.verify_backup(link), self._early(["Snapshot directory missing or symlink"], link))
        for body, error in (
            ("[1]", "Manifest root must be a JSON object"),
            (json.dumps({"files": []}), "Manifest files list is empty or invalid"),
            (json.dumps({"files": "x"}), "Manifest files list is empty or invalid"),
        ):
            with self.subTest(error=error):
                (self.snap / "manifest.json").write_text(body, encoding="utf-8")
                self.assertEqual(br.verify_backup(self.snap), self._early([error]))
        (self.snap / "manifest.json").write_text("{bad", encoding="utf-8")
        r = br.verify_backup(self.snap)
        self.assertEqual((r["ok"], r["verifiedFiles"], len(r["errors"])), (False, 0, 1))
        self.assertTrue(r["errors"][0].startswith("Manifest unreadable: Expecting property name"))
        (self.snap / "manifest.json").unlink()
        self.assertEqual(br.verify_backup(self.snap), self._early(["Manifest missing or symlink"]))

    def test_entry_errors_accumulate_in_order(self) -> None:
        files = [dict(f) for f in self.manifest["files"]]
        good = files[0]
        entries = [
            "not-a-dict",
            {**good, "storedName": "../x"},
            {**good, "storedName": ""},
            {**good, "storedName": ".."},
            {**good, "storedName": "a\\b"},
            good,
            dict(good),
            {**files[1], "originalPath": "  "},
            {**files[1], "originalPath": "/tmp/.."},
            {**files[1], "sha256": "ABC"},
            {**files[1], "storedName": "absent.txt"},
            {**files[2], "sha256": "0" * 64},
        ]
        m = {**self.manifest, "files": entries, "fileCount": 99}
        self._write_manifest(m)
        r = br.verify_backup(self.snap)
        self.assertEqual(r["verifiedFiles"], 1)
        self.assertFalse(r["ok"])
        self.assertEqual(r["errors"], [
            "Manifest fileCount mismatch",
            "Manifest contains non-object file entry",
            "Invalid storedName: '../x'",
            "Invalid storedName: ''",
            "Invalid storedName: '..'",
            "Invalid storedName: 'a\\\\b'",
            "Duplicate storedName: 00-f0.txt",
            "Invalid originalPath for 01-f1.txt",
            "Duplicate storedName: 01-f1.txt",
            "Duplicate storedName: 01-f1.txt",
            "Stored file missing, symlink, or non-regular: absent.txt",
            "SHA-256 mismatch for 02-f2.txt",
        ])

    def test_length_type_and_count_checks(self) -> None:
        files = [dict(f) for f in self.manifest["files"]]
        files[0]["byteLength"] = True
        files[1]["byteLength"] = 999
        self._write_manifest({**self.manifest, "files": files, "fileCount": True})
        r = br.verify_backup(self.snap)
        self.assertEqual(r["errors"], ["Manifest fileCount mismatch", "Byte length mismatch for 00-f0.txt", "Byte length mismatch for 01-f1.txt"])
        self.assertEqual(r["verifiedFiles"], 1)

    def test_stored_file_symlink_and_dir(self) -> None:
        target = self.snap / "01-f1.txt"
        target.unlink()
        os.symlink(self.root / "src1" / "f1.txt", target)
        (self.snap / "02-f2.txt").unlink()
        (self.snap / "02-f2.txt").mkdir()
        r = br.verify_backup(self.snap)
        self.assertEqual(r["errors"], [
            "Stored file missing, symlink, or non-regular: 01-f1.txt",
            "Stored file missing, symlink, or non-regular: 02-f2.txt",
        ])
        self.assertEqual(r["verifiedFiles"], 1)


if __name__ == "__main__":
    unittest.main()
