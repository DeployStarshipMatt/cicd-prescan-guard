#!/usr/bin/env python3
"""End-to-end walkthrough and characterization tests for cicd-prescan-guard."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

import audit_trail
import backup_recovery

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
PRESCAN_CLI = REPO_ROOT / "prescan_guard.py"
INSTALL_CLI = REPO_ROOT / "install_prescan_guard.py"


def _run_py(script: pathlib.Path, args: list[str], cwd: pathlib.Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", str(script), *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


class TestEndToEndWalkthrough(unittest.TestCase):
    def test_clean_repo_install_scan_audit_and_backup_restore_walkthrough(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            target_repo = root / "sample-repo"
            target_repo.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=str(target_repo), check=True)
            (target_repo / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")

            # 1. Install pre-push hook and verify bundled guard modules are copied
            inst = _run_py(INSTALL_CLI, [str(target_repo)], cwd=REPO_ROOT)
            self.assertEqual(inst.returncode, 0, msg=f"stderr={inst.stderr}\nstdout={inst.stdout}")
            hook = target_repo / ".git" / "hooks" / "pre-push"
            self.assertTrue(hook.is_file())
            installed_dir = target_repo / ".git"
            for mod in ("cicd-prescan-guard.py", "secrets_ip_guard.py", "rate_limit_guard.py", "auth_rbac_guard.py", "audit_trail.py"):
                self.assertTrue((installed_dir / mod).is_file(), msg=f"Missing installed module {mod} in {installed_dir}")

            # 2. Run JSON pre-scan with tamper-evident audit trail
            audit_log = root / "state" / "audit.jsonl"
            scan = _run_py(
                PRESCAN_CLI,
                ["--repo", str(target_repo), "--mode", "full", "--json", "--audit-log", str(audit_log)],
                cwd=REPO_ROOT,
            )
            self.assertEqual(scan.returncode, 0, msg=f"stderr={scan.stderr}\nstdout={scan.stdout}")
            report = json.loads(scan.stdout)
            self.assertEqual(report["status"], "PASS")
            self.assertEqual(report["findingCount"], 0)
            self.assertEqual(report["findings"], [])
            self.assertTrue(audit_log.is_file())

            chain = audit_trail.verify_log(audit_log)
            self.assertTrue(chain.ok, msg=f"Audit chain verification failed: {chain}")
            self.assertGreaterEqual(chain.event_count, 1)

            # 3. Backup audit log, corrupt live file, restore, and re-verify chain
            backup_dir = root / "backups"
            created = backup_recovery.create_backup([audit_log], backup_dir, label="walkthrough")
            snap_dir = pathlib.Path(created["snapshotDir"])
            self.assertTrue(backup_recovery.verify_backup(snap_dir)["ok"])

            audit_log.write_text('{"corrupted":true}\n', encoding="utf-8")
            self.assertFalse(audit_trail.verify_log(audit_log).ok)

            backup_recovery.restore_backup(snap_dir, audit_log.parent)
            restored_chain = audit_trail.verify_log(audit_log)
            self.assertTrue(restored_chain.ok)
            self.assertEqual(restored_chain.event_count, chain.event_count)

    def test_vulnerable_repo_sarif_output_characterization(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            target_repo = root / "vuln-repo"
            (target_repo / "src").mkdir(parents=True)
            (target_repo / "src" / "bad.go").write_text("package main\nvar cfg = &tls.Config{MinVersion: tls.VersionTLS10}\n", encoding="utf-8")
            sarif_path = root / "report.sarif.json"

            scan = _run_py(
                PRESCAN_CLI,
                ["--repo", str(target_repo), "--mode", "full", "--strict", "--sarif", str(sarif_path)],
                cwd=REPO_ROOT,
            )
            self.assertEqual(scan.returncode, 1, msg=f"Expected exit 1, got {scan.returncode}: {scan.stderr}")
            sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"]), 1)
            results = sarif["runs"][0]["results"]
            self.assertGreaterEqual(len(results), 1)
            self.assertTrue(any(r["ruleId"] == "NSA-TLS-01" for r in results))


if __name__ == "__main__":
    unittest.main()
