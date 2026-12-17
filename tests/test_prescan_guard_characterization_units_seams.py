"""Companion-guard seam characterization tests extracted from test_prescan_guard_characterization_units.py.

Pins shared companion-module seams (denylist, RBAC, audit trail, workflow scanner,
backup recovery, rate-limit/quota, sibling loader, and RIM output path guards).
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import audit_trail  # noqa: E402
import auth_rbac_guard  # noqa: E402
import backup_recovery  # noqa: E402
import contract_schemas  # noqa: E402
import prescan_guard  # noqa: E402
import prescan_workflow_scanner  # noqa: E402
import rate_limit_guard  # noqa: E402
import secrets_ip_guard  # noqa: E402


class TestCompanionGuardSeamsCharacterization(unittest.TestCase):
    """Pin shared companion-module seams (denylist, RBAC, audit trail) and fail-closed errors."""

    @staticmethod
    def _make_rim_output_fixture(td: str, outside_td: str) -> dict[str, Path]:
        real_repo = Path(td) / "real-repo"
        real_repo.mkdir()
        (real_repo / "prescan_guard.py").write_text("safe = 1\n", encoding="utf-8")
        outside = Path(outside_td) / "victim.txt"
        outside.write_text("untouched\n", encoding="utf-8")

        rim_link = real_repo / "rim-link.json"
        rim_dangling = real_repo / "dangling.json"
        rim_linked_dir = real_repo / "rim-linked-dir"
        rim_dir = real_repo / "rim-dir"
        rim_dir.mkdir()
        os.symlink(outside, rim_link)
        os.symlink(Path(outside_td) / "missing.json", rim_dangling)
        os.symlink(Path(outside_td), rim_linked_dir)
        return {
            "real_repo": real_repo,
            "outside": outside,
            "outside_dir": Path(outside_td),
            "rim_link": rim_link,
            "rim_linked_dir": rim_linked_dir,
            "rim_dir": rim_dir,
        }

    def _assert_cli_generate_rim_rejects_targets(self, repo: Path, targets: tuple[str, ...]) -> None:
        for bad_rim in targets:
            out_buf, err_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc = prescan_guard.main(["--repo", str(repo), "--generate-rim", bad_rim])
            self.assertEqual((rc, out_buf.getvalue()), (2, ""))
            self.assertIn("cicd-prescan-guard error:", err_buf.getvalue())

    def test_denylist_loader_seam_matches_real_config_and_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_file = root / ".prescan-denylist.json"
            other_file = root / "other.json"
            cfg_file.write_text('{"terms": ["forbidden-token"]}\n', encoding="utf-8")
            other_file.write_text("{}\n", encoding="utf-8")

            self.assertIsNone(prescan_guard._load_denylist(None))
            loaded = prescan_guard._load_denylist(cfg_file)
            self.assertIsInstance(loaded, secrets_ip_guard.DenylistConfig)
            self.assertTrue(prescan_guard._is_denylist_config_file(cfg_file, loaded))
            self.assertFalse(prescan_guard._is_denylist_config_file(other_file, loaded))

            bad_cfg = root / "bad.json"
            bad_cfg.write_text("{not-json", encoding="utf-8")
            with self.assertRaises(ValueError):
                prescan_guard._load_denylist(bad_cfg)

            with mock.patch.object(prescan_guard, "secrets_ip_guard", None):
                with self.assertRaisesRegex(ValueError, "secrets_ip_guard"):
                    prescan_guard._load_denylist(cfg_file)

    def test_rbac_seam_allows_authorized_and_fails_closed_on_denial_or_missing_module(self) -> None:
        ap = prescan_guard._build_arg_parser()
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "demo-repo"
            repo.mkdir()
            # No policy present -> allowed.
            self.assertIsNone(prescan_guard._enforce_rbac(ap, ap.parse_args([]), repo, "scan:run"))

            policy_file = repo / auth_rbac_guard.DEFAULT_RBAC_POLICY_FILE
            policy_file.write_text(
                json.dumps(
                    {
                        "roles": {"scanner": ["scan:run"]},
                        "bindings": [{"actor": "ci-bot", "roles": ["scanner"], "resources": ["repo:demo-repo"]}],
                    }
                ),
                encoding="utf-8",
            )
            self.assertIsNone(prescan_guard._enforce_rbac(ap, ap.parse_args(["--actor", "ci-bot"]), repo, "scan:run"))
            deny_anon = prescan_guard._enforce_rbac(ap, ap.parse_args([]), repo, "scan:run")
            self.assertIsNotNone(deny_anon)
            self.assertIn("RBAC denied", deny_anon or "")
            deny_action = prescan_guard._enforce_rbac(ap, ap.parse_args(["--actor", "ci-bot"]), repo, "rim:generate")
            self.assertIsNotNone(deny_action)
            self.assertIn("RBAC denied", deny_action or "")

            with mock.patch.object(prescan_guard, "auth_rbac_guard", None):
                err = prescan_guard._enforce_rbac(ap, ap.parse_args(["--actor", "ci-bot"]), repo, "scan:run")
                self.assertIn("auth_rbac_guard", err or "")

            policy_file.write_text("{invalid", encoding="utf-8")
            self.assertIsNotNone(prescan_guard._enforce_rbac(ap, ap.parse_args(["--actor", "ci-bot"]), repo, "scan:run"))

    def test_audit_trail_seam_writes_contract_valid_chain_and_fails_closed(self) -> None:
        ap = prescan_guard._build_arg_parser()
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "demo-repo"
            repo.mkdir()
            self.assertIsNone(
                prescan_guard._record_audit_event(ap, ap.parse_args([]), repo, action="scan:run", outcome="PASS")
            )

            log_path = repo / "audit.jsonl"
            err = prescan_guard._record_audit_event(
                ap,
                ap.parse_args(["--audit-log", "audit.jsonl", "--actor", "ci-bot"]),
                repo,
                action="scan:run",
                outcome="PASS",
                details={"findingCount": 0},
            )
            self.assertIsNone(err)
            self.assertTrue(audit_trail.verify_log(log_path).ok)
            entry = json.loads(log_path.read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual((entry["seq"], entry["actor"], entry["action"], entry["outcome"]), (1, "ci-bot", "scan:run", "PASS"))
            self.assertEqual(entry["prevHash"], audit_trail.GENESIS_PREV_HASH)
            contract_view = {
                "seq": entry["seq"],
                "prev_hash": entry["prevHash"],
                "entry_hash": entry["entryHash"],
                "action": entry["action"],
                "timestamp_utc": entry["timestampUtc"],
            }
            self.assertEqual(contract_schemas.validate_audit_event(contract_view), [])

            # Symlink audit log fails closed.
            sym_log = repo / "sym.jsonl"
            os.symlink(repo / "target.jsonl", sym_log)
            sym_err = prescan_guard._record_audit_event(
                ap, ap.parse_args(["--audit-log", "sym.jsonl"]), repo, action="scan:run", outcome="PASS"
            )
            self.assertIsNotNone(sym_err)

            # Missing audit_trail module fails closed.
            with mock.patch.object(prescan_guard, "audit_trail", None):
                mod_err = prescan_guard._record_audit_event(
                    ap, ap.parse_args(["--audit-log", "audit.jsonl"]), repo, action="scan:run", outcome="PASS"
                )
                self.assertIn("audit_trail", mod_err or "")

            # Blank and NUL audit paths exit 2 via argparse.
            for bad in ("   ", "audit\x00.jsonl"):
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
                    prescan_guard._record_audit_event(
                        ap, ap.parse_args(["--audit-log", bad]), repo, action="scan:run", outcome="PASS"
                    )
                self.assertEqual(cm.exception.code, 2)

    def test_sibling_loader_config_exemption_and_safe_rim_path_boundaries(self) -> None:
        # _load_sibling_module rejects traversal, empty, and non-string module names fail-closed.
        for bad_name in ("", "../prescan_guard", "sub/mod", "a.b", 123):
            self.assertIsNone(prescan_guard._load_sibling_module(bad_name))  # type: ignore[arg-type]

        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as outside_td:
            real_repo = Path(td) / "real-repo"
            real_repo.mkdir()
            repo_alias = Path(td) / "repo-alias"
            os.symlink(real_repo, repo_alias)

            target = real_repo / "prescan_guard.py"
            target.write_text("safe = 1\n", encoding="utf-8")
            outside = Path(outside_td) / "victim.txt"
            outside.write_text("untouched\n", encoding="utf-8")
            os.symlink(outside, real_repo / "escaped.py")

            # _is_config_source_file ignores non-string, blank, and NUL source_path attributes safely.
            for bad_cfg in (
                SimpleNamespace(source_path=123),
                SimpleNamespace(source_path=True),
                SimpleNamespace(source_path="   "),
                SimpleNamespace(source_path="cfg\x00.json"),
            ):
                self.assertFalse(prescan_guard._is_config_source_file(target, bad_cfg))

            # _resolve_safe_rim_path handles unresolved symlinked repo roots while blocking escapes.
            self.assertEqual(prescan_guard._resolve_safe_rim_path(repo_alias, "prescan_guard.py"), target.resolve())
            for bad_rel in ("", ".", "../outside", "a\\b.py", "bad\x00.py", "escaped.py", 123):
                self.assertIsNone(prescan_guard._resolve_safe_rim_path(repo_alias, bad_rel))

    def test_generate_rim_and_cli_reject_symlink_and_directory_output_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as outside_td:
            fx = self._make_rim_output_fixture(td, outside_td)
            real_repo, outside, outside_dir = fx["real_repo"], fx["outside"], fx["outside_dir"]

            for bad_abs in (
                fx["rim_link"],
                fx["rim_linked_dir"] / "out.json",
                real_repo.resolve() / "rim-linked-dir" / "out.json",
            ):
                with self.assertRaisesRegex(ValueError, "symlink"):
                    prescan_guard.generate_rim(real_repo, bad_abs)
            with self.assertRaisesRegex(ValueError, "directory"):
                prescan_guard.generate_rim(real_repo, fx["rim_dir"])

            # Relative output paths with symlinked ancestor directories and nonexistent-parent '..' traversal fail closed.
            prev_cwd = os.getcwd()
            try:
                os.chdir(real_repo)
                for bad_rel_symlink in (
                    Path("rim-linked-dir/out.json"),
                    Path("rim-link.json"),
                    Path("sub/../rim-linked-dir/out.json"),
                    Path("sub/../rim-link.json"),
                    Path("sub/../dangling.json"),
                ):
                    with self.assertRaisesRegex(ValueError, "symlink"):
                        prescan_guard.generate_rim(real_repo, bad_rel_symlink)
                for bad_rel_dir in (Path("rim-dir"), Path("sub/../rim-dir")):
                    with self.assertRaisesRegex(ValueError, "directory"):
                        prescan_guard.generate_rim(real_repo, bad_rel_dir)
                self.assertFalse((real_repo / "sub").exists())
            finally:
                os.chdir(prev_cwd)

            self._assert_cli_generate_rim_rejects_targets(
                real_repo,
                (
                    "rim-link.json",
                    "rim-linked-dir/out.json",
                    str(real_repo / "rim-linked-dir" / "out.json"),
                    str(real_repo.resolve() / "rim-linked-dir" / "out.json"),
                    "rim-dir",
                ),
            )
            self.assertEqual(outside.read_text(encoding="utf-8"), "untouched\n")
            self.assertFalse((outside_dir / "out.json").exists())
            self.assertFalse((outside_dir / "missing.json").exists())

    def test_workflow_scanner_and_backup_recovery_companion_seams(self) -> None:
        self.assertIs(prescan_guard.backup_recovery, backup_recovery)
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            wf_dir = repo / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            wf_text = "name: ci\non: push\n"
            (wf_dir / "ci.yml").write_text(wf_text, encoding="utf-8")
            self.assertEqual(
                prescan_guard.scan_github_workflows(repo),
                prescan_workflow_scanner.scan_workflow_text(".github/workflows/ci.yml", wf_text),
            )
            with mock.patch.object(prescan_guard, "prescan_workflow_scanner", None):
                with self.assertRaisesRegex(ValueError, "prescan_workflow_scanner"):
                    prescan_guard.scan_github_workflows(repo)

            # Backup recovery companion snapshots a generated RIM manifest and satisfies contract_schemas.
            rim_path = repo / prescan_guard.DEFAULT_RIM_MANIFEST
            prescan_guard.generate_rim(repo, rim_path)
            backup_dir = Path(td) / "backups"
            result = prescan_guard.backup_recovery.create_backup([rim_path], backup_dir, label="rim")
            self.assertEqual(contract_schemas.validate_backup_manifest(result["manifest"]), [])
            self.assertTrue(prescan_guard.backup_recovery.verify_backup(Path(result["snapshotDir"]))["ok"])

    def test_quota_and_rate_limiter_seams_fail_closed_when_module_missing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            in_repo_cfg = repo / ".prescan-quotas.json"
            in_repo_cfg.write_text('{"maxFiles": 5}\n', encoding="utf-8")
            empty_cfg = repo / "empty-quotas.json"
            empty_cfg.write_text("{}\n", encoding="utf-8")
            ext_cfg = Path(td) / "ext-quotas.json"
            ext_cfg.write_text('{"maxFiles": 5}\n', encoding="utf-8")

            self.assertEqual(prescan_guard._load_quota_tracker(repo, None), (None, prescan_guard.DEFAULT_QUOTA_FILE))
            self.assertEqual(prescan_guard._load_quota_tracker(repo, empty_cfg), (None, prescan_guard.DEFAULT_QUOTA_FILE))
            tracker_in, report_in = prescan_guard._load_quota_tracker(repo, in_repo_cfg)
            self.assertIsInstance(tracker_in, rate_limit_guard.ScanQuotaTracker)
            self.assertEqual(report_in, ".prescan-quotas.json")
            tracker_ext, report_ext = prescan_guard._load_quota_tracker(repo, ext_cfg)
            self.assertIsInstance(tracker_ext, rate_limit_guard.ScanQuotaTracker)
            self.assertEqual(report_ext, "ext-quotas.json")

            policy = rate_limit_guard.RateLimitPolicy(max_requests=1, window_seconds=60.0)
            limiter = rate_limit_guard.SlidingWindowRateLimiter(policy)
            self.assertIsNone(prescan_guard._rate_limit_finding(repo, limiter, ".prescan-quotas.json"))
            denied = prescan_guard._rate_limit_finding(repo, limiter, ".prescan-quotas.json")
            self.assertIsNotNone(denied)
            self.assertEqual(denied["ruleId"], "NSA-RATE-01")  # type: ignore[index]

            with mock.patch.object(prescan_guard, "rate_limit_guard", None):
                with self.assertRaisesRegex(ValueError, "rate_limit_guard"):
                    prescan_guard._load_quota_tracker(repo, in_repo_cfg)
                with self.assertRaisesRegex(ValueError, "rate_limit_guard"):
                    prescan_guard._rate_limit_finding(repo, limiter, ".prescan-quotas.json")


if __name__ == "__main__":
    unittest.main()
