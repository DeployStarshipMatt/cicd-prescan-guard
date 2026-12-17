"""Direct unit, negative-path, and boundary characterization tests for prescan_guard_adapter.py."""

from __future__ import annotations

import ast
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import install_prescan_guard  # noqa: E402
import prescan_guard  # noqa: E402
import prescan_guard_adapter  # noqa: E402
import rate_limit_guard  # noqa: E402


def _direct_top_level_imports(py_path: Path) -> set[str]:
    tree = ast.parse(py_path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names.add(node.module.split(".")[0])
    return names


def _copy_sibling_modules(tool_dir: Path, *, exclude: set[str] = frozenset()) -> None:
    for src in ROOT.glob("*.py"):
        if src.name not in exclude:
            shutil.copy2(src, tool_dir / src.name)


def _run_isolated_prescan(tool_dir: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", "-S", "-B", str(tool_dir / "prescan_guard.py"), *args],
        capture_output=True,
        text=True,
    )


class TestPrescanGuardAdapterBoundary(unittest.TestCase):
    def test_prescan_guard_routes_companion_imports_through_adapter(self) -> None:
        direct_imports = _direct_top_level_imports(ROOT / "prescan_guard.py")
        self.assertIn("prescan_guard_adapter", direct_imports)
        for companion in prescan_guard_adapter.COMPANION_MODULE_NAMES:
            self.assertNotIn(
                companion,
                direct_imports,
                f"prescan_guard.py must import {companion} via prescan_guard_adapter, not directly",
            )

    def test_companion_registry_matches_prescan_guard_bindings(self) -> None:
        registry = prescan_guard_adapter.get_companion_registry()
        self.assertEqual(registry.available_names(), prescan_guard_adapter.COMPANION_MODULE_NAMES)
        self.assertIs(prescan_guard.prescan_workflow_scanner, registry.workflow_scanner)
        self.assertIs(prescan_guard.secrets_ip_guard, registry.secrets_ip_guard)
        self.assertIs(prescan_guard.rate_limit_guard, registry.rate_limit_guard)
        self.assertIs(prescan_guard.auth_rbac_guard, registry.auth_rbac_guard)
        self.assertIs(prescan_guard.audit_trail, registry.audit_trail)
        self.assertIs(prescan_guard.backup_recovery, registry.backup_recovery)
        self.assertIs(prescan_guard.contract_schemas, registry.contract_schemas)


class TestLoadSiblingModuleNegativePaths(unittest.TestCase):
    def test_rejects_invalid_names_symlinks_and_directories(self) -> None:
        for bad_name in ("", "../escape", "foo.bar", "123invalid", None, 42):
            with self.subTest(bad_name=bad_name):
                self.assertIsNone(prescan_guard_adapter._load_sibling_module(bad_name))  # type: ignore[arg-type]

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            anchor = tmp_path / "anchor.py"
            anchor.write_text("# anchor\n", encoding="utf-8")

            target = tmp_path / "real_target.py"
            target.write_text("VALUE = 1\n", encoding="utf-8")
            os.symlink(target, tmp_path / "_symlink_sibling.py")
            self.assertIsNone(
                prescan_guard_adapter._load_sibling_module("_symlink_sibling", anchor_file=anchor)
            )

            (tmp_path / "_dir_sibling.py").mkdir()
            self.assertIsNone(
                prescan_guard_adapter._load_sibling_module("_dir_sibling", anchor_file=anchor)
            )

    def test_cleans_sys_modules_on_exec_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            anchor = tmp_path / "anchor.py"
            anchor.write_text("# anchor\n", encoding="utf-8")
            broken_name = "_adapter_broken_sibling_test_mod"
            (tmp_path / f"{broken_name}.py").write_text("raise RuntimeError('adapter-boom')\n", encoding="utf-8")
            sys.modules.pop(broken_name, None)
            try:
                with self.assertRaisesRegex(RuntimeError, "adapter-boom"):
                    prescan_guard_adapter._load_sibling_module(broken_name, anchor_file=anchor)
                self.assertNotIn(broken_name, sys.modules)
            finally:
                sys.modules.pop(broken_name, None)

    def test_optional_sibling_loader_rejects_invalid_and_missing_names(self) -> None:
        for bad_name in ("", "../escape", "foo.bar", "123invalid", None, 42, "_missing_companion_xyz"):
            with self.subTest(bad_name=bad_name):
                self.assertIsNone(prescan_guard._load_optional_sibling_module(bad_name))  # type: ignore[arg-type]


class TestAdapterOperations(unittest.TestCase):
    def test_scan_workflow_text_positive_and_missing_module(self) -> None:
        wf = "name: ci\non: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n"
        findings = prescan_guard_adapter.scan_workflow_text(".github/workflows/ci.yml", wf)
        self.assertTrue(any(f["ruleId"] == "NSA-GHA-02" for f in findings))
        with self.assertRaisesRegex(ValueError, "prescan_workflow_scanner module is required"):
            prescan_guard_adapter.scan_workflow_text(
                ".github/workflows/ci.yml", wf, scanner_mod=None, use_default=False
            )

    def test_contract_schema_validation_adapters(self) -> None:
        self.assertIsNone(
            prescan_guard_adapter.validate_report_payload({}, schema_mod=None, use_default=False)
        )
        self.assertIsNone(
            prescan_guard_adapter.validate_sarif_payload({}, schema_mod=None, use_default=False)
        )
        report_errors = prescan_guard_adapter.validate_report_payload({"status": "INVALID"})
        self.assertIsInstance(report_errors, list)
        self.assertTrue(len(report_errors or []) > 0)
        sarif_errors = prescan_guard_adapter.validate_sarif_payload({"version": "1.0.0"})
        self.assertIsInstance(sarif_errors, list)
        self.assertTrue(len(sarif_errors or []) > 0)

    def test_rbac_adapter_allow_deny_malformed_and_missing_module(self) -> None:
        self.assertEqual(
            prescan_guard_adapter.default_rbac_policy_filename(rbac_mod=None, use_default=False),
            ".prescan-rbac.json",
        )
        with tempfile.TemporaryDirectory() as tmp:
            policy_path = Path(tmp) / ".prescan-rbac.json"
            policy_path.write_text(
                json.dumps({"bindings": [{"actor": "alice", "roles": ["developer"], "resources": ["*"]}]}),
                encoding="utf-8",
            )
            self.assertIsNone(
                prescan_guard_adapter.enforce_rbac_action(
                    policy_path, actor="alice", action="scan:run", resource="repo:demo"
                )
            )
            denied = prescan_guard_adapter.enforce_rbac_action(
                policy_path, actor="", action="scan:run", resource="repo:demo"
            )
            self.assertIsNotNone(denied)
            self.assertIn("RBAC denied action 'scan:run'", denied or "")
            self.assertIn("<anonymous>", denied or "")

            missing = prescan_guard_adapter.enforce_rbac_action(
                policy_path,
                actor="alice",
                action="scan",
                resource="repo:demo",
                rbac_mod=None,
                use_default=False,
            )
            self.assertEqual(missing, "auth_rbac_guard module is required to enforce an RBAC policy")

            policy_path.write_text("{not-json", encoding="utf-8")
            bad_err = prescan_guard_adapter.enforce_rbac_action(
                policy_path, actor="alice", action="scan", resource="repo:demo"
            )
            self.assertIsNotNone(bad_err)

    def test_audit_adapter_append_symlink_rejection_and_missing_module(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            log_path = tmp_path / "audit.jsonl"
            err = prescan_guard_adapter.append_audit_event(
                log_path,
                actor="  ",
                action="scan",
                resource="repo:demo",
                outcome="pass",
                details={"count": 0},
            )
            self.assertIsNone(err)
            entry = json.loads(log_path.read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual(entry["actor"], "local-cli")
            self.assertEqual(entry["action"], "scan")

            sym_log = tmp_path / "sym-audit.jsonl"
            os.symlink(log_path, sym_log)
            sym_err = prescan_guard_adapter.append_audit_event(
                sym_log, actor="ci", action="scan", resource="repo:demo", outcome="pass"
            )
            self.assertIsNotNone(sym_err)

            missing = prescan_guard_adapter.append_audit_event(
                log_path,
                actor="ci",
                action="scan",
                resource="repo:demo",
                outcome="pass",
                audit_mod=None,
                use_default=False,
            )
            self.assertEqual(missing, "audit_trail module is required for --audit-log")

    def test_denylist_quota_and_rate_limit_adapters(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            denylist_path = tmp_path / ".prescan-denylist.json"
            denylist_path.write_text(json.dumps({"blockedFilenames": ["secret.key"]}), encoding="utf-8")
            cfg = prescan_guard_adapter.load_denylist_config(denylist_path)
            self.assertIn("secret.key", cfg.blocked_filenames)
            with self.assertRaisesRegex(ValueError, "secrets_ip_guard module is required"):
                prescan_guard_adapter.load_denylist_config(
                    denylist_path, secrets_mod=None, use_default=False
                )

            quota_path = tmp_path / ".prescan-quotas.json"
            quota_path.write_text(json.dumps({"maxFiles": 10}), encoding="utf-8")
            tracker, quota_cfg = prescan_guard_adapter.load_quota_tracker(quota_path)
            self.assertIsNotNone(tracker)
            self.assertEqual(quota_cfg.max_files, 10)
            with self.assertRaisesRegex(ValueError, "rate_limit_guard module is required"):
                prescan_guard_adapter.load_quota_tracker(
                    quota_path, rate_mod=None, use_default=False
                )

            limiter = rate_limit_guard.SlidingWindowRateLimiter(
                rate_limit_guard.RateLimitPolicy(max_requests=2, window_seconds=60.0)
            )
            decision, match = prescan_guard_adapter.check_invocation_rate_limit("repo:demo", limiter)
            self.assertTrue(decision.allowed)
            self.assertIsNone(match)
            with self.assertRaisesRegex(ValueError, "rate_limit_guard module is required"):
                prescan_guard_adapter.check_invocation_rate_limit(
                    "repo:demo", limiter, rate_mod=None, use_default=False
                )

    def test_isolated_symlinked_adapter_fails_closed_for_workflow_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            tool_dir = tmp_path / "tool"
            tool_dir.mkdir()
            shutil.copy2(ROOT / "prescan_guard.py", tool_dir / "prescan_guard.py")
            os.symlink(ROOT / "prescan_guard_adapter.py", tool_dir / "prescan_guard_adapter.py")

            repo = tmp_path / "repo"
            wf_dir = repo / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text("name: ci\non: push\n", encoding="utf-8")

            proc = subprocess.run(
                [sys.executable, "-I", "-S", "-B", str(tool_dir / "prescan_guard.py"), "--repo", str(repo), "--mode", "full"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertIn("prescan_workflow_scanner", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)

    def test_isolated_missing_or_symlinked_adapter_with_all_companions_degrades_cleanly(self) -> None:
        wf_body = (
            "name: ci\non: push\npermissions:\n  contents: read\njobs:\n  t:\n"
            "    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n"
        )
        for adapter_mode in ("missing", "symlink"):
            with self.subTest(adapter_mode=adapter_mode), tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                tool_dir = tmp_path / "tool"
                tool_dir.mkdir()
                _copy_sibling_modules(tool_dir, exclude={"prescan_guard_adapter.py"})
                if adapter_mode == "symlink":
                    os.symlink(ROOT / "prescan_guard_adapter.py", tool_dir / "prescan_guard_adapter.py")

                clean_repo = tmp_path / "clean_repo"
                clean_repo.mkdir()
                (clean_repo / "app.py").write_text("value = 1\n", encoding="utf-8")
                clean_proc = _run_isolated_prescan(tool_dir, "--repo", str(clean_repo), "--mode", "full", "--strict", "--json")
                self.assertEqual(clean_proc.returncode, 0, clean_proc.stderr)
                self.assertNotIn("Traceback", clean_proc.stderr)
                self.assertEqual(json.loads(clean_proc.stdout)["status"], "PASS")

                wf_repo = tmp_path / "wf_repo"
                wf_dir = wf_repo / ".github" / "workflows"
                wf_dir.mkdir(parents=True)
                (wf_dir / "ci.yml").write_text(wf_body, encoding="utf-8")
                wf_proc = _run_isolated_prescan(tool_dir, "--repo", str(wf_repo), "--mode", "full", "--strict", "--json")
                self.assertEqual(wf_proc.returncode, 1, wf_proc.stderr)
                self.assertNotIn("Traceback", wf_proc.stderr)
                self.assertIn("NSA-GHA-01", {f["ruleId"] for f in json.loads(wf_proc.stdout)["findings"]})

                denylist = clean_repo / ".prescan-denylist.json"
                denylist.write_text(json.dumps({"blockedFilenames": ["secret.key"]}), encoding="utf-8")
                deny_proc = _run_isolated_prescan(tool_dir, "--repo", str(clean_repo), "--mode", "full", "--denylist", str(denylist))
                self.assertEqual(deny_proc.returncode, 2, deny_proc.stderr)
                self.assertIn("secrets_ip_guard", deny_proc.stderr)
                self.assertNotIn("Traceback", deny_proc.stderr)

    def test_isolated_missing_adapter_and_workflow_scanner_with_other_companions_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            tool_dir = tmp_path / "tool"
            tool_dir.mkdir()
            _copy_sibling_modules(tool_dir, exclude={"prescan_guard_adapter.py", "prescan_workflow_scanner.py"})

            repo = tmp_path / "repo"
            wf_dir = repo / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text("name: ci\non: push\n", encoding="utf-8")

            proc = subprocess.run(
                [sys.executable, "-I", "-S", "-B", str(tool_dir / "prescan_guard.py"), "--repo", str(repo), "--mode", "full"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertIn("prescan_workflow_scanner", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)

    def test_installer_copies_adapter_and_rejects_symlink_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            install_prescan_guard.install(repo)
            self.assertTrue((repo / ".git" / "prescan_guard_adapter.py").is_file())

            bad_repo = Path(tmp) / "bad_repo"
            bad_repo.mkdir()
            subprocess.run(["git", "init", "-q", str(bad_repo)], check=True)
            os.symlink(ROOT / "prescan_guard_adapter.py", bad_repo / ".git" / "prescan_guard_adapter.py")
            with self.assertRaisesRegex(ValueError, "symlinked companion adapter module copy"):
                install_prescan_guard.install(bad_repo)


if __name__ == "__main__":
    unittest.main()
