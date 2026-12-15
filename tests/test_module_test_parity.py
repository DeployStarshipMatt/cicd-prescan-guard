#!/usr/bin/env python3
"""Unit and boundary tests for scripts/module_test_parity.py."""

from __future__ import annotations

import io
import json
import os
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import module_test_parity  # noqa: E402


def _write(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _minimal_clean_repo(base: Path) -> Path:
    _write(base / "alpha.py", "def greet() -> str:\n    return 'hi'\n")
    _write(
        base / "tests" / "test_alpha.py",
        "import unittest\n"
        "import alpha\n"
        "class AlphaTests(unittest.TestCase):\n"
        "    def test_greet(self) -> None:\n"
        "        self.assertEqual(alpha.greet(), 'hi')\n",
    )
    _write(
        base / "pyproject.toml",
        '[tool.setuptools]\npy-modules = ["alpha"]\n',
    )
    return base


class TestModuleTestParityLiveRepo(unittest.TestCase):
    def test_live_repository_passes_with_zero_findings(self) -> None:
        report = module_test_parity.audit_module_test_parity(ROOT)
        self.assertEqual(report["status"], "PASS", report["findings"])
        self.assertEqual(report["exitCode"], 0)
        self.assertEqual(report["findingCount"], 0)
        self.assertIn("auth_rbac_tokens.py", report["checkedModules"])
        self.assertIn("contract_schemas_helpers.py", report["checkedModules"])
        self.assertIn("scripts/module_test_parity.py", report["checkedModules"])
        self.assertIn("tests/test_auth_rbac_tokens.py", report["checkedTests"])
        self.assertIn("tests/test_module_test_parity.py", report["checkedTests"])

    def test_cli_json_and_text_modes_on_live_repo(self) -> None:
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = module_test_parity.main(["--repo", str(ROOT), "--json"])
        self.assertEqual(rc, 0, err.getvalue())
        self.assertEqual(err.getvalue(), "")
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["status"], "PASS")
        self.assertEqual(payload["findings"], [])

        out_text = io.StringIO()
        with redirect_stdout(out_text):
            rc_text = module_test_parity.main(["--repo", str(ROOT)])
        self.assertEqual(rc_text, 0)
        self.assertIn("Module Test Parity -> PASS", out_text.getvalue())

    def test_ci_workflow_runs_module_test_parity_gate(self) -> None:
        ci_text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("python3 -B scripts/module_test_parity.py --repo .", ci_text)


class TestModuleTestParityRulesAndNegativePaths(unittest.TestCase):
    def test_detects_untested_module_and_ignores_comment_or_string_imports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _minimal_clean_repo(Path(tmp))
            _write(repo / "extracted_helper.py", "def helper() -> int:\n    return 1\n")
            _write(
                repo / "tests" / "test_fake.py",
                "import unittest\n"
                "# import extracted_helper\n"
                'DOC = "from extracted_helper import helper"\n'
                "class FakeTests(unittest.TestCase):\n"
                "    def test_noop(self) -> None:\n"
                "        self.assertTrue(True)\n",
            )
            report = module_test_parity.audit_module_test_parity(repo)
        self.assertEqual(report["exitCode"], 1)
        rules = [(f["ruleId"], f["path"]) for f in report["findings"]]
        self.assertIn(("MOD-TEST-01", "extracted_helper.py"), rules)

    def test_rejects_empty_stub_or_unconditionally_skipped_test_modules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _minimal_clean_repo(Path(tmp))
            _write(repo / "beta.py", "VALUE = 1\n")
            _write(
                repo / "tests" / "test_beta.py",
                "import unittest\n"
                "import beta\n"
                "class BetaTests(unittest.TestCase):\n"
                "    @unittest.skip('stub')\n"
                "    def test_skipped(self) -> None:\n"
                "        self.assertEqual(beta.VALUE, 1)\n"
                "    @unittest.skipIf(True, 'always skipped')\n"
                "    def test_skip_if_true(self) -> None:\n"
                "        self.assertEqual(beta.VALUE, 1)\n"
                "    @unittest.skipUnless(False, 'never runs')\n"
                "    def test_skip_unless_false(self) -> None:\n"
                "        self.assertEqual(beta.VALUE, 1)\n",
            )
            report = module_test_parity.audit_module_test_parity(repo)
        self.assertEqual(report["exitCode"], 1)
        self.assertIn(("MOD-TEST-01", "beta.py"), [(f["ruleId"], f["path"]) for f in report["findings"]])

    def test_relative_import_does_not_satisfy_root_module_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _minimal_clean_repo(Path(tmp))
            _write(repo / "gamma.py", "X = 2\n")
            _write(
                repo / "tests" / "test_gamma.py",
                "import unittest\n"
                "from . import gamma\n"
                "class GammaTests(unittest.TestCase):\n"
                "    def test_x(self) -> None:\n"
                "        self.assertIsNotNone(gamma)\n",
            )
            report = module_test_parity.audit_module_test_parity(repo)
        self.assertIn(("MOD-TEST-01", "gamma.py"), [(f["ruleId"], f["path"]) for f in report["findings"]])

    def test_root_and_scripts_same_stem_collision_requires_explicit_scripts_import(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _minimal_clean_repo(Path(tmp))
            _write(repo / "scripts" / "alpha.py", "def cli() -> int:\n    return 0\n")
            report = module_test_parity.audit_module_test_parity(repo)
            self.assertIn(("MOD-TEST-01", "scripts/alpha.py"), [(f["ruleId"], f["path"]) for f in report["findings"]])

            _write(
                repo / "tests" / "test_scripts_alpha.py",
                "import unittest\n"
                "from scripts import alpha as script_alpha\n"
                "class ScriptAlphaTests(unittest.TestCase):\n"
                "    def test_cli(self) -> None:\n"
                "        self.assertEqual(script_alpha.cli(), 0)\n",
            )
            report_ok = module_test_parity.audit_module_test_parity(repo)
            self.assertEqual(report_ok["status"], "PASS", report_ok["findings"])

    def test_local_testcase_base_class_subclass_counts_as_active(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _minimal_clean_repo(Path(tmp))
            _write(repo / "delta.py", "FLAG = True\n")
            _write(
                repo / "tests" / "test_delta.py",
                "import unittest\n"
                "import delta\n"
                "class BaseTest(unittest.TestCase):\n"
                "    pass\n"
                "class DeltaTests(BaseTest):\n"
                "    def test_flag(self) -> None:\n"
                "        self.assertTrue(delta.FLAG)\n",
            )
            report = module_test_parity.audit_module_test_parity(repo)
        self.assertEqual(report["status"], "PASS", report["findings"])

    def test_auth_rbac_tokens_contract_fails_closed_when_missing_or_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _minimal_clean_repo(Path(tmp))
            _write(
                repo / "auth_rbac_tokens.py",
                "class Principal: pass\n"
                "def mint_signed_token(): pass\n"
                "def verify_signed_token(): pass\n",
            )
            _write(
                repo / "tests" / "test_other.py",
                "import unittest\n"
                "import auth_rbac_tokens\n"
                "class Other(unittest.TestCase):\n"
                "    def test_ok(self) -> None:\n"
                "        self.assertIsNotNone(auth_rbac_tokens)\n",
            )
            rep_missing = module_test_parity.audit_module_test_parity(repo)
            self.assertIn(
                ("MOD-AUTH-01", "tests/test_auth_rbac_tokens.py"),
                [(f["ruleId"], f["path"]) for f in rep_missing["findings"]],
            )

            # Present file that only references symbols in a skipped method must still fail closed.
            _write(
                repo / "tests" / "test_auth_rbac_tokens.py",
                "import unittest\n"
                "import auth_rbac_tokens as tokens\n"
                "class TokenTests(unittest.TestCase):\n"
                "    def test_active(self) -> None:\n"
                "        self.assertIsNotNone(tokens.Principal)\n"
                "    @unittest.skip('disabled')\n"
                "    def test_skipped(self) -> None:\n"
                "        _ = (tokens.mint_signed_token, tokens.verify_signed_token)\n",
            )
            rep_incomplete = module_test_parity.audit_module_test_parity(repo)
            auth_findings = [f for f in rep_incomplete["findings"] if f["ruleId"] == "MOD-AUTH-01"]
            self.assertEqual(len(auth_findings), 1)
            self.assertIn("mint_signed_token", auth_findings[0]["message"])
            self.assertIn("verify_signed_token", auth_findings[0]["message"])

    def test_pyproject_packaging_closure_and_validation_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _minimal_clean_repo(Path(tmp))
            _write(repo / "helper.py", "X = 1\n")
            _write(repo / "alpha.py", "import helper\ndef greet() -> int:\n    return helper.X\n")
            _write(
                repo / "tests" / "test_helper.py",
                "import unittest\n"
                "import helper\n"
                "class HelperTests(unittest.TestCase):\n"
                "    def test_x(self) -> None:\n"
                "        self.assertEqual(helper.X, 1)\n",
            )
            rep = module_test_parity.audit_module_test_parity(repo)
            self.assertIn(("MOD-PKG-01", "helper.py"), [(f["ruleId"], f["path"]) for f in rep["findings"]])

            # Invalid identifier / padded name / nonexistent module / malformed TOML all fail closed.
            for bad_toml in (
                '[tool.setuptools]\npy-modules = [" alpha "]\n',
                '[tool.setuptools]\npy-modules = ["../evil"]\n',
                '[tool.setuptools]\npy-modules = ["alpha", "ghost_module"]\n',
                "[tool.setuptools\n",
            ):
                with self.subTest(toml=bad_toml):
                    _write(repo / "pyproject.toml", bad_toml)
                    r = module_test_parity.audit_module_test_parity(repo)
                    self.assertIn("MOD-PKG-01", [f["ruleId"] for f in r["findings"]])

    def test_syntax_non_utf8_and_nul_bytes_report_mod_syntax_01(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _minimal_clean_repo(Path(tmp))
            _write(repo / "broken_syntax.py", "def broken(:\n")
            (repo / "bad_utf8.py").write_bytes(b"\xff\xfe\xfd")
            (repo / "nul_byte.py").write_bytes(b"x = 1\x00\n")
            rep = module_test_parity.audit_module_test_parity(repo)
        syntax_paths = {f["path"] for f in rep["findings"] if f["ruleId"] == "MOD-SYNTAX-01"}
        self.assertEqual(syntax_paths, {"broken_syntax.py", "bad_utf8.py", "nul_byte.py"})

    def test_symlinks_and_directories_masquerading_as_files_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outside = root / "outside.py"
            outside.write_text("X = 1\n", encoding="utf-8")
            repo = _minimal_clean_repo(root / "repo")
            (repo / "linked.py").symlink_to(outside)
            (repo / "fake_dir.py").mkdir()
            (repo / "scripts").symlink_to(root)
            rep = module_test_parity.audit_module_test_parity(repo)
        path_findings = {f["path"] for f in rep["findings"] if f["ruleId"] == "MOD-PATH-01"}
        self.assertEqual(path_findings, {"linked.py", "fake_dir.py", "scripts"})

    def test_cli_input_errors_exit_two(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_file = _write(root / "not_a_dir.txt", "hi")
            real_dir = root / "real_dir"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)

            for bad_repo in ("", "   ", "bad\x00repo", str(root / "missing"), str(real_file), str(sym_dir)):
                with self.subTest(repo=bad_repo):
                    err = io.StringIO()
                    with redirect_stderr(err):
                        rc = module_test_parity.main(["--repo", bad_repo])
                    self.assertEqual(rc, 2)
                    self.assertIn("module_test_parity: error:", err.getvalue())

    def test_unreadable_python_file_reports_mod_syntax_01_without_traceback(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("chmod 000 does not prevent root reads")
        with tempfile.TemporaryDirectory() as tmp:
            repo = _minimal_clean_repo(Path(tmp))
            secret_mod = _write(repo / "unreadable.py", "X = 1\n")
            secret_mod.chmod(0)
            try:
                rep = module_test_parity.audit_module_test_parity(repo)
            finally:
                secret_mod.chmod(stat.S_IRUSR | stat.S_IWUSR)
        self.assertIn(("MOD-SYNTAX-01", "unreadable.py"), [(f["ruleId"], f["path"]) for f in rep["findings"]])


if __name__ == "__main__":
    unittest.main()
