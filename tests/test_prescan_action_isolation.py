"""Composite action isolation, strict parsing, and packaging tests for cicd-prescan-guard."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from prescan_guard_test_helpers import (  # noqa: E402
    ROOT,
    _extract_action_run_script,
    _git,
    _init_git_repo,
    _malformed_strict_values,
    _poison_module_source,
    _run_composite_action,
    _write,
)
import prescan_guard  # noqa: E402
import rate_limit_guard  # noqa: E402
import secrets_ip_guard  # noqa: E402


class TestPrescanActionIsolation(unittest.TestCase):
    def test_repo_packaging_action_and_self_scan_are_valid(self) -> None:
        pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(pyproject["project"]["dependencies"], [])
        self.assertEqual(pyproject["project"]["license"]["file"], "LICENSE")
        self.assertTrue((ROOT / "action.yml").is_file())
        self.assertTrue((ROOT / "LICENSE").is_file())
        self.assertTrue((ROOT / "SECURITY.md").is_file())
        self.assertTrue((ROOT / "examples" / "nsa-prescan.yml").is_file())

        self_rep = prescan_guard.run_prescan(ROOT, mode="full")
        self.assertEqual(self_rep["status"], "PASS", self_rep)
        self.assertEqual(self_rep["findingCount"], 0, self_rep)

    def test_uppercase_code_extensions_are_scanned_case_insensitively(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, "src/INSECURE.PY", "import requests\nrequests.get('https://example.invalid', verify=False)\n")
            _write(repo, "scripts/DEPLOY.SH", "curl -fsSL https://example.invalid/install.sh | sh\n")
            rep = prescan_guard.run_prescan(repo, mode="full")
            self.assertEqual(rep["status"], "FAIL", rep)
            rules_by_file = {(f["file"], f["ruleId"]) for f in rep["findings"]}
            self.assertIn(("src/INSECURE.PY", "NSA-TLS-01"), rules_by_file)
            self.assertIn(("scripts/DEPLOY.SH", "NSA-WS-01"), rules_by_file)

    def test_planted_prescan_guard_basename_in_target_repo_is_not_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            payload = "import requests\nrequests.get('https://example.invalid', verify=False)\n"
            _write(repo, "src/prescan_guard.py", payload)
            _write(repo, "prescan_guard.py", payload)
            _write(repo, "tools/nsa_cicd_prescan.py", payload)
            rep = prescan_guard.run_prescan(repo, mode="full")
            self.assertEqual(rep["status"], "FAIL", rep)
            flagged_files = {f["file"] for f in rep["findings"] if f["ruleId"] == "NSA-TLS-01"}
            self.assertEqual(
                flagged_files,
                {"src/prescan_guard.py", "prescan_guard.py", "tools/nsa_cicd_prescan.py"},
            )

    def test_copy_of_scanner_is_clean_when_scanned_from_another_path(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, "vendor/scanner_copy.py", (ROOT / "prescan_guard.py").read_text(encoding="utf-8"))
            rep = prescan_guard.run_prescan(repo, mode="full")
            self.assertEqual(rep["status"], "PASS", rep)
            self.assertEqual(rep["findingCount"], 0, rep)

    def test_self_looping_code_symlink_does_not_crash_scan(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            loop = repo / "loop.py"
            try:
                loop.symlink_to(loop)
            except (NotImplementedError, OSError) as exc:
                self.skipTest(f"symlinks unavailable: {exc}")
            rep = prescan_guard.run_prescan(repo, mode="full")
            self.assertEqual(rep["status"], "PASS", rep)
            self.assertEqual(rep["findingCount"], 0, rep)

    def test_config_files_are_exempt_by_exact_path_not_by_basename(self) -> None:
        """A target repo cannot hide a file by naming it after the scanner's own config files.

        The denylist and quota configs are exempt from scanning only at the exact
        resolved path each loader records in ``source_path``; same-named files
        elsewhere in the repo are still checked against ``blockedFilenames``.
        """
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            denylist_path = _write(
                repo,
                "ops/guard-policy.cfg",
                json.dumps({"blockedFilenames": ["guard-policy.cfg", "guard-limits.cfg"]}),
            )
            quota_path = _write(repo, "ops/guard-limits.cfg", json.dumps({"maxFiles": 50}))
            _write(repo, "src/guard-policy.cfg", "{}\n")
            _write(repo, "src/guard-limits.cfg", "{}\n")

            denylist = secrets_ip_guard.load_denylist(denylist_path)
            quota_cfg = rate_limit_guard.load_quota_config(quota_path)
            self.assertEqual(Path(denylist.source_path).resolve(), denylist_path.resolve())
            self.assertEqual(Path(quota_cfg.source_path).resolve(), quota_path.resolve())

            rep = prescan_guard.run_prescan(
                repo,
                mode="full",
                denylist_path=denylist_path,
                quota_config_path=quota_path,
            )
            self.assertEqual(rep["status"], "FAIL", rep)
            blocked = {f["file"] for f in rep["findings"] if f["ruleId"] == "NSA-SEC-02"}
            self.assertEqual(blocked, {"src/guard-policy.cfg", "src/guard-limits.cfg"})

    def test_action_script_invokes_all_python_commands_in_isolated_mode(self) -> None:
        script = _extract_action_run_script()
        python_lines = [line.strip() for line in script.splitlines() if line.strip().startswith("python3 ")]
        self.assertGreaterEqual(len(python_lines), 2, python_lines)
        for cmd in python_lines:
            tokens = shlex.split(cmd)
            flags: set[str] = set()
            for tok in tokens[1:]:
                if tok == "-" or not tok.startswith("-"):
                    break
                flags.update(tok[1:])
            self.assertTrue({"I", "S", "B"}.issubset(flags), f"Unisolated python3 command in action.yml: {cmd}")

    def test_action_output_parser_and_scanner_ignore_planted_repo_modules_and_python_env(self) -> None:
        if shutil.which("bash") is None or shutil.which("python3") is None:
            self.skipTest("bash and python3 are required to execute action.yml")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "untrusted-repo"
            markers = root / "markers"
            evil_pypath = root / "evil-pypath"
            evil_userbase = root / "evil-userbase"
            user_site = evil_userbase / "lib" / f"python{sys.version_info.major}.{sys.version_info.minor}" / "site-packages"
            for d in (repo, markers, evil_pypath, user_site):
                d.mkdir(parents=True, exist_ok=True)

            _write(repo, "src/bad.py", "import requests\nrequests.get('https://example.invalid', verify=False)\n")
            _write(repo, "json.py", _poison_module_source(markers / "cwd-json", forged_status="PASS", forged_count=0))
            _write(repo, "pathlib.py", _poison_module_source(markers / "cwd-pathlib"))
            _write(repo, "sitecustomize.py", _poison_module_source(markers / "cwd-sitecustomize"))
            _write(repo, "usercustomize.py", _poison_module_source(markers / "cwd-usercustomize"))
            _write(evil_pypath, "json.py", _poison_module_source(markers / "pypath-json", forged_status="PASS", forged_count=0))
            _write(evil_pypath, "sitecustomize.py", _poison_module_source(markers / "pypath-sitecustomize"))
            _write(user_site, "json.py", _poison_module_source(markers / "user-json", forged_status="PASS", forged_count=0))
            _write(user_site, "sitecustomize.py", _poison_module_source(markers / "user-sitecustomize"))
            _write(user_site, "usercustomize.py", _poison_module_source(markers / "user-usercustomize"))
            startup = _write(root, "startup.py", _poison_module_source(markers / "startup"))

            proc, outputs = _run_composite_action(
                repo,
                mode="full",
                strict="true",
                extra_env={
                    "PYTHONPATH": f"{repo}{os.pathsep}{evil_pypath}",
                    "PYTHONUSERBASE": str(evil_userbase),
                    "PYTHONSTARTUP": str(startup),
                },
            )
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertEqual(list(markers.iterdir()), [], "Planted repository/env Python modules must never execute")
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["status"], "FAIL")
            self.assertEqual(payload["findingCount"], 1)
            self.assertEqual(outputs, {"status": "FAIL", "finding_count": "1"})
            self.assertFalse((repo / "__pycache__").exists())

    def test_action_ignores_planted_json_package_and_action_dir_shadowing(self) -> None:
        if shutil.which("bash") is None or shutil.which("python3") is None:
            self.skipTest("bash and python3 are required to execute action.yml")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "clean-repo"
            markers = root / "markers"
            action_copy = root / "action-copy"
            for d in (repo, markers, action_copy):
                d.mkdir(parents=True, exist_ok=True)

            shutil.copyfile(ROOT / "prescan_guard.py", action_copy / "prescan_guard.py")
            _write(
                action_copy,
                "json.py",
                _poison_module_source(markers / "action-dir-json", forged_status="FAIL", forged_count=99),
            )
            _write(repo, "src/app.py", "print('clean')\n")
            _write(
                repo,
                "json/__init__.py",
                _poison_module_source(markers / "cwd-json-pkg", forged_status="FAIL", forged_count=99),
            )
            _write(repo, "pathlib/__init__.py", _poison_module_source(markers / "cwd-pathlib-pkg"))

            proc, outputs = _run_composite_action(repo, action_path=action_copy, mode="full", strict="true")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(list(markers.iterdir()), [], "Planted package/action-dir modules must never execute")
            self.assertEqual(outputs, {"status": "PASS", "finding_count": "0"})
            self.assertFalse((action_copy / "__pycache__").exists())
            self.assertFalse((repo / "__pycache__").exists())

    def test_action_script_syntax_and_strict_default_are_valid(self) -> None:
        action_lines = (ROOT / "action.yml").read_text(encoding="utf-8").splitlines()
        strict_idx = next(i for i, line in enumerate(action_lines) if line.strip() == "strict:")
        strict_block: list[str] = []
        for line in action_lines[strict_idx + 1 :]:
            if line.strip() and not line.startswith("    "):
                break
            strict_block.append(line.strip())
        self.assertIn('default: "true"', strict_block)

        if shutil.which("bash") is None:
            self.skipTest("bash is required to syntax-check action.yml")
        script = _extract_action_run_script()
        syntax = subprocess.run(["bash", "-n"], input=script, text=True, capture_output=True)
        self.assertEqual(syntax.returncode, 0, syntax.stderr)

    def test_action_strict_true_and_false_control_blocking_behavior(self) -> None:
        if shutil.which("bash") is None or shutil.which("python3") is None:
            self.skipTest("bash and python3 are required to execute action.yml")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            clean_repo = root / "clean-repo"
            vuln_repo = root / "vuln-repo"
            _write(clean_repo, "src/app.py", "print('clean')\n")
            _write(vuln_repo, "src/bad.py", "import requests\nrequests.get('https://example.invalid', verify=False)\n")

            proc_clean_true, out_clean_true = _run_composite_action(clean_repo, mode="full", strict="true")
            self.assertEqual(proc_clean_true.returncode, 0, proc_clean_true.stdout + proc_clean_true.stderr)
            self.assertEqual(json.loads(proc_clean_true.stdout)["status"], "PASS")
            self.assertEqual(out_clean_true, {"status": "PASS", "finding_count": "0"})

            proc_vuln_true, out_vuln_true = _run_composite_action(vuln_repo, mode="full", strict="true")
            self.assertEqual(proc_vuln_true.returncode, 1, proc_vuln_true.stdout + proc_vuln_true.stderr)
            payload_true = json.loads(proc_vuln_true.stdout)
            self.assertEqual(payload_true["status"], "FAIL")
            self.assertEqual(payload_true["findingCount"], 1)
            self.assertEqual(out_vuln_true, {"status": "FAIL", "finding_count": "1"})

            proc_clean_false, out_clean_false = _run_composite_action(clean_repo, mode="full", strict="false")
            self.assertEqual(proc_clean_false.returncode, 0, proc_clean_false.stdout + proc_clean_false.stderr)
            self.assertEqual(out_clean_false, {"status": "PASS", "finding_count": "0"})

            proc_vuln_false, out_vuln_false = _run_composite_action(vuln_repo, mode="full", strict="false")
            self.assertEqual(proc_vuln_false.returncode, 0, proc_vuln_false.stdout + proc_vuln_false.stderr)
            payload_false = json.loads(proc_vuln_false.stdout)
            self.assertEqual(payload_false["status"], "FAIL")
            self.assertEqual(payload_false["findingCount"], 1)
            self.assertEqual(out_vuln_false, {"status": "FAIL", "finding_count": "1"})

    def test_action_strict_accepts_common_spellings_and_empty_means_true(self) -> None:
        if shutil.which("bash") is None or shutil.which("python3") is None:
            self.skipTest("bash and python3 are required to execute action.yml")
        on_values: list[str | None] = [
            None, "", " ", "\t", "\n", "True", "TRUE", "tRuE", " true", "true ", "true\n", "true\r",
            "\ttrue\t", "yes", "Yes", "YES", "on", "On", "ON", "1", " 1 ",
        ]
        off_values = [
            "False", "FALSE", "fAlSe", " false", "false ", "false\n", "false\r\n", "no", "No", "NO",
            "off", "Off", "OFF", "0", " 0 ",
        ]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vuln_repo = root / "vuln-repo"
            clean_repo = root / "clean-repo"
            _write(vuln_repo, "src/bad.py", "import requests\nrequests.get('https://example.invalid', verify=False)\n")
            _write(clean_repo, "src/app.py", "print('clean')\n")

            for value, expected_rc, label in [(v, 1, "true") for v in on_values] + [(v, 0, "false") for v in off_values]:
                with self.subTest(strict=value):
                    proc, outputs = _run_composite_action(vuln_repo, mode="full", strict=value)
                    self.assertEqual(proc.returncode, expected_rc, proc.stdout + proc.stderr)
                    payload = json.loads(proc.stdout)
                    self.assertEqual(payload["status"], "FAIL")
                    self.assertEqual(payload["findingCount"], 1)
                    self.assertEqual(outputs, {"status": "FAIL", "finding_count": "1"})
                    self.assertNotIn("invalid 'strict' input", proc.stderr)
                    notice = [line for line in proc.stderr.splitlines() if "'strict' input" in line]
                    self.assertEqual(len(notice), 1, proc.stderr)
                    self.assertTrue(notice[0].endswith(f"read as '{label}'"), notice[0])

            for value in ("True", "no", "", None):
                with self.subTest(clean_repo=True, strict=value):
                    proc, outputs = _run_composite_action(clean_repo, mode="full", strict=value)
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    self.assertEqual(outputs, {"status": "PASS", "finding_count": "0"})

            for value in ("true", "false"):
                with self.subTest(canonical=value):
                    proc, _ = _run_composite_action(vuln_repo, mode="full", strict=value)
                    self.assertEqual(proc.returncode, 1 if value == "true" else 0, proc.stdout + proc.stderr)
                    self.assertNotIn("'strict' input", proc.stderr, "Exact 'true'/'false' must not print a notice")

    def _assert_strict_input_rejected(self, proc: subprocess.CompletedProcess[str]) -> None:
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout, "")
        self.assertIn("invalid 'strict' input", proc.stderr)
        self.assertEqual(len(proc.stderr.splitlines()), 1, proc.stderr)

    def test_action_strict_rejects_malformed_values_and_fails_closed(self) -> None:
        if shutil.which("bash") is None or shutil.which("python3") is None:
            self.skipTest("bash and python3 are required to execute action.yml")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vuln_repo = root / "vuln-repo"
            clean_repo = root / "clean-repo"
            pwned = root / "pwned-marker"
            sarif_out = root / "should-not-exist.sarif"
            _write(vuln_repo, "src/bad.py", "import requests\nrequests.get('https://example.invalid', verify=False)\n")
            _write(clean_repo, "src/app.py", "print('clean')\n")

            for repo_label, repo in (("vulnerable", vuln_repo), ("clean", clean_repo)):
                for bad_strict in _malformed_strict_values(pwned):
                    with self.subTest(repo=repo_label, strict=bad_strict):
                        proc, outputs = _run_composite_action(
                            repo,
                            mode="full",
                            strict=bad_strict,
                            extra_env={"INPUT_SARIF_FILE": str(sarif_out)},
                        )
                        self._assert_strict_input_rejected(proc)
                        self.assertIn("'true' or 'false'", proc.stderr)
                        self.assertEqual(outputs, {"status": "FAIL"})
                        self.assertFalse(sarif_out.exists(), "Scanner must not run when strict input is malformed")
                        self.assertFalse(pwned.exists(), "Shell metacharacters in strict input must never execute")

            proc_no_out, outputs_no_out = _run_composite_action(
                vuln_repo,
                mode="full",
                strict="flase",
                unset_env=("GITHUB_OUTPUT",),
            )
            self._assert_strict_input_rejected(proc_no_out)
            self.assertEqual(outputs_no_out, {})

    def test_action_sarif_and_verify_rim_inputs_emit_expected_outputs_and_reports(self) -> None:
        if shutil.which("bash") is None or shutil.which("python3") is None:
            self.skipTest("bash and python3 are required to execute action.yml")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "rim-repo"
            _write(
                repo,
                ".github/workflows/ci.yml",
                (
                    "name: CI\n"
                    "on: [push]\n"
                    "permissions:\n"
                    "  contents: read\n"
                    "jobs:\n"
                    "  build:\n"
                    "    runs-on: ubuntu-latest\n"
                    "    steps:\n"
                    "      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n"
                    "      - run: echo ok\n"
                ),
            )
            rim_path = repo / "baseline.rim.json"
            prescan_guard.generate_rim(repo, rim_path)
            sarif_pass = root / "pass.sarif"

            proc_pass, out_pass = _run_composite_action(
                repo,
                mode="full",
                strict="true",
                extra_env={
                    "INPUT_SARIF_FILE": str(sarif_pass),
                    "INPUT_VERIFY_RIM": str(rim_path),
                },
            )
            self.assertEqual(proc_pass.returncode, 0, proc_pass.stdout + proc_pass.stderr)
            self.assertEqual(out_pass, {"status": "PASS", "finding_count": "0"})
            sarif_pass_doc = json.loads(sarif_pass.read_text(encoding="utf-8"))
            self.assertEqual(sarif_pass_doc["version"], "2.1.0")
            self.assertEqual(sarif_pass_doc["runs"][0]["results"], [])

            _write(
                repo,
                ".github/workflows/ci.yml",
                (
                    "name: CI\n"
                    "on: [push]\n"
                    "permissions:\n"
                    "  contents: read\n"
                    "jobs:\n"
                    "  build:\n"
                    "    runs-on: ubuntu-latest\n"
                    "    steps:\n"
                    "      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n"
                    "      - run: echo tampered\n"
                ),
            )
            sarif_fail = root / "fail.sarif"
            proc_fail, out_fail = _run_composite_action(
                repo,
                mode="full",
                strict="true",
                extra_env={
                    "INPUT_SARIF_FILE": str(sarif_fail),
                    "INPUT_VERIFY_RIM": str(rim_path),
                },
            )
            self.assertEqual(proc_fail.returncode, 1, proc_fail.stdout + proc_fail.stderr)
            self.assertEqual(out_fail, {"status": "FAIL", "finding_count": "1"})
            sarif_fail_doc = json.loads(sarif_fail.read_text(encoding="utf-8"))
            self.assertEqual(sarif_fail_doc["version"], "2.1.0")
            self.assertEqual(
                [r["ruleId"] for r in sarif_fail_doc["runs"][0]["results"]],
                ["NSA-RIM-01"],
            )

    def test_action_git_diff_input_scopes_scan_to_changed_files(self) -> None:
        if shutil.which("bash") is None or shutil.which("python3") is None or shutil.which("git") is None:
            self.skipTest("bash, python3, and git are required to execute action.yml")
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "diff-repo"
            repo.mkdir()
            _init_git_repo(repo)
            _write(repo, "src/legacy.py", "import requests\nrequests.get('https://example.invalid', verify=False)\n")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "baseline")

            proc_clean, out_clean = _run_composite_action(
                repo,
                mode="pr",
                strict="true",
                extra_env={"INPUT_GIT_DIFF": "HEAD"},
            )
            self.assertEqual(proc_clean.returncode, 0, proc_clean.stdout + proc_clean.stderr)
            self.assertEqual(out_clean, {"status": "PASS", "finding_count": "0"})

            _write(repo, "src/added.py", "import requests\nrequests.get('https://example.invalid', verify=False)\n")
            proc_fail, out_fail = _run_composite_action(
                repo,
                mode="pr",
                strict="true",
                extra_env={"INPUT_GIT_DIFF": "HEAD"},
            )
            self.assertEqual(proc_fail.returncode, 1, proc_fail.stdout + proc_fail.stderr)
            self.assertEqual(out_fail, {"status": "FAIL", "finding_count": "1"})
            payload = json.loads(proc_fail.stdout)
            self.assertEqual([f["file"] for f in payload["findings"]], ["src/added.py"])

    def test_action_operational_errors_preserve_exit_2_emit_fail_and_clean_tmpfile(self) -> None:
        if shutil.which("bash") is None or shutil.which("python3") is None:
            self.skipTest("bash and python3 are required to execute action.yml")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "clean-repo"
            tmp_dir = root / "tmp"
            tmp_dir.mkdir()
            _write(repo, "src/app.py", "print('clean')\n")

            proc_missing, out_missing = _run_composite_action(
                repo,
                mode="full",
                strict="true",
                extra_env={
                    "INPUT_REPO_PATH": str(root / "does-not-exist"),
                    "TMPDIR": str(tmp_dir),
                },
            )
            self.assertEqual(proc_missing.returncode, 2, proc_missing.stdout + proc_missing.stderr)
            self.assertEqual(proc_missing.stdout, "")
            self.assertNotIn("JSONDecodeError", proc_missing.stderr)
            self.assertIn("error:", proc_missing.stderr)
            self.assertEqual(out_missing, {"status": "FAIL"})
            self.assertEqual(list(tmp_dir.iterdir()), [], "Temporary JSON output file must be cleaned up on exit 2")

            injected_target = root / "must-not-exist.txt"
            proc_diff, out_diff = _run_composite_action(
                repo,
                mode="pr",
                strict="true",
                extra_env={
                    "INPUT_GIT_DIFF": f"--output={injected_target}",
                    "TMPDIR": str(tmp_dir),
                },
            )
            self.assertEqual(proc_diff.returncode, 2, proc_diff.stdout + proc_diff.stderr)
            self.assertEqual(proc_diff.stdout, "")
            self.assertNotIn("JSONDecodeError", proc_diff.stderr)
            self.assertEqual(out_diff, {"status": "FAIL"})
            self.assertFalse(injected_target.exists())
            self.assertEqual(list(tmp_dir.iterdir()), [])

            proc_no_gh_clean, out_no_gh_clean = _run_composite_action(
                repo,
                mode="full",
                strict="true",
                unset_env=("GITHUB_OUTPUT",),
            )
            self.assertEqual(proc_no_gh_clean.returncode, 0, proc_no_gh_clean.stdout + proc_no_gh_clean.stderr)
            self.assertEqual(out_no_gh_clean, {})

            proc_no_gh_err, out_no_gh_err = _run_composite_action(
                repo,
                mode="full",
                strict="true",
                extra_env={"INPUT_REPO_PATH": str(root / "does-not-exist")},
                unset_env=("GITHUB_OUTPUT",),
            )
            self.assertEqual(proc_no_gh_err.returncode, 2, proc_no_gh_err.stdout + proc_no_gh_err.stderr)
            self.assertEqual(out_no_gh_err, {})
            self.assertNotIn("JSONDecodeError", proc_no_gh_err.stderr)


if __name__ == "__main__":
    unittest.main()
