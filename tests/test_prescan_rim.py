"""Release integrity manifest (NSA-RIM-01) tests for cicd-prescan-guard."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from prescan_guard_test_helpers import (  # noqa: E402
    _init_git_repo,
    _run_composite_action,
    _write,
)
import install_prescan_guard  # noqa: E402
import prescan_guard  # noqa: E402

_SAFE_WORKFLOW = (
    "on: [push]\npermissions:\n  contents: read\njobs:\n  t:\n"
    "    runs-on: ubuntu-latest\n    steps:\n      - run: echo safe\n"
)
_COMPOSITE_ACTION = "name: test\nruns:\n  using: composite\n  steps: []\n"


def _write_safe_workflow(repo: Path, rel: str = ".github/workflows/ci.yml", step: str = "safe") -> Path:
    body = _SAFE_WORKFLOW if step == "safe" else _SAFE_WORKFLOW.replace("echo safe", f"echo {step}")
    return _write(repo, rel, body)


def _run_cli(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = prescan_guard.main(list(argv))
    return rc, out.getvalue(), err.getvalue()


class TestPrescanRimManifest(unittest.TestCase):
    def _scan_json(self, *argv: str) -> tuple[int, dict]:
        rc, out, _ = _run_cli(*argv, "--json")
        return rc, json.loads(out)

    def _assert_cli_exit2(self, expected_msg: str, *argv: str) -> None:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as raised:
                prescan_guard.main(list(argv))
        self.assertEqual(raised.exception.code, 2)
        self.assertIn(expected_msg, err.getvalue())

    def test_rim01_generate_verify_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            wf = _write_safe_workflow(repo)
            rim_path = repo / ".rim.json"
            manifest = prescan_guard.generate_rim(repo, rim_path)
            self.assertIn(".github/workflows/ci.yml", manifest["files"])

            clean = prescan_guard.run_prescan(repo, mode="full", rim_path=rim_path)
            self.assertEqual((clean["status"], clean["rimCheckedCount"]), ("PASS", 1))

            wf.write_text(wf.read_text(encoding="utf-8") + "# tampered\n", encoding="utf-8")
            tampered = prescan_guard.run_prescan(repo, mode="full", rim_path=rim_path)
            self.assertEqual((tampered["status"], tampered["rimCheckedCount"]), ("FAIL", 1))
            self.assertIn("NSA-RIM-01", [f["ruleId"] for f in tampered["findings"]])

    def test_rim_requires_all_targets_valid_hashes_and_safe_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as outside_td:
            repo = Path(td)
            outside = _write(Path(outside_td), "secret.txt", "outside-secret-data\n")
            outside_sha = hashlib.sha256(outside.read_bytes()).hexdigest()
            target = _write(repo, "prescan_guard.py", "safe\n")
            (repo / "escape.txt").symlink_to(outside)

            rim_path = _write(repo, "rim.json", json.dumps({"algorithm": "sha256", "files": {}}))
            empty_msgs = [f["message"] for f in prescan_guard.verify_rim(repo, rim_path)]
            self.assertIn("RIM manifest `files` mapping is empty (0 protected files).", empty_msgs)
            self.assertIn("Protected file is missing from RIM manifest.", empty_msgs)

            bad_entries = {
                "prescan_guard.py": "not-a-digest",
                "../outside": "0" * 64,
                str(outside): "0" * 64,
                "sub\\win.py": "0" * 64,
                "escape.txt": "0" * 64,
            }
            rim_path.write_text(json.dumps({"algorithm": "sha256", "files": bad_entries}), encoding="utf-8")
            messages = [f["message"] for f in prescan_guard.verify_rim(repo, rim_path)]
            self.assertIn("Invalid SHA-256 digest in RIM manifest.", messages)
            self.assertEqual(messages.count("Invalid protected file path in RIM manifest."), 4)
            self.assertFalse(any(outside_sha[:12] in m for m in messages))

            digest = hashlib.sha256(target.read_bytes()).hexdigest()
            rim_path.write_text("\ufeff" + json.dumps({"algorithm": "sha256", "files": {"prescan_guard.py": digest}}), encoding="utf-8")
            self.assertEqual(prescan_guard.verify_rim(repo, rim_path), [])

    def test_rim_rejects_missing_corrupt_malformed_and_bad_algorithm_manifests(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            target = _write(repo, "prescan_guard.py", "safe\n")
            digest = hashlib.sha256(target.read_bytes()).hexdigest()

            missing_rep = prescan_guard.run_prescan(repo, mode="full", rim_path=repo / "missing.json")
            self.assertEqual((missing_rep["status"], missing_rep["rimCheckedCount"]), ("FAIL", 0))
            self.assertEqual(missing_rep["findings"][0]["message"], "Requested RIM manifest file does not exist.")

            for rel, content, expected_exact in (
                ("bad.json", "{not valid json", ["RIM manifest is invalid JSON."]),
                ("no_files.json", json.dumps({"algorithm": "sha256"}), ["Malformed RIM manifest (`files` mapping missing)."]),
            ):
                p = _write(repo, rel, content)
                self.assertEqual([f["message"] for f in prescan_guard.verify_rim(repo, p)], expected_exact)

            missing_alg = _write(repo, "noalg.json", json.dumps({"files": {"prescan_guard.py": digest}}))
            self.assertIn(
                "Unsupported or missing RIM manifest algorithm",
                prescan_guard.verify_rim(repo, missing_alg)[0]["message"],
            )

            md5_rim = _write(repo, "md5.json", json.dumps({"algorithm": "md5", "files": {"prescan_guard.py": digest}}))
            md5_rep = prescan_guard.run_prescan(repo, mode="full", rim_path=md5_rim)
            self.assertEqual((md5_rep["status"], md5_rep["rimCheckedCount"]), ("FAIL", 0))
            self.assertIn("Unsupported or missing RIM manifest algorithm", md5_rep["findings"][0]["message"])

    def test_rim_detects_deleted_file_unlisted_workflow_and_action_yml(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write_safe_workflow(repo)
            action_file = _write(repo, "action.yml", _COMPOSITE_ACTION)
            rim_path = repo / ".rim.json"
            self.assertEqual(sorted(prescan_guard.generate_rim(repo, rim_path)["files"]), [".github/workflows/ci.yml", "action.yml"])

            action_file.unlink()
            deleted = prescan_guard.verify_rim(repo, rim_path)
            self.assertTrue(any(f["file"] == "action.yml" and f["message"] == "Protected file recorded in RIM is missing." for f in deleted))

            _write(repo, "action.yml", _COMPOSITE_ACTION)
            _write_safe_workflow(repo, ".github/workflows/extra.yml", step="extra")
            unlisted = prescan_guard.verify_rim(repo, rim_path)
            self.assertTrue(any(f["file"] == ".github/workflows/extra.yml" and f["message"] == "Protected file is missing from RIM manifest." for f in unlisted))

    def test_rim_rejects_empty_targetless_repo_generate_and_verify(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, "README.md", "# empty repo without RIM targets\n")
            rim_out = repo / ".rim.json"
            with self.assertRaises(ValueError):
                prescan_guard.generate_rim(repo, rim_out)
            self.assertFalse(rim_out.exists())

            rc_gen, _, err_gen = _run_cli("--repo", str(repo), "--generate-rim", ".rim.json")
            self.assertEqual(rc_gen, 2)
            self.assertFalse(rim_out.exists())
            self.assertIn("No protected RIM target files found", err_gen)

            _write(repo, ".rim.json", json.dumps({"schemaVersion": "1.0", "algorithm": "sha256", "files": {}}))
            rc_json, payload = self._scan_json("--repo", str(repo), "--mode", "full", "--verify-rim", ".rim.json", "--strict")
            self.assertEqual((rc_json, payload["status"], payload["rimCheckedCount"]), (1, "FAIL", 0))
            self.assertIn("NSA-RIM-01", [f["ruleId"] for f in payload["findings"]])

            rc_text, text_out, _ = _run_cli("--repo", str(repo), "--mode", "full", "--verify-rim", ".rim.json", "--strict")
            self.assertEqual(rc_text, 1)
            self.assertIn("rimChecked=0", text_out)

    def test_cli_generate_and_verify_rim_end_to_end_text_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write_safe_workflow(repo)
            _write(repo, "action.yml", _COMPOSITE_ACTION)

            rc_gen, gen_out, _ = _run_cli("--repo", str(repo), "--generate-rim", ".rim.json")
            self.assertEqual(rc_gen, 0)
            self.assertIn("2 protected files", gen_out)

            rc_gen_json, gen_json_out, _ = _run_cli("--repo", str(repo), "--generate-rim", ".rim2.json", "--json")
            self.assertEqual(rc_gen_json, 0)
            gen_payload = json.loads(gen_json_out)
            self.assertEqual(gen_payload["algorithm"], "sha256")
            self.assertIn("action.yml", gen_payload["files"])

            rc_ver_text, ver_text, _ = _run_cli("--repo", str(repo), "--mode", "full", "--verify-rim", ".rim.json", "--strict")
            self.assertEqual(rc_ver_text, 0)
            self.assertIn("PASS", ver_text)
            self.assertIn("rimChecked=2", ver_text)

            rc_ver_json, ver_payload = self._scan_json("--repo", str(repo), "--mode", "full", "--verify-rim", ".rim.json", "--strict")
            self.assertEqual((rc_ver_json, ver_payload["status"], ver_payload["rimCheckedCount"]), (0, "PASS", 2))

            _write_safe_workflow(repo, ".github/workflows/injected.yml", step="injected")
            rc_fail, fail_text, _ = _run_cli("--repo", str(repo), "--mode", "full", "--verify-rim", ".rim.json", "--strict")
            self.assertEqual(rc_fail, 1)
            self.assertIn("NSA-RIM-01", fail_text)
            self.assertIn(".github/workflows/injected.yml", fail_text)

    def test_cli_rejects_empty_and_invalid_rim_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            for flag in ("--verify-rim", "--generate-rim"):
                for bad_val, expected_msg in (("", "non-empty path"), ("   ", "non-empty path"), ("a\x00b", "invalid")):
                    self._assert_cli_exit2(expected_msg, "--repo", td, flag, bad_val)

    def test_default_rim_manifest_is_checked_without_verify_rim_flag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            wf = _write_safe_workflow(repo)
            _write(repo, "action.yml", _COMPOSITE_ACTION)
            self.assertEqual(prescan_guard.DEFAULT_RIM_MANIFEST, ".rim-manifest.json")

            rc_none, no_manifest = self._scan_json("--repo", str(repo), "--mode", "full", "--strict")
            self.assertEqual(rc_none, 0)
            self.assertIsNone(no_manifest["rimCheckedCount"])

            self.assertEqual(_run_cli("--repo", str(repo), "--generate-rim", ".rim-manifest.json")[0], 0)
            rc_clean, clean = self._scan_json("--repo", str(repo), "--mode", "full", "--strict")
            self.assertEqual((rc_clean, clean["status"], clean["rimCheckedCount"]), (0, "PASS", 2))

            rc_pre, text_out, _ = _run_cli("--repo", str(repo), "--mode", "pre-push", "--strict")
            self.assertEqual(rc_pre, 0)
            self.assertIn("rimChecked=2", text_out)

            wf.write_text(wf.read_text(encoding="utf-8") + "# tampered\n", encoding="utf-8")
            for mode in ("full", "pre-push", "pr"):
                rc_bad, tampered = self._scan_json("--repo", str(repo), "--mode", mode, "--strict")
                self.assertEqual((rc_bad, tampered["status"]), (1, "FAIL"), mode)
                self.assertIn((".github/workflows/ci.yml", "NSA-RIM-01"), [(f["file"], f["ruleId"]) for f in tampered["findings"]])

            rc_off, skipped = self._scan_json("--repo", str(repo), "--mode", "full", "--strict", "--no-verify-rim")
            self.assertEqual(rc_off, 0)
            self.assertIsNone(skipped["rimCheckedCount"])
            self.assertNotIn("NSA-RIM-01", [f["ruleId"] for f in skipped["findings"]])

            self.assertEqual(_run_cli("--repo", str(repo), "--generate-rim", "other-rim.json")[0], 0)
            rc_exp, explicit = self._scan_json("--repo", str(repo), "--mode", "full", "--strict", "--verify-rim", "other-rim.json")
            self.assertEqual((rc_exp, explicit["rimCheckedCount"]), (0, 2), explicit["findings"])
            self._assert_cli_exit2("not allowed with", "--repo", str(repo), "--verify-rim", "other-rim.json", "--no-verify-rim")

    def test_default_rim_manifest_path_fails_closed_when_unusable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cases: list[tuple[str, str]] = [
                ("directory", "does not exist"),
                ("not json", "invalid JSON"),
                ("{}", "`files` mapping missing"),
                ('{"algorithm": "sha256", "files": {}}', "0 protected files"),
            ]
            if hasattr(os, "symlink"):
                cases.append(("dangling-symlink", "does not exist"))
            for idx, (content, expected) in enumerate(cases):
                repo = root / f"repo-{idx}"
                _write(repo, "src/app.py", "print('safe')\n")
                manifest = repo / prescan_guard.DEFAULT_RIM_MANIFEST
                if content == "directory":
                    manifest.mkdir()
                elif content == "dangling-symlink":
                    try:
                        manifest.symlink_to(repo / "gone.json")
                    except OSError:
                        continue
                else:
                    manifest.write_text(content, encoding="utf-8")
                rc, payload = self._scan_json("--repo", str(repo), "--mode", "full", "--strict")
                self.assertEqual((rc, payload["status"]), (1, "FAIL"), content)
                messages = [f["message"] for f in payload["findings"] if f["ruleId"] == "NSA-RIM-01"]
                self.assertTrue(any(expected in m for m in messages), (content, messages))

    def test_installed_hook_and_action_check_default_rim_manifest(self) -> None:
        if shutil.which("bash") is None or shutil.which("python3") is None:
            self.skipTest("bash and python3 are required to run the hook and action.yml")
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_git_repo(repo)
            wf = _write_safe_workflow(repo)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(install_prescan_guard.main([str(repo)]), 0)
            self.assertEqual(_run_cli("--repo", str(repo), "--generate-rim", ".rim-manifest.json")[0], 0)
            hook = repo / ".git" / "hooks" / "pre-push"
            push_line = "refs/heads/main 0000 refs/heads/main 0000\n"

            for tampered, rc_exp, status, cnt, needle in (
                (False, 0, "PASS", "0", "rimChecked=1"),
                (True, 1, "FAIL", "1", "NSA-RIM-01 .github/workflows/ci.yml"),
            ):
                if tampered:
                    wf.write_text(wf.read_text(encoding="utf-8") + "# tampered\n", encoding="utf-8")
                proc = subprocess.run([str(hook)], cwd=str(repo), input=push_line, text=True, capture_output=True)
                self.assertEqual(proc.returncode, rc_exp, proc.stdout + proc.stderr)
                self.assertIn(needle, proc.stdout)
                act, act_out = _run_composite_action(repo, mode="full", strict="true")
                self.assertEqual(act.returncode, rc_exp, act.stdout + act.stderr)
                self.assertEqual(act_out, {"status": status, "finding_count": cnt})
                key = "rimCheckedCount" if not tampered else "findings"
                if not tampered:
                    self.assertEqual(json.loads(act.stdout)[key], 1)
                else:
                    self.assertIn("NSA-RIM-01", [f["ruleId"] for f in json.loads(act.stdout)[key]])


if __name__ == "__main__":
    unittest.main()
