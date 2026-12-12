"""Direct contracts for the helpers behind --git-diff, split out of test_prescan_cli_git.py.

These pin base-ref validation and resolution, the hook-variable-free git environment,
NUL-split git output, path keys, changed-file matching, and the exit-code table without
going through the CLI.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unicodedata
import unittest
from pathlib import Path
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from prescan_guard_test_helpers import _git, _init_git_repo, _write  # noqa: E402
import prescan_guard  # noqa: E402


class TestGitDiffHelperContracts(unittest.TestCase):
    """Direct contracts for the helpers behind --git-diff, so a regression names the broken helper."""

    def test_base_ref_is_rejected_before_git_runs(self) -> None:
        bad_refs = (None, 123, b"HEAD", "", " HEAD", "HEAD\t", "HEAD\x7f", "HEAD\x1b[0m", "-x", "^HEAD")
        with tempfile.TemporaryDirectory() as td, mock.patch.object(prescan_guard.subprocess, "run") as run:
            for bad_ref in bad_refs:
                with self.subTest(bad_ref=bad_ref), self.assertRaisesRegex(ValueError, "Invalid git base ref"):
                    prescan_guard._resolve_git_base_commit(Path(td), bad_ref)  # type: ignore[arg-type]
            run.assert_not_called()

    def test_base_ref_resolves_to_the_full_commit_id(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_git_repo(repo)
            _write(repo, "app.py", "print('ok')\n")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "base")
            _git(repo, "tag", "-a", "v1", "-m", "release")
            head = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
            for ref in ("HEAD", "main", "v1", head[:7], head):
                with self.subTest(ref=ref):
                    self.assertEqual(prescan_guard._resolve_git_base_commit(repo, ref), head)

            # The answer is a commit id, so a branch that moves later does not change what was compared.
            _write(repo, "app.py", "print('changed')\n")
            _git(repo, "commit", "-am", "next")
            self.assertNotEqual(prescan_guard._resolve_git_base_commit(repo, "main"), head)
            self.assertEqual(prescan_guard._resolve_git_base_commit(repo, "HEAD~1"), head)

    def test_base_ref_is_rejected_when_git_prints_something_other_than_a_commit_id(self) -> None:
        outputs = ("", "deadbeef\n", "HEAD\n", "G" * 40 + "\n", "a" * 40 + "\n" + "b" * 40 + "\n")
        for stdout in outputs:
            fake = subprocess.CompletedProcess(args=[], returncode=0, stdout=stdout, stderr="")
            with self.subTest(stdout=stdout), mock.patch.object(prescan_guard.subprocess, "run", return_value=fake):
                with self.assertRaisesRegex(ValueError, "Unable to resolve"):
                    prescan_guard._resolve_git_base_commit(Path("."), "main")
        failed = subprocess.CompletedProcess(args=[], returncode=1, stdout="a" * 40 + "\n", stderr="")
        with mock.patch.object(prescan_guard.subprocess, "run", return_value=failed):
            with self.assertRaisesRegex(ValueError, "Unable to resolve"):
                prescan_guard._resolve_git_base_commit(Path("."), "main")

    def test_git_env_drops_hook_location_variables_in_any_letter_case(self) -> None:
        hook_vars = {
            "GIT_DIR": "/elsewhere/.git",
            "git_work_tree": "/elsewhere",
            "Git_Index_File": "/elsewhere/.git/index",
            "GIT_COMMON_DIR": "/elsewhere/.git",
        }
        kept = {"GIT_AUTHOR_NAME": "Test User", "GIT_CONFIG_NOSYSTEM": "1"}
        with mock.patch.dict(os.environ, {**hook_vars, **kept}):
            env = prescan_guard._git_env()
        for key in hook_vars:
            self.assertNotIn(key, env)
        for key, value in kept.items():
            self.assertEqual(env.get(key), value)
        self.assertEqual(env.get("PATH"), os.environ.get("PATH"))

    def test_git_records_splits_on_nul_and_returns_none_when_git_fails(self) -> None:
        names = ["a b.txt", "café.txt", "line\nbreak.txt", "plain.txt"]
        with tempfile.TemporaryDirectory() as td:
            not_a_repo = Path(td) / "plain"
            not_a_repo.mkdir()
            with mock.patch.dict(os.environ, {"GIT_CEILING_DIRECTORIES": td}):
                self.assertIsNone(prescan_guard._git_records(not_a_repo, "status", "--porcelain", "-z"))

            repo = Path(td) / "repo"
            repo.mkdir()
            _init_git_repo(repo)
            for name in names:
                _write(repo, name, "x\n")
            _git(repo, "add", ".")
            records = prescan_guard._git_records(repo, "ls-files", "-z")
        self.assertIsNotNone(records)
        self.assertEqual(sorted(unicodedata.normalize("NFC", r) for r in records or []), sorted(names))

    def test_path_key_normalizes_separators_unicode_case_and_trailing_slash(self) -> None:
        decomposed = unicodedata.normalize("NFD", "Café")
        self.assertEqual(prescan_guard._path_key(f"Src\\{decomposed}\\App.PY/"), "src/café/app.py")
        self.assertEqual(prescan_guard._path_key("src/café/app.py"), "src/café/app.py")

    def test_is_changed_matches_a_file_or_a_parent_folder_but_not_a_name_prefix(self) -> None:
        changed = {"sub", "svc/app.py"}
        for rel in ("sub/Old.py", "sub/deep/x.py", "svc/app.py", "SVC/App.py", "Sub\\x.py"):
            with self.subTest(rel=rel):
                self.assertTrue(prescan_guard._is_changed(rel, changed))
        for rel in ("subway/x.py", "svc/app.pyc", "svc", "svc/app", "other/sub/x.py", ""):
            with self.subTest(rel=rel):
                self.assertFalse(prescan_guard._is_changed(rel, changed))
        self.assertFalse(prescan_guard._is_changed("sub/Old.py", set()))

    def test_exit_code_follows_strict_and_fail_on_warn(self) -> None:
        # (status, strict, fail_on_warn, expected exit code)
        cases = (
            ("PASS", False, False, 0),
            ("PASS", True, True, 0),
            ("WARN", False, False, 0),
            ("WARN", True, False, 0),
            ("WARN", False, True, 1),
            ("FAIL", False, False, 0),
            ("FAIL", True, False, 1),
            ("FAIL", False, True, 1),
            ("FAIL", True, True, 1),
        )
        for status, strict, fail_on_warn, expected in cases:
            with self.subTest(status=status, strict=strict, fail_on_warn=fail_on_warn):
                got = prescan_guard._exit_code({"status": status}, strict=strict, fail_on_warn=fail_on_warn)
                self.assertEqual(got, expected)


if __name__ == "__main__":
    unittest.main()
