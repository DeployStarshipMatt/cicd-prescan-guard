"""Pre-push hook installer, chaining, and fallback tests for cicd-prescan-guard."""

from __future__ import annotations

import os
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from prescan_guard_test_helpers import (  # noqa: E402
    ROOT,
    _init_git_repo,
    _write,
)
import install_prescan_guard  # noqa: E402


def _run_installer_cli(*argv: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", str(ROOT / "install_prescan_guard.py"), *argv],
        cwd=str(cwd) if cwd is not None else None,
        capture_output=True,
        text=True,
    )


class TestPrescanInstaller(unittest.TestCase):
    def test_installer_chains_existing_hook_writes_workflow_and_blocks_bad_push(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_git_repo(repo)
            old_hook = repo / ".git" / "hooks" / "pre-push"
            old_hook.parent.mkdir(parents=True, exist_ok=True)
            old_hook.write_text("#!/bin/sh\necho legacy-hook-ran\n", encoding="utf-8", newline="\n")
            old_hook.chmod(old_hook.stat().st_mode | stat.S_IXUSR)

            rc = install_prescan_guard.main([str(repo), "--with-workflow"])
            self.assertEqual(rc, 0)
            self.assertTrue((repo / ".git" / "hooks" / "pre-push.before-prescan-guard").is_file())
            self.assertTrue((repo / ".git" / "cicd-prescan-guard.py").is_file())
            self.assertTrue((repo / ".github" / "workflows" / "nsa-prescan.yml").is_file())

            _write(repo, "app.py", "print('safe')\n")
            proc_ok = subprocess.run(
                [str(old_hook)],
                cwd=str(repo),
                input="refs/heads/main 0000 refs/heads/main 0000\n",
                text=True,
                capture_output=True,
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            self.assertIn("legacy-hook-ran", proc_ok.stdout)

            _write(repo, "app.py", "import requests\nrequests.get('https://x', verify=False)\n")
            proc_bad = subprocess.run(
                [str(old_hook)],
                cwd=str(repo),
                input="refs/heads/main 0000 refs/heads/main 0000\n",
                text=True,
                capture_output=True,
            )
            self.assertEqual(proc_bad.returncode, 1)

    def test_installer_refuses_symlink_hook(self) -> None:
        if os.name == "nt":
            self.skipTest("Symlinks require elevated privileges on Windows")
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_git_repo(repo)
            target = repo / "outside.sh"
            target.write_text("#!/bin/sh\n", encoding="utf-8")
            hook = repo / ".git" / "hooks" / "pre-push"
            hook.parent.mkdir(parents=True, exist_ok=True)
            hook.symlink_to(target)

            rc = install_prescan_guard.main([str(repo)])
            self.assertEqual(rc, 2)

    def test_legacy_hook_body_handles_comment_only_and_variants(self) -> None:
        backup_placeholder = Path("/tmp/pre-push.before-prescan-guard")
        for comment_only in (
            "",
            "   \n\t\n",
            "#!/bin/sh\n",
            "#!/bin/sh\n# placeholder hook\n  # indented comment\n",
            "#!/usr/bin/env sh\n# comment only\n",
            "#!/bin/dash\n# dash comment\n",
            "#!/bin/ash\n# ash comment\n",
            "# comment without shebang\n",
            "#!\n# empty shebang\n",
        ):
            with self.subTest(previous=comment_only):
                self.assertEqual(install_prescan_guard.legacy_hook_body(comment_only, backup_placeholder), ":")

        active_sh = "#!/bin/sh\n# header comment\necho active-hook\n"
        self.assertEqual(install_prescan_guard.legacy_hook_body(active_sh, backup_placeholder), active_sh)

        non_posix = "#!/usr/bin/env python3\n# comment only\n"
        self.assertIn("pre-push.before-prescan-guard", install_prescan_guard.legacy_hook_body(non_posix, backup_placeholder))

    def test_installer_handles_comment_only_posix_hooks_and_reinstall(self) -> None:
        for prior_content in (
            "#!/bin/sh\n# comment-only existing pre-push hook\n",
            "# comment without shebang\n",
        ):
            with self.subTest(prior_content=prior_content), tempfile.TemporaryDirectory() as td:
                repo = Path(td)
                _init_git_repo(repo)
                hook = repo / ".git" / "hooks" / "pre-push"
                backup = repo / ".git" / "hooks" / "pre-push.before-prescan-guard"
                hook.parent.mkdir(parents=True, exist_ok=True)
                hook.write_text(prior_content, encoding="utf-8", newline="\n")
                hook.chmod(hook.stat().st_mode | stat.S_IXUSR)

                self.assertEqual(install_prescan_guard.main([str(repo)]), 0)
                self.assertEqual(backup.read_text(encoding="utf-8"), prior_content)
                if os.name != "nt":
                    syntax = subprocess.run(["/bin/sh", "-n", str(hook)], capture_output=True, text=True)
                    self.assertEqual(syntax.returncode, 0, syntax.stderr)

                _write(repo, "app.py", "print('safe')\n")
                push_in = "refs/heads/main 0000 refs/heads/main 0000\n"
                proc_ok = subprocess.run([str(hook)], cwd=str(repo), input=push_in, text=True, capture_output=True)
                self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)

                # Idempotent reinstall preserves backup and keeps hook executable/clean
                self.assertEqual(install_prescan_guard.main([str(repo)]), 0)
                self.assertEqual(backup.read_text(encoding="utf-8"), prior_content)
                proc_re = subprocess.run([str(hook)], cwd=str(repo), input=push_in, text=True, capture_output=True)
                self.assertEqual(proc_re.returncode, 0, proc_re.stderr)

                _write(repo, "app.py", "import requests\nrequests.get('https://x', verify=False)\n")
                proc_bad = subprocess.run([str(hook)], cwd=str(repo), input=push_in, text=True, capture_output=True)
                self.assertEqual(proc_bad.returncode, 1)

    def test_installer_refuses_invalid_targets_and_backups(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self.assertEqual(install_prescan_guard.main([str(root / "missing-repo")]), 2)
            non_git = root / "not-a-repo"
            non_git.mkdir()
            self.assertEqual(install_prescan_guard.main([str(non_git)]), 2)

            repo_backup = root / "backup-collision"
            _init_git_repo(repo_backup)
            hooks_dir = repo_backup / ".git" / "hooks"
            hooks_dir.mkdir(parents=True, exist_ok=True)
            (hooks_dir / "pre-push.before-prescan-guard").write_text("#!/bin/sh\necho old\n", encoding="utf-8")
            self.assertEqual(install_prescan_guard.main([str(repo_backup)]), 2)

            repo_missing_backup = root / "missing-backup"
            _init_git_repo(repo_missing_backup)
            hooks_mb = repo_missing_backup / ".git" / "hooks"
            hooks_mb.mkdir(parents=True, exist_ok=True)
            (hooks_mb / "pre-push").write_text(f"#!/bin/sh\n{install_prescan_guard.MARK}\n", encoding="utf-8")
            self.assertEqual(install_prescan_guard.main([str(repo_missing_backup)]), 2)

            repo_dir_hook = root / "dir-hook"
            _init_git_repo(repo_dir_hook)
            (repo_dir_hook / ".git" / "hooks" / "pre-push").mkdir(parents=True, exist_ok=True)
            self.assertEqual(install_prescan_guard.main([str(repo_dir_hook)]), 2)

    def test_installer_chains_non_posix_python_hook(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX shebang hook execution test")
        with tempfile.TemporaryDirectory() as td:
            repo_py = Path(td) / "py-hook"
            _init_git_repo(repo_py)
            py_hook = repo_py / ".git" / "hooks" / "pre-push"
            py_hook.parent.mkdir(parents=True, exist_ok=True)
            py_hook.write_text(
                "#!/usr/bin/env python3\n"
                "import sys\n"
                "print('py-legacy:' + sys.stdin.read().strip() + ':' + ','.join(sys.argv[1:]))\n",
                encoding="utf-8",
                newline="\n",
            )
            py_hook.chmod(py_hook.stat().st_mode | stat.S_IXUSR)

            self.assertEqual(install_prescan_guard.main([str(repo_py)]), 0)
            _write(repo_py, "app.py", "print('safe')\n")
            push_in = "refs/heads/main 1111 refs/heads/main 0000\n"
            args = [str(py_hook), "origin", "https://example.invalid/repo.git"]
            proc_ok = subprocess.run(args, cwd=str(repo_py), input=push_in, text=True, capture_output=True)
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            self.assertIn(
                "py-legacy:refs/heads/main 1111 refs/heads/main 0000:origin,https://example.invalid/repo.git",
                proc_ok.stdout,
            )

            _write(repo_py, "app.py", "import requests\nrequests.get('https://x', verify=False)\n")
            proc_bad = subprocess.run(args, cwd=str(repo_py), input=push_in, text=True, capture_output=True)
            self.assertEqual(proc_bad.returncode, 1)
            self.assertNotIn("py-legacy:", proc_bad.stdout)

    def test_hook_falls_back_when_installed_python_is_removed(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX hook execution test")
        real_python = "#!/bin/sh\nexec " + shlex.quote(sys.executable) + ' "$@"\n'
        old_python = "#!/bin/sh\necho old-python-ran >&2\nexit 1\n"
        tool_dirs = {str(Path(shutil.which(tool) or "/bin/" + tool).parent) for tool in ("cat", "git")}
        push_in = "refs/heads/main 1111 refs/heads/main 0000\n"
        for name, python3_body, python_body, chosen in (
            ("python3-on-path", real_python, old_python, "python3"),
            ("python3-too-old", old_python, real_python, "python"),
        ):
            with self.subTest(name), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                repo = root / "repo"
                _init_git_repo(repo)
                hook = repo / ".git" / "hooks" / "pre-push"
                hook.parent.mkdir(parents=True, exist_ok=True)
                hook.write_text("#!/bin/sh\necho legacy-hook-ran\n", encoding="utf-8", newline="\n")
                gone = root / "removed venv" / "bin" / "python3"
                with mock.patch.object(install_prescan_guard.sys, "executable", str(gone)):
                    self.assertEqual(install_prescan_guard.main([str(repo)]), 0)
                fake_bin = root / "bin"
                fake_bin.mkdir()
                for exe, body in (("python3", python3_body), ("python", python_body)):
                    (fake_bin / exe).write_text(body, encoding="utf-8", newline="\n")
                    (fake_bin / exe).chmod(0o755)
                env = dict(os.environ, PATH=os.pathsep.join([str(fake_bin), *sorted(tool_dirs)]))

                _write(repo, "app.py", "print('safe')\n")
                ok = subprocess.run([str(hook)], cwd=str(repo), input=push_in, text=True, capture_output=True, env=env)
                self.assertEqual(ok.returncode, 0, ok.stderr)
                self.assertIn("legacy-hook-ran", ok.stdout)
                self.assertNotIn("old-python-ran", ok.stderr)
                self.assertIn(f"warning: {gone} is missing or older than Python 3.11; scanning with {chosen}", ok.stderr)
                self.assertIn("Re-run install_prescan_guard.py", ok.stderr)

                _write(repo, "app.py", "import requests\nrequests.get('https://x', verify=False)\n")
                bad = subprocess.run([str(hook)], cwd=str(repo), input=push_in, text=True, capture_output=True, env=env)
                self.assertEqual(bad.returncode, 1, bad.stderr)
                self.assertIn("NSA-TLS-01", bad.stdout)
                self.assertNotIn("legacy-hook-ran", bad.stdout)

    def test_hook_blocks_push_with_clear_message_when_no_python_311_exists(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX hook execution test")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            _init_git_repo(repo)
            hook = repo / ".git" / "hooks" / "pre-push"
            hook.parent.mkdir(parents=True, exist_ok=True)
            hook.write_text("#!/bin/sh\necho legacy-hook-ran\n", encoding="utf-8", newline="\n")
            gone = root / "gone" / "python3"
            with mock.patch.object(install_prescan_guard.sys, "executable", str(gone)):
                self.assertEqual(install_prescan_guard.main([str(repo)]), 0)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            for exe in ("python3", "python"):
                (fake_bin / exe).write_text("#!/bin/sh\necho old-python-ran >&2\nexit 1\n", encoding="utf-8")
                (fake_bin / exe).chmod(0o755)
            cat_dir = str(Path(shutil.which("cat") or "/bin/cat").parent)
            env = dict(os.environ, PATH=os.pathsep.join([str(fake_bin), cat_dir]))

            _write(repo, "app.py", "print('safe')\n")
            proc = subprocess.run(
                [str(hook)], cwd=str(repo), input="refs/heads/main 1 refs/heads/main 0\n", text=True, capture_output=True, env=env
            )
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertEqual(proc.stdout, "")
            self.assertNotIn("old-python-ran", proc.stderr)
            self.assertIn(
                f"push blocked: no Python 3.11+ found (tried {gone}, python3, python). "
                "Install Python 3.11+, then re-run install_prescan_guard.py.",
                proc.stderr,
            )

    def test_hook_uses_installed_python_without_warning_when_present(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX hook execution test")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            _init_git_repo(repo)
            self.assertEqual(install_prescan_guard.main([str(repo)]), 0)
            hook = repo / ".git" / "hooks" / "pre-push"
            self.assertIn(f"prescan_installed_python={shlex.quote(Path(sys.executable).as_posix())}\n", hook.read_text(encoding="utf-8"))
            fake_bin = root / "bin"
            fake_bin.mkdir()
            for exe in ("python3", "python"):
                (fake_bin / exe).write_text("#!/bin/sh\necho path-python-ran >&2\nexit 1\n", encoding="utf-8")
                (fake_bin / exe).chmod(0o755)
            env = dict(os.environ, PATH=os.pathsep.join([str(fake_bin), os.environ.get("PATH", "")]))
            _write(repo, "app.py", "print('safe')\n")
            proc = subprocess.run(
                [str(hook)], cwd=str(repo), input="refs/heads/main 1 refs/heads/main 0\n", text=True, capture_output=True, env=env
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("PASS", proc.stdout)
            self.assertNotIn("path-python-ran", proc.stderr)
            self.assertNotIn("warning:", proc.stderr)

    def _assert_cli_error(self, proc: subprocess.CompletedProcess[str], stderr_prefix: str) -> None:
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout, "")
        self.assertTrue(proc.stderr.startswith(stderr_prefix), proc.stderr)

    def test_cli_subprocess_default_cwd_with_workflow_and_hook_output_surface(self) -> None:
        """Pin install_prescan_guard.py subprocess CLI stdout/stderr, default '.', and installed hook enforcement."""
        help_proc = _run_installer_cli("--help")
        self.assertEqual(help_proc.returncode, 0, help_proc.stderr)
        self.assertEqual(help_proc.stderr, "")
        self.assertIn("--with-workflow", help_proc.stdout)

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "target repo"
            repo.mkdir()
            _init_git_repo(repo)
            old_hook = _write(repo, ".git/hooks/pre-push", '#!/bin/sh\necho "legacy-ok:$*"\n')
            old_hook.chmod(old_hook.stat().st_mode | stat.S_IXUSR)
            _write(repo, "app.py", "print('clean')\n")

            inst = _run_installer_cli("--with-workflow", cwd=repo)
            expected_hook = repo.resolve() / ".git" / "hooks" / "pre-push"
            self.assertEqual(inst.returncode, 0, inst.stderr)
            self.assertEqual(inst.stderr, "")
            self.assertEqual(inst.stdout, f"Installed cicd-prescan-guard pre-push hook -> {expected_hook}\n")
            workflow = repo / ".github" / "workflows" / "nsa-prescan.yml"
            self.assertEqual(workflow.read_text(encoding="utf-8"), install_prescan_guard.EXAMPLE_WORKFLOW)

            if os.name != "nt":
                push_in = "refs/heads/main 1111 refs/heads/main 0000\n"
                hook_cmd = [str(expected_hook), "origin", "https://example.invalid/repo.git"]
                ok = subprocess.run(hook_cmd, cwd=str(repo), input=push_in, text=True, capture_output=True)
                self.assertEqual(ok.returncode, 0, ok.stderr)
                self.assertEqual(ok.stderr, "")
                self.assertIn("PASS", ok.stdout)
                self.assertIn("legacy-ok:origin https://example.invalid/repo.git", ok.stdout)

                _write(
                    repo,
                    ".github/workflows/bad.yml",
                    "name: bad\non: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n",
                )
                bad = subprocess.run(hook_cmd, cwd=str(repo), input=push_in, text=True, capture_output=True)
                self.assertEqual(bad.returncode, 1, bad.stderr)
                self.assertIn("FAIL", bad.stdout)
                self.assertIn("NSA-GHA-01", bad.stdout)
                self.assertIn("NSA-GHA-02", bad.stdout)
                self.assertNotIn("legacy-ok:", bad.stdout)

    def test_cli_subprocess_refuses_bad_paths_backups_and_unknown_flags(self) -> None:
        """Pin fail-closed exit-2 subprocess stderr diagnostics for invalid paths, backups, and CLI flags."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._assert_cli_error(
                _run_installer_cli(str(root / "absent")),
                "install-prescan-guard refused: Target repository directory does not exist:",
            )
            plain_file = _write(root, "plain.txt", "not-a-dir\n")
            self._assert_cli_error(
                _run_installer_cli(str(plain_file)),
                "install-prescan-guard refused: Target repository directory does not exist:",
            )
            non_git = root / "non-git"
            non_git.mkdir()
            self._assert_cli_error(
                _run_installer_cli(str(non_git)),
                "install-prescan-guard failed: invalid Git repository (",
            )

            dup_repo = root / "dup-backup"
            dup_repo.mkdir()
            _init_git_repo(dup_repo)
            backup = _write(dup_repo, ".git/hooks/pre-push.before-prescan-guard", "keep-backup\n")
            self._assert_cli_error(
                _run_installer_cli(str(dup_repo)),
                "install-prescan-guard refused: Backup already exists; inspect before overwriting",
            )
            self.assertEqual(backup.read_text(encoding="utf-8"), "keep-backup\n")
            self.assertFalse((dup_repo / ".git" / "hooks" / "pre-push").exists())

            no_bak_repo = root / "marked-no-backup"
            no_bak_repo.mkdir()
            _init_git_repo(no_bak_repo)
            _write(no_bak_repo, ".git/hooks/pre-push", f"#!/bin/sh\n{install_prescan_guard.MARK}\n")
            self._assert_cli_error(
                _run_installer_cli(str(no_bak_repo)),
                "install-prescan-guard refused: Existing installation has no backup file",
            )

            bad_flag = _run_installer_cli("--unknown-flag")
            self.assertEqual(bad_flag.returncode, 2)
            self.assertEqual(bad_flag.stdout, "")
            self.assertIn("unrecognized arguments: --unknown-flag", bad_flag.stderr)

    def test_cli_subprocess_refuses_companion_module_directory_and_symlink_targets(self) -> None:
        """Pin fail-closed exit-2 guards before hook mutation when companion targets are directories or symlinks."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dir_repo = root / "dir-companion"
            dir_repo.mkdir()
            _init_git_repo(dir_repo)
            (dir_repo / ".git" / "prescan_workflow_scanner.py").mkdir(parents=True)
            self._assert_cli_error(
                _run_installer_cli(str(dir_repo)),
                "install-prescan-guard refused: Refusing to overwrite directory at workflow scanner module copy:",
            )
            self.assertFalse((dir_repo / ".git" / "hooks" / "pre-push").exists())
            self.assertFalse((dir_repo / ".git" / "hooks" / "pre-push.before-prescan-guard").exists())

            if os.name != "nt":
                sym_repo = root / "sym-companion"
                sym_repo.mkdir()
                _init_git_repo(sym_repo)
                sentinel = _write(root, "sentinel.py", "keep = True\n")
                (sym_repo / ".git" / "secrets_ip_guard.py").symlink_to(sentinel)
                self._assert_cli_error(
                    _run_installer_cli(str(sym_repo)),
                    "install-prescan-guard refused: Refusing to overwrite symlinked denylist module copy:",
                )
                self.assertEqual(sentinel.read_text(encoding="utf-8"), "keep = True\n")
                self.assertFalse((sym_repo / ".git" / "hooks" / "pre-push").exists())
                self.assertFalse((sym_repo / ".git" / "hooks" / "pre-push.before-prescan-guard").exists())


if __name__ == "__main__":
    unittest.main()
