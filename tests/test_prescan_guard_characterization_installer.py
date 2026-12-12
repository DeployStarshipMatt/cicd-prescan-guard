"""Installer characterization tests extracted from test_prescan_guard_characterization.py."""

from __future__ import annotations

import contextlib
import io
import os
import shlex
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import install_prescan_guard  # noqa: E402
from tests.test_prescan_guard import _git, _init_git_repo, _write  # noqa: E402


class TestInstallerCharacterization(unittest.TestCase):
    """Pin install_prescan_guard outputs, paths, permissions and refusal messages before structural refactors."""

    def test_install_pins_wrapper_script_backup_scanner_workflow_and_reinstall(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "my repo"
            repo.mkdir()
            _init_git_repo(repo)
            resolved = repo.resolve()
            hook = install_prescan_guard.install(repo)
            expected_hook = resolved / ".git" / "hooks" / "pre-push"
            backup = expected_hook.with_name("pre-push.before-prescan-guard")
            scanner = resolved / ".git" / "cicd-prescan-guard.py"
            workflow = resolved / ".github" / "workflows" / "nsa-prescan.yml"

            self.assertEqual(hook, expected_hook)
            self.assertEqual(backup.read_bytes(), b"")
            if os.name != "nt":
                self.assertEqual(backup.stat().st_mode & 0o111, 0)
                self.assertEqual(hook.stat().st_mode & 0o111, 0o111)
            self.assertEqual(scanner.read_bytes(), (ROOT / "prescan_guard.py").read_bytes())
            self.assertFalse(workflow.exists())

            py_quoted = shlex.quote(Path(sys.executable).as_posix())
            guard_quoted = shlex.quote(scanner.as_posix())
            expected_text = (
                f"#!/bin/sh\n{install_prescan_guard.MARK}\n"
                "prescan_refs=$(cat) || exit 2\n"
                f"prescan_installed_python={py_quoted}\n"
                "prescan_python=\n"
                'for prescan_candidate in "$prescan_installed_python" python3 python; do\n'
                '  if "$prescan_candidate" -I -S -c \'import sys; sys.exit(sys.version_info < (3, 11))\' >/dev/null 2>&1; then\n'
                "    prescan_python=$prescan_candidate\n"
                "    break\n"
                "  fi\n"
                "done\n"
                'if [ -z "$prescan_python" ]; then\n'
                "  printf '%s\\n' \"cicd-prescan-guard: push blocked: no Python 3.11+ found "
                "(tried $prescan_installed_python, python3, python). "
                'Install Python 3.11+, then re-run install_prescan_guard.py." >&2\n'
                "  exit 2\n"
                "fi\n"
                'if [ "$prescan_python" != "$prescan_installed_python" ]; then\n'
                "  printf '%s\\n' \"cicd-prescan-guard: warning: $prescan_installed_python is missing or older than Python 3.11; "
                'scanning with $prescan_python instead. Re-run install_prescan_guard.py to update this hook." >&2\n'
                "fi\n"
                f'"$prescan_python" {guard_quoted} --repo "$(git rev-parse --show-toplevel)" --mode pre-push --strict\n'
                "prescan_status=$?\n"
                'if [ "$prescan_status" -ne 0 ]; then exit "$prescan_status"; fi\n'
                "prescan_previous_hook() {\n:\n}\n"
                'printf \'%s\\n\' "$prescan_refs" | prescan_previous_hook "$@"\n'
            )
            self.assertEqual(hook.read_bytes(), expected_text.encode("utf-8"))

            scanner.write_text("# stale\n", encoding="utf-8")
            _write(resolved, ".github/workflows/nsa-prescan.yml", "stale: true\n")
            self.assertEqual(install_prescan_guard.install(repo, with_workflow=True), expected_hook)
            self.assertEqual(backup.read_bytes(), b"")
            self.assertEqual(hook.read_bytes(), expected_text.encode("utf-8"))
            self.assertEqual(scanner.read_bytes(), (ROOT / "prescan_guard.py").read_bytes())
            self.assertEqual(workflow.read_bytes(), install_prescan_guard.EXAMPLE_WORKFLOW.encode("utf-8"))

    def test_install_honors_custom_hooks_path_and_linked_worktrees(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            custom_repo = root / "custom"
            custom_repo.mkdir()
            _init_git_repo(custom_repo)
            _git(custom_repo, "config", "core.hooksPath", "custom hooks/dir")
            hook = install_prescan_guard.install(custom_repo)
            self.assertEqual(hook, custom_repo.resolve() / "custom hooks" / "dir" / "pre-push")
            self.assertTrue(hook.with_name("pre-push.before-prescan-guard").is_file())
            self.assertTrue((custom_repo.resolve() / ".git" / "cicd-prescan-guard.py").is_file())

            main_repo = root / "main-repo"
            main_repo.mkdir()
            _init_git_repo(main_repo)
            _write(main_repo, "app.py", "print('safe')\n")
            _git(main_repo, "add", ".")
            _git(main_repo, "commit", "-m", "init")
            wt_repo = root / "linked-wt"
            _git(main_repo, "worktree", "add", "-b", "wt-branch", str(wt_repo))
            wt_hook = install_prescan_guard.install(wt_repo)
            self.assertEqual(wt_hook, main_repo.resolve() / ".git" / "hooks" / "pre-push")
            self.assertTrue((main_repo.resolve() / ".git" / "cicd-prescan-guard.py").is_file())
            if os.name != "nt":
                _write(wt_repo, "app.py", "import requests\nrequests.get('https://x', verify=False)\n")
                proc = subprocess.run(
                    [str(wt_hook)], cwd=str(wt_repo), input="refs/heads/wt-branch 0 0 0\n", text=True, capture_output=True
                )
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                self.assertIn("NSA-TLS-01", proc.stdout)

    def test_install_and_cli_pin_guard_refusals_and_exact_messages(self) -> None:
        def run_cli(*argv: str) -> tuple[int, str, str]:
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                return install_prescan_guard.main(list(argv)), out.getvalue(), err.getvalue()

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            not_dir = _write(root, "plain.txt", "not a dir\n")
            for bad in (root / "absent", not_dir):
                with self.assertRaisesRegex(ValueError, "Target repository directory does not exist:"):
                    install_prescan_guard.install(bad)
                rc, out, err = run_cli(str(bad))
                self.assertEqual((rc, out), (2, ""))
                self.assertTrue(err.startswith("install-prescan-guard refused: Target repository directory does not exist:"), err)

            non_git = root / "not-git"
            non_git.mkdir()
            with self.assertRaises(subprocess.CalledProcessError):
                install_prescan_guard.install(non_git)
            rc, out, err = run_cli(str(non_git))
            self.assertEqual((rc, out), (2, ""))
            self.assertTrue(err.startswith("install-prescan-guard failed: invalid Git repository ("), err)

            ok_repo = root / "ok-repo"
            ok_repo.mkdir()
            _init_git_repo(ok_repo)
            rc, out, err = run_cli(str(ok_repo))
            self.assertEqual((rc, out, err), (0, f"Installed cicd-prescan-guard pre-push hook -> {ok_repo.resolve() / '.git' / 'hooks' / 'pre-push'}\n", ""))

            for rel, label in (
                ("hooks/pre-push", "pre-push hook"),
                ("hooks/pre-push.before-prescan-guard", "pre-push backup"),
                ("cicd-prescan-guard.py", "scanner copy"),
            ):
                dir_repo = root / f"dir-{label.replace(' ', '-')}"
                dir_repo.mkdir()
                _init_git_repo(dir_repo)
                (dir_repo / ".git" / rel).mkdir(parents=True, exist_ok=True)
                with self.assertRaisesRegex(ValueError, f"Refusing to overwrite directory at {label}:"):
                    install_prescan_guard.install(dir_repo)
                if os.name != "nt":
                    sym_repo = root / f"sym-{label.replace(' ', '-')}"
                    sym_repo.mkdir()
                    _init_git_repo(sym_repo)
                    sentinel = _write(root, f"sentinel-{label.replace(' ', '-')}.txt", "keep\n")
                    target = sym_repo / ".git" / rel
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.symlink_to(sentinel)
                    with self.assertRaisesRegex(ValueError, f"Refusing to overwrite symlinked {label}:"):
                        install_prescan_guard.install(sym_repo)
                    self.assertEqual(sentinel.read_text(encoding="utf-8"), "keep\n")

    def test_install_pins_backup_conflict_errors_and_legacy_body_quoting(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            re_repo = root / "reinstall-no-backup"
            re_repo.mkdir()
            _init_git_repo(re_repo)
            _write(re_repo, ".git/hooks/pre-push", f"#!/bin/sh\n{install_prescan_guard.MARK}\n")
            with self.assertRaisesRegex(ValueError, "^Existing installation has no backup file$"):
                install_prescan_guard.install(re_repo)

            dup_repo = root / "existing-backup"
            dup_repo.mkdir()
            _init_git_repo(dup_repo)
            backup = _write(dup_repo, ".git/hooks/pre-push.before-prescan-guard", "precious\n")
            with self.assertRaisesRegex(ValueError, "^Backup already exists; inspect before overwriting$"):
                install_prescan_guard.install(dup_repo)
            self.assertEqual(backup.read_text(encoding="utf-8"), "precious\n")

        spaced_backup = Path("/tmp/my hooks/pre-push.before-prescan-guard")
        self.assertEqual(
            install_prescan_guard.legacy_hook_body("#!/usr/bin/env -S python3 -u\nprint(1)\n", spaced_backup),
            "/usr/bin/env '-S python3 -u' '/tmp/my hooks/pre-push.before-prescan-guard' \"$@\"",
        )
        self.assertEqual(
            install_prescan_guard.legacy_hook_body("#!/bin/bash -e\necho ok\n", spaced_backup),
            "/bin/bash -e '/tmp/my hooks/pre-push.before-prescan-guard' \"$@\"",
        )
        env_sh = "#!/usr/bin/env sh\necho ok\n"
        self.assertEqual(install_prescan_guard.legacy_hook_body(env_sh, spaced_backup), env_sh)


if __name__ == "__main__":
    unittest.main()
