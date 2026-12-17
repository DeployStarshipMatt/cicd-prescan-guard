#!/usr/bin/env python3
"""Install a trusted cicd-prescan-guard copy into a Git repository's pre-push hook."""

from __future__ import annotations

import argparse
import pathlib
import shlex
import shutil
import subprocess
import sys

MARK = "# CICD_PRESCAN_GUARD_V1"
POSIX_SHELLS = {"sh", "dash", "ash"}

EXAMPLE_WORKFLOW = """name: nsa-cicd-prescan

on:
  push:
    branches: ["main", "master"]
  pull_request:

permissions:
  contents: read

jobs:
  prescan:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout target repository
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - name: Checkout cicd-prescan-guard (MIT open source)
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          repository: DeployStarshipMatt/cicd-prescan-guard
          path: .cicd-prescan-guard
      - name: Set up Python
        uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065
        with:
          python-version: "3.12"
      - name: Run NSA/CISA CI/CD & Supply-Chain Pre-Scan Gate
        run: python3 -B .cicd-prescan-guard/prescan_guard.py --repo . --mode pr --strict
"""


def _has_shell_command(script: str) -> bool:
    """Return True if script has at least one non-blank, non-comment line."""
    return any(line.strip() and not line.lstrip().startswith("#") for line in script.splitlines())


def legacy_hook_body(previous: str, backup: pathlib.Path) -> str:
    """Preserve any existing pre-push hook cleanly without executing untrusted shells twice."""
    if not previous.strip():
        return ":"
    first = previous.splitlines()[0]
    line = first[2:].strip() if first.startswith("#!") else ""
    tokens = line.split()
    if not tokens:
        return previous if _has_shell_command(previous) else ":"
    interpreter = tokens[0]
    rest = line[len(interpreter) :].strip()
    name = pathlib.PurePosixPath(interpreter).name
    if name == "env" and rest.startswith("-"):
        args = [rest]
    else:
        args = tokens[1:]
        if name == "env" and args:
            name = pathlib.PurePosixPath(args[0]).name
    if name in POSIX_SHELLS:
        return previous if _has_shell_command(previous) else ":"
    command = " ".join(shlex.quote(part) for part in [interpreter, *args])
    return f'{command} {shlex.quote(backup.as_posix())} "$@"'


def _guard_targets(hook: pathlib.Path, backup: pathlib.Path, scanner: pathlib.Path) -> None:
    for p, label in ((hook, "pre-push hook"), (backup, "pre-push backup"), (scanner, "scanner copy")):
        if p.is_symlink():
            raise ValueError(f"Refusing to overwrite symlinked {label}: {p}")
        if p.is_dir():
            raise ValueError(f"Refusing to overwrite directory at {label}: {p}")


def _git_output(repo_path: pathlib.Path, *args: str) -> str:
    return subprocess.check_output(
        ["git", "-C", str(repo_path), *args],
        text=True,
        stderr=subprocess.PIPE,
    ).strip()


def _resolve_install_paths(repo_path: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
    """Resolve absolute pre-push hook, backup, and shared scanner paths via Git plumbing."""
    hook = pathlib.Path(_git_output(repo_path, "rev-parse", "--path-format=absolute", "--git-path", "hooks")) / "pre-push"
    common = pathlib.Path(_git_output(repo_path, "rev-parse", "--path-format=absolute", "--git-common-dir"))
    hook.parent.mkdir(parents=True, exist_ok=True)
    return hook, hook.with_name("pre-push.before-prescan-guard"), common / "cicd-prescan-guard.py"


def _sync_previous_hook(hook: pathlib.Path, backup: pathlib.Path) -> str:
    """Back up an unowned prior hook, or reload the preserved backup on reinstall."""
    previous = hook.read_text(encoding="utf-8") if hook.exists() else ""
    if MARK in previous:
        if not backup.exists():
            raise ValueError("Existing installation has no backup file")
        return backup.read_text(encoding="utf-8")
    if backup.exists():
        raise ValueError("Backup already exists; inspect before overwriting")
    backup.write_text(previous, encoding="utf-8", newline="\n")
    return previous


def _render_hook_script(
    python_executable: str,
    scanner: pathlib.Path,
    previous: str,
    backup: pathlib.Path,
) -> str:
    """Build the POSIX pre-push wrapper script that scans before chaining any prior hook."""
    python_bin = shlex.quote(pathlib.Path(python_executable).as_posix())
    guard_bin = shlex.quote(scanner.as_posix())
    return f"""#!/bin/sh
{MARK}
prescan_refs=$(cat) || exit 2
prescan_installed_python={python_bin}
prescan_python=
for prescan_candidate in "$prescan_installed_python" python3 python; do
  if "$prescan_candidate" -I -S -c 'import sys; sys.exit(sys.version_info < (3, 11))' >/dev/null 2>&1; then
    prescan_python=$prescan_candidate
    break
  fi
done
if [ -z "$prescan_python" ]; then
  printf '%s\\n' "cicd-prescan-guard: push blocked: no Python 3.11+ found (tried $prescan_installed_python, python3, python). Install Python 3.11+, then re-run install_prescan_guard.py." >&2
  exit 2
fi
if [ "$prescan_python" != "$prescan_installed_python" ]; then
  printf '%s\\n' "cicd-prescan-guard: warning: $prescan_installed_python is missing or older than Python 3.11; scanning with $prescan_python instead. Re-run install_prescan_guard.py to update this hook." >&2
fi
"$prescan_python" {guard_bin} --repo "$(git rev-parse --show-toplevel)" --mode pre-push --strict
prescan_status=$?
if [ "$prescan_status" -ne 0 ]; then exit "$prescan_status"; fi
prescan_previous_hook() {{
{legacy_hook_body(previous, backup)}
}}
printf '%s\\n' "$prescan_refs" | prescan_previous_hook "$@"
"""


def _write_example_workflow(repo_path: pathlib.Path) -> pathlib.Path:
    wf_path = repo_path / ".github" / "workflows" / "nsa-prescan.yml"
    wf_path.parent.mkdir(parents=True, exist_ok=True)
    wf_path.write_text(EXAMPLE_WORKFLOW, encoding="utf-8", newline="\n")
    return wf_path


def install(repo: str | pathlib.Path, *, with_workflow: bool = False) -> pathlib.Path:
    repo_path = pathlib.Path(repo).resolve()
    if not repo_path.is_dir():
        raise ValueError(f"Target repository directory does not exist: {repo_path}")

    hook, backup, scanner = _resolve_install_paths(repo_path)
    companion_modules = (
        ("prescan_guard_adapter.py", scanner.with_name("prescan_guard_adapter.py"), "companion adapter module copy"),
        ("prescan_workflow_scanner.py", scanner.with_name("prescan_workflow_scanner.py"), "workflow scanner module copy"),
        ("secrets_ip_guard.py", scanner.with_name("secrets_ip_guard.py"), "denylist module copy"),
        ("rate_limit_guard.py", scanner.with_name("rate_limit_guard.py"), "rate-limit module copy"),
        ("auth_rbac_guard.py", scanner.with_name("auth_rbac_guard.py"), "RBAC module copy"),
        ("audit_trail.py", scanner.with_name("audit_trail.py"), "audit-trail module copy"),
        ("backup_recovery.py", scanner.with_name("backup_recovery.py"), "backup-recovery module copy"),
        ("contract_schemas.py", scanner.with_name("contract_schemas.py"), "contract-schemas module copy"),
        # Modules the companions above import. Without them the import fails and the scanner
        # quietly skips that companion's checks (tests/test_installer_companion_imports.py).
        ("secrets_ip_guard_loader.py", scanner.with_name("secrets_ip_guard_loader.py"), "denylist loader module copy"),
        ("secrets_ip_guard_models.py", scanner.with_name("secrets_ip_guard_models.py"), "denylist models module copy"),
        ("auth_rbac_tokens.py", scanner.with_name("auth_rbac_tokens.py"), "RBAC token module copy"),
        ("rate_limit_guard_quota.py", scanner.with_name("rate_limit_guard_quota.py"), "rate-limit quota module copy"),
        ("rate_limit_guard_quota_tracker.py", scanner.with_name("rate_limit_guard_quota_tracker.py"), "rate-limit quota tracker module copy"),
        ("contract_schemas_helpers.py", scanner.with_name("contract_schemas_helpers.py"), "contract-schemas helpers module copy"),
    )
    _guard_targets(hook, backup, scanner)
    for _, mod_path, mod_label in companion_modules:
        if mod_path.is_symlink():
            raise ValueError(f"Refusing to overwrite symlinked {mod_label}: {mod_path}")
        if mod_path.is_dir():
            raise ValueError(f"Refusing to overwrite directory at {mod_label}: {mod_path}")
    previous = _sync_previous_hook(hook, backup)

    shutil.copyfile(pathlib.Path(__file__).with_name("prescan_guard.py"), scanner)
    for src_name, dst_path, _ in companion_modules:
        src_mod = pathlib.Path(__file__).with_name(src_name)
        if src_mod.is_file():
            shutil.copyfile(src_mod, dst_path)
    hook_text = _render_hook_script(sys.executable, scanner, previous, backup)
    hook.write_text(hook_text, encoding="utf-8", newline="\n")
    hook.chmod(hook.stat().st_mode | 0o111)

    if with_workflow:
        _write_example_workflow(repo_path)

    return hook


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("repo", nargs="?", default=".", help="Target Git repository path (default: .)")
    ap.add_argument(
        "--with-workflow",
        action="store_true",
        help="Also generate .github/workflows/nsa-prescan.yml",
    )
    args = ap.parse_args(argv)
    try:
        hook = install(args.repo, with_workflow=args.with_workflow)
        print(f"Installed cicd-prescan-guard pre-push hook -> {hook}")
        return 0
    except ValueError as exc:
        print(f"install-prescan-guard refused: {exc}", file=sys.stderr)
        return 2
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or "").strip()
        print(f"install-prescan-guard failed: invalid Git repository ({detail})", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
