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


def legacy_hook_body(previous: str, backup: pathlib.Path) -> str:
    """Preserve any existing pre-push hook cleanly without executing untrusted shells twice."""
    if not previous.strip():
        return ":"
    first = previous.splitlines()[0]
    line = first[2:].strip() if first.startswith("#!") else ""
    tokens = line.split()
    if not tokens:
        return previous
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
        return previous
    command = " ".join(shlex.quote(part) for part in [interpreter, *args])
    return f'{command} {shlex.quote(backup.as_posix())} "$@"'


def _guard_targets(hook: pathlib.Path, backup: pathlib.Path, scanner: pathlib.Path) -> None:
    for p, label in ((hook, "pre-push hook"), (backup, "pre-push backup"), (scanner, "scanner copy")):
        if p.is_symlink():
            raise ValueError(f"Refusing to overwrite symlinked {label}: {p}")
        if p.is_dir():
            raise ValueError(f"Refusing to overwrite directory at {label}: {p}")


def install(repo: str | pathlib.Path, *, with_workflow: bool = False) -> pathlib.Path:
    repo_path = pathlib.Path(repo).resolve()
    if not repo_path.is_dir():
        raise ValueError(f"Target repository directory does not exist: {repo_path}")

    def git(*args: str) -> str:
        return subprocess.check_output(
            ["git", "-C", str(repo_path), *args],
            text=True,
            stderr=subprocess.PIPE,
        ).strip()

    hook = pathlib.Path(git("rev-parse", "--path-format=absolute", "--git-path", "hooks")) / "pre-push"
    common = pathlib.Path(git("rev-parse", "--path-format=absolute", "--git-common-dir"))
    hook.parent.mkdir(parents=True, exist_ok=True)
    backup = hook.with_name("pre-push.before-prescan-guard")
    scanner = common / "cicd-prescan-guard.py"

    _guard_targets(hook, backup, scanner)

    previous = hook.read_text(encoding="utf-8") if hook.exists() else ""
    if MARK in previous:
        if not backup.exists():
            raise ValueError("Existing installation has no backup file")
        previous = backup.read_text(encoding="utf-8")
    else:
        if backup.exists():
            raise ValueError("Backup already exists; inspect before overwriting")
        backup.write_text(previous, encoding="utf-8", newline="\n")

    shutil.copyfile(pathlib.Path(__file__).with_name("prescan_guard.py"), scanner)
    python_bin = shlex.quote(pathlib.Path(sys.executable).as_posix())
    guard_bin = shlex.quote(scanner.as_posix())

    text = f"""#!/bin/sh
{MARK}
prescan_refs=$(cat) || exit 2
{python_bin} {guard_bin} --repo "$(git rev-parse --show-toplevel)" --mode pre-push --strict
prescan_status=$?
if [ "$prescan_status" -ne 0 ]; then exit "$prescan_status"; fi
prescan_previous_hook() {{
{legacy_hook_body(previous, backup)}
}}
printf '%s\\n' "$prescan_refs" | prescan_previous_hook "$@"
"""
    hook.write_text(text, encoding="utf-8", newline="\n")
    hook.chmod(hook.stat().st_mode | 0o111)

    if with_workflow:
        wf_path = repo_path / ".github" / "workflows" / "nsa-prescan.yml"
        wf_path.parent.mkdir(parents=True, exist_ok=True)
        wf_path.write_text(EXAMPLE_WORKFLOW, encoding="utf-8", newline="\n")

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
