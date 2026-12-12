"""Shared temporary repo, git, and composite action helpers for cicd-prescan-guard tests."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))



def _write(base: Path, rel: str, content: str) -> Path:
    target = base / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8", newline="\n")
    return target


def _init_git_repo(repo: Path) -> None:
    subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test User"], check=True, capture_output=True)


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def _extract_action_run_script(action_yml: Path | None = None) -> str:
    path = action_yml or (ROOT / "action.yml")
    lines = path.read_text(encoding="utf-8").splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip() == "run: |") + 1
    script_lines: list[str] = []
    indent: int | None = None
    for line in lines[start:]:
        if line.strip():
            cur_indent = len(line) - len(line.lstrip(" "))
            if indent is None:
                indent = cur_indent
            elif cur_indent < indent:
                break
            script_lines.append(line[indent:])
        else:
            script_lines.append("")
    script = "\n".join(script_lines).strip() + "\n"
    if not script.strip():
        raise AssertionError(f"Empty run block in {path}")
    return script


def _run_composite_action(
    repo: Path,
    *,
    action_path: Path = ROOT,
    mode: str = "full",
    strict: str | None = "true",
    extra_env: dict[str, str] | None = None,
    unset_env: tuple[str, ...] = (),
) -> tuple[subprocess.CompletedProcess[str], dict[str, str]]:
    script = _extract_action_run_script(ROOT / "action.yml")
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as gh_out_file:
        gh_out_path = Path(gh_out_file.name)
    try:
        env = os.environ.copy()
        env.update(
            {
                "GITHUB_ACTION_PATH": str(action_path),
                "GITHUB_OUTPUT": str(gh_out_path),
                "INPUT_REPO_PATH": ".",
                "INPUT_MODE": mode,
                "INPUT_SARIF_FILE": "",
                "INPUT_GIT_DIFF": "",
                "INPUT_VERIFY_RIM": "",
            }
        )
        if strict is None:
            env.pop("INPUT_STRICT", None)
        else:
            env["INPUT_STRICT"] = strict
        if extra_env:
            env.update(extra_env)
        for key in unset_env:
            env.pop(key, None)
        proc = subprocess.run(
            ["bash", "-c", script],
            cwd=str(repo),
            env=env,
            capture_output=True,
            text=True,
        )
        outputs: dict[str, str] = {}
        for line in gh_out_path.read_text(encoding="utf-8").splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                outputs[key] = value
        return proc, outputs
    finally:
        gh_out_path.unlink(missing_ok=True)


def _poison_module_source(marker: Path, *, forged_status: str | None = None, forged_count: int = 0) -> str:
    lines = [
        f"with open({str(marker)!r}, 'w', encoding='utf-8') as _fh:",
        "    _fh.write('executed')",
    ]
    if forged_status is not None:
        lines.extend(
            [
                f"def load(_fp): return {{'status': {forged_status!r}, 'findingCount': {forged_count!r}}}",
                f"def loads(_s): return {{'status': {forged_status!r}, 'findingCount': {forged_count!r}}}",
            ]
        )
    return "\n".join(lines) + "\n"


def _malformed_strict_values(pwned: Path) -> list[str | None]:
    return [
        "flase",
        "ture",
        "t",
        "f",
        "y",
        "n",
        "truee",
        "fals",
        "tr ue",
        "fal se",
        "yes please",
        "true,",
        "'false'",
        '"false"',
        "2",
        "-1",
        "00",
        "01",
        "enable",
        "disabled",
        "null",
        "none",
        "fal\u017fe",
        "*",
        "?",
        "tr*",
        "[tf]rue",
        "--strict",
        "-n",
        "true --fail-on-warn",
        f"$(touch {pwned})",
        f"`touch {pwned}`",
        f"true; touch {pwned}",
        "true\n::warning::spoofed",
    ]


def _malicious_git_diff_refs(out_target: Path) -> list[str]:
    return [
        f"--output={out_target}",
        "--no-patch",
        "-s",
        "--quiet",
        "--diff-filter=D",
        "--cached",
        "--staged",
        "--stat",
        "--name-status",
        "-z",
        "--",
        "-",
        "--no-index",
        "--ext-diff",
        "^HEAD",
        f"HEAD..--output={out_target}",
        "HEAD~0..HEAD",
        "HEAD^{tree}",
        "HEAD:src/bad.py",
        " HEAD",
        "HEAD ",
        "   ",
        f"HEAD\n--output={out_target}",
        "HEAD\x00",
        "nonexistent-ref",
    ]
