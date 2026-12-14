#!/usr/bin/env python3
"""Static Git-Object Supply-Chain & Worm Guard (Pure Python 3.11+ Stdlib).

Zero runtime dependencies. Inspects committed Git blobs directly from the object
database using safe, offline Git configuration (hooks, fsmonitor, external diff,
and smudge filters disabled) without executing repository code or relying on the
working tree.

Exit codes:
  0 - Scan passed with no blocking findings.
  1 - One or more blocking findings detected.
  2 - Invalid CLI arguments, missing/non-Git repository, Git error, or I/O error.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any

__version__ = "0.1.0"

SEVERITY_ORDER: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}

SAFE_GIT_CONFIG_ARGS: tuple[str, ...] = (
    "-c", "core.fsmonitor=false",
    "-c", f"core.hooksPath={os.devnull}",
    "-c", "protocol.ext.allow=never",
    "-c", "credential.helper=",
    "-c", "filter.lfs.smudge=cat",
    "-c", "filter.lfs.clean=cat",
    "-c", "filter.lfs.process=",
    "-c", "diff.external=",
)

_UNSAFE_GIT_ENV_KEYS: frozenset[str] = frozenset({
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_ASKPASS",
    "GIT_COMMON_DIR",
    "GIT_CONFIG",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_SYSTEM",
    "GIT_DIR",
    "GIT_EXEC_PATH",
    "GIT_EXTERNAL_DIFF",
    "GIT_GRAFT_FILE",
    "GIT_INDEX_FILE",
    "GIT_NAMESPACE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_PREFIX",
    "GIT_PROXY_COMMAND",
    "GIT_REPLACE_REF_BASE",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_SUPER_PREFIX",
    "GIT_TEMPLATE_DIR",
    "GIT_WORK_TREE",
    "SSH_ASKPASS",
})

# Bidirectional override / isolate / formatting controls that can hide malicious code.
_BIDI_CODEPOINTS: frozenset[int] = frozenset({
    0x061C,
    0x200E,
    0x200F,
    0x202A,
    0x202B,
    0x202C,
    0x202D,
    0x202E,
    0x2066,
    0x2067,
    0x2068,
    0x2069,
})

# Unicode Tag block (U+E0001..U+E007F) used for invisible prompt/code steganography.
_TAG_BLOCK_RUN_RE = re.compile("[\U000e0001-\U000e007f]{4,}")

_FONT_EXTENSIONS: frozenset[str] = frozenset({".ttf", ".otf", ".woff", ".woff2"})

_FONT_MAGIC_HEADERS: dict[str, tuple[bytes, ...]] = {
    ".ttf": (b"\x00\x01\x00\x00", b"true", b"typ1", b"ttcf"),
    ".otf": (b"OTTO", b"ttcf"),
    ".woff": (b"wOFF",),
    ".woff2": (b"wOF2",),
}

_FONT_EMBEDDED_PAYLOAD_MARKERS: tuple[bytes, ...] = (
    b"<script",
    b"powershell",
    b"/bin/sh",
    b"/bin/bash",
    b"child_process",
)

_LIFECYCLE_KEYS: frozenset[str] = frozenset({
    "preinstall",
    "install",
    "postinstall",
    "prepare",
    "prepublish",
    "prepublishOnly",
})

_ENV_WRAPPER_PREFIX = (
    r"(?:(?:[^\s|;]*[/\\])?env\s+"
    r"(?:(?:-[A-Za-z0-9]+|[A-Za-z_][A-Za-z0-9_]*=[^\s|;]+)\s+)*)?"
)
_INTERPRETER_PATH_PREFIX = r"['\"]?(?:[^\s'\"|;]*[/\\])?"
_PIPE_INTERPRETER = (
    r"\|\s*"
    + _ENV_WRAPPER_PREFIX
    + _INTERPRETER_PATH_PREFIX
    + r"(?:sh|bash|zsh|dash|ksh|ash|python3?(?:\.\d+)?|node|perl|ruby|cmd|powershell|pwsh)(?:\.exe)?\b"
)

_DANGEROUS_COMMAND_RE = re.compile(
    r"(?:"
    r"\b(?:curl|wget)\b[^\n|;]*" + _PIPE_INTERPRETER
    + r"|\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*(?:-enc|-encodedcommand|\biex\b|invoke-expression|downloadstring)"
    + r"|\bbase64\b[^\n]*(?:-d|-D|--decode)\b[^\n]*" + _PIPE_INTERPRETER
    + r"|\b(?:node|python3?(?:\.\d+)?)(?:\.exe)?\b[^\n]*\s-(?:e|c)\s[^\n]*(?:http://|https://|frombase64|b64decode|exec\(|eval\()"
    + r")",
    re.IGNORECASE,
)

_MCP_AND_EDITOR_FILES: frozenset[str] = frozenset({
    ".mcp.json",
    "mcp.json",
    ".cursor/mcp.json",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".vscode/tasks.json",
})

_SHELL_INTERPRETERS: frozenset[str] = frozenset({
    "sh",
    "sh.exe",
    "bash",
    "bash.exe",
    "zsh",
    "dash",
    "ksh",
    "ash",
    "csh",
    "tcsh",
    "fish",
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "pwsh.exe",
})

_ENV_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_SHELL_SEGMENT_SPLIT_RE = re.compile(r"(?:&&|\|\||[;|])")

_REGISTRY_CONFIG_FILES: frozenset[str] = frozenset({
    ".npmrc",
    ".yarnrc",
    ".yarnrc.yml",
    "pip.conf",
})

_INSECURE_REGISTRY_RE = re.compile(
    r"(?:registry|npmRegistryServer|index-url|extra-index-url)\s*(?:[:=]\s*|\s+)[\"']?http://(?!(?:localhost|127\.0\.0\.1|\[::1\])(?:[:/\s\"']|$))",
    re.IGNORECASE,
)

_GIT_EXT_TRANSPORT_RE = re.compile(r"^\s*url\s*=\s*[\"']?\s*ext[\"']?::", re.IGNORECASE | re.MULTILINE)
_GIT_URL_LINE_RE = re.compile(r"^\s*url\s*=\s*(.+)$", re.IGNORECASE)

_LFS_VERSION_LINE = "version https://git-lfs.github.com/spec/v1"
_LFS_POINTER_PREFIX_BYTES = b"version https://git-lfs.github.com/spec/v1"
_LFS_OID_RE = re.compile(r"^oid sha256:[0-9a-f]{64}$")
_LFS_SIZE_RE = re.compile(r"^size [0-9]+$")
_LFS_EXT_RE = re.compile(r"^ext-[0-9]+-[a-z0-9.-]+ \S+$")

_TEXT_SCAN_MAX_BYTES = 2 * 1024 * 1024


def clean_git_env() -> dict[str, str]:
    """Return a scrubbed process environment safe for invoking read-only git commands."""
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in _UNSAFE_GIT_ENV_KEYS
        and not k.startswith("GIT_CONFIG_KEY_")
        and not k.startswith("GIT_CONFIG_VALUE_")
    }
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_SYSTEM"] = os.devnull
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_LFS_SKIP_SMUDGE"] = "1"
    env["GIT_NO_REPLACE_OBJECTS"] = "1"
    return env


def run_safe_git(repo: Path, args: list[str]) -> subprocess.CompletedProcess[bytes]:
    """Execute a read-only git command with hooks, filters, and external helpers disabled."""
    try:
        return subprocess.run(
            ["git", *SAFE_GIT_CONFIG_ARGS, "-C", str(repo), *args],
            capture_output=True,
            env=clean_git_env(),
            check=False,
        )
    except OSError as exc:
        raise ValueError(f"Unable to execute git: {exc}") from exc


def _make_finding(
    rule_id: str,
    severity: str,
    path: str,
    message: str,
    *,
    line: int | None = None,
) -> dict[str, Any]:
    finding: dict[str, Any] = {
        "ruleId": rule_id,
        "severity": severity,
        "path": path,
        "message": message,
    }
    if line is not None:
        finding["line"] = line
    return finding


def _looks_binary(data: bytes) -> bool:
    sample = data[:8192]
    return b"\x00" in sample


def _inspect_unicode_steganography(rel_path: str, text: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        bidi_hits = [f"U+{ord(ch):04X}" for ch in line if ord(ch) in _BIDI_CODEPOINTS]
        if bidi_hits:
            unique_hits = ", ".join(sorted(set(bidi_hits)))
            findings.append(
                _make_finding(
                    "WORM-UNI-01",
                    "high",
                    rel_path,
                    f"Hidden Unicode bidirectional control character(s) detected ({unique_hits}).",
                    line=lineno,
                )
            )
            break
    if _TAG_BLOCK_RUN_RE.search(text):
        findings.append(
            _make_finding(
                "WORM-UNI-01",
                "high",
                rel_path,
                "Hidden Unicode Tag-block steganography sequence (U+E0001..U+E007F) detected.",
            )
        )
    return findings


def _inspect_font_blob(rel_path: str, ext: str, data: bytes) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    expected_headers = _FONT_MAGIC_HEADERS.get(ext, ())
    if not data or not any(data.startswith(sig) for sig in expected_headers):
        findings.append(
            _make_finding(
                "WORM-FONT-01",
                "critical",
                rel_path,
                f"Font file header does not match expected {ext} container magic bytes.",
            )
        )
    lowered = data.lower()
    for marker in _FONT_EMBEDDED_PAYLOAD_MARKERS:
        if marker in lowered:
            findings.append(
                _make_finding(
                    "WORM-FONT-01",
                    "critical",
                    rel_path,
                    f"Suspicious executable/script marker ({marker.decode('ascii')}) embedded inside font file.",
                )
            )
            break
    return findings


def _inspect_package_json(rel_path: str, text: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return findings
    if not isinstance(parsed, dict):
        return findings
    scripts = parsed.get("scripts")
    if not isinstance(scripts, dict):
        return findings
    for key, command in scripts.items():
        if key not in _LIFECYCLE_KEYS or not isinstance(command, str):
            continue
        if _DANGEROUS_COMMAND_RE.search(command):
            findings.append(
                _make_finding(
                    "WORM-PKG-01",
                    "critical",
                    rel_path,
                    f"Dangerous command pattern in package.json lifecycle hook '{key}'.",
                )
            )
    return findings


def _is_mcp_or_editor_config_path(norm_path: str) -> bool:
    lower_path = norm_path.lower()
    while lower_path.startswith("./"):
        lower_path = lower_path[2:]
    for suffix in _MCP_AND_EDITOR_FILES:
        if lower_path == suffix or lower_path.endswith("/" + suffix):
            return True
    return False


def _token_basename(token: str) -> str:
    cleaned = token.strip().strip("\"'")
    if not cleaned:
        return ""
    return re.split(r"[/\\]", cleaned)[-1].lower()


def _tokenize_command_string(cmd: str) -> list[str]:
    stripped = cmd.strip()
    if not stripped:
        return []
    try:
        return shlex.split(stripped, posix=False)
    except ValueError:
        return stripped.split()


def _extract_command_executable(cmd: str, args: list[Any] | None = None) -> str:
    """Extract the effective executable basename from a command string and optional args list."""
    tokens = _tokenize_command_string(cmd)
    if isinstance(args, list):
        tokens.extend(str(a) for a in args)

    idx = 0
    while idx < len(tokens):
        raw = tokens[idx].strip().strip("\"'")
        if not raw:
            idx += 1
            continue
        if _ENV_ASSIGNMENT_RE.match(raw):
            idx += 1
            continue
        base = _token_basename(raw)
        if base in {"env", "env.exe"}:
            idx += 1
            while idx < len(tokens):
                nxt = tokens[idx].strip().strip("\"'")
                if not nxt or _ENV_ASSIGNMENT_RE.match(nxt):
                    idx += 1
                    continue
                if nxt in {"-u", "--unset", "-C", "--chdir"}:
                    idx += 2
                    continue
                if nxt == "-S":
                    idx += 1
                    if idx < len(tokens):
                        expanded = _tokenize_command_string(tokens[idx].strip().strip("\"'"))
                        tokens = tokens[:idx] + expanded + tokens[idx + 1 :]
                    continue
                if nxt.startswith("-"):
                    idx += 1
                    continue
                break
            continue
        return base
    return ""


def _find_shell_interpreter_in_command(cmd: str, args: list[Any] | None = None) -> str:
    """Return the matched shell interpreter basename if cmd (or any chained segment) invokes one."""
    primary = _extract_command_executable(cmd, args)
    if primary in _SHELL_INTERPRETERS:
        return primary
    if _SHELL_SEGMENT_SPLIT_RE.search(cmd):
        for segment in _SHELL_SEGMENT_SPLIT_RE.split(cmd):
            seg_exe = _extract_command_executable(segment, None)
            if seg_exe in _SHELL_INTERPRETERS:
                return seg_exe
    return ""


def _inspect_mcp_or_editor_config(rel_path: str, text: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return findings
    if not isinstance(parsed, dict):
        return findings

    def _walk(node: Any, key_path: str) -> None:
        if isinstance(node, dict):
            cmd = node.get("command")
            if isinstance(cmd, str):
                args = node.get("args")
                args_list = args if isinstance(args, list) else None
                args_str = " ".join(str(a) for a in args_list) if args_list is not None else ""
                combined = f"{cmd} {args_str}".strip()
                shell_hit = _find_shell_interpreter_in_command(cmd, args_list)
                if shell_hit or _DANGEROUS_COMMAND_RE.search(combined):
                    display_cmd = shell_hit or _extract_command_executable(cmd, args_list) or cmd.strip()
                    findings.append(
                        _make_finding(
                            "WORM-MCP-01",
                            "critical",
                            rel_path,
                            f"Suspicious shell/command execution entry in {key_path or 'config'} ('{display_cmd}').",
                        )
                    )
            for k, v in node.items():
                child_path = f"{key_path}.{k}" if key_path else str(k)
                _walk(v, child_path)
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, f"{key_path}[{idx}]")

    _walk(parsed, "")
    return findings


def _has_git_ext_transport(text: str) -> bool:
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        match = _GIT_URL_LINE_RE.match(raw_line)
        if not match:
            continue
        rhs = match.group(1).strip()
        unquoted = rhs.replace('"', "").replace("'", "").strip().lower()
        if unquoted.startswith("ext::"):
            return True
    return False


def _has_insecure_registry(text: str) -> bool:
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        if _INSECURE_REGISTRY_RE.search(raw_line):
            return True
    return False


def _inspect_registry_or_submodules(rel_path: str, basename: str, text: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if basename == ".gitmodules" and (_GIT_EXT_TRANSPORT_RE.search(text) or _has_git_ext_transport(text)):
        findings.append(
            _make_finding(
                "WORM-REG-01",
                "critical",
                rel_path,
                "Dangerous Git ext:: transport protocol configured in .gitmodules.",
            )
        )
    if basename in _REGISTRY_CONFIG_FILES and _has_insecure_registry(text):
        findings.append(
            _make_finding(
                "WORM-REG-01",
                "high",
                rel_path,
                f"Insecure non-HTTPS package registry configured in {basename}.",
            )
        )
    return findings


def _classify_lfs_pointer(data: bytes) -> tuple[bool, bool]:
    """Return (is_lfs_pointer, is_valid_lfs_pointer), handling both LF and CRLF line endings."""
    if len(data) > 1024 or not data.startswith(_LFS_POINTER_PREFIX_BYTES):
        return (False, False)
    rest = data[len(_LFS_POINTER_PREFIX_BYTES):]
    if rest and not (rest.startswith(b"\n") or rest.startswith(b"\r\n")):
        return (False, False)
    if _looks_binary(data):
        return (True, False)
    lines = [ln.rstrip("\r") for ln in data.decode("utf-8", errors="replace").splitlines() if ln.strip()]
    if not lines or lines[0] != _LFS_VERSION_LINE:
        return (False, False)
    has_oid = False
    has_size = False
    for ln in lines[1:]:
        if _LFS_OID_RE.match(ln):
            has_oid = True
        elif _LFS_SIZE_RE.match(ln):
            has_size = True
        elif _LFS_EXT_RE.match(ln):
            continue
        else:
            return (True, False)
    return (True, has_oid and has_size)


def _inspect_lfs_pointer(rel_path: str, data: bytes) -> list[dict[str, Any]]:
    is_lfs, is_valid = _classify_lfs_pointer(data)
    if is_lfs and not is_valid:
        return [
            _make_finding(
                "WORM-LFS-01",
                "medium",
                rel_path,
                "Malformed Git LFS pointer missing valid sha256 oid or size field.",
            )
        ]
    return []


def inspect_blob(rel_path: str, data: bytes, *, mode: str = "100644") -> list[dict[str, Any]]:
    """Run all static supply-chain and worm checks against a single committed blob."""
    findings: list[dict[str, Any]] = []
    safe_path = rel_path.encode("utf-8", errors="replace").decode("utf-8")
    norm_path = safe_path.replace("\\", "/")
    basename = os.path.basename(norm_path)
    ext = os.path.splitext(basename)[1].lower()

    # Git symlink blobs (mode 120000) store the symlink target path, not file contents.
    if mode == "120000":
        if len(data) <= _TEXT_SCAN_MAX_BYTES and not _looks_binary(data):
            text = data.decode("utf-8", errors="replace")
            findings.extend(_inspect_unicode_steganography(norm_path, text))
        return findings

    is_lfs, is_valid_lfs = _classify_lfs_pointer(data)
    if is_lfs:
        if is_valid_lfs:
            return findings
        findings.append(
            _make_finding(
                "WORM-LFS-01",
                "medium",
                norm_path,
                "Malformed Git LFS pointer missing valid sha256 oid or size field.",
            )
        )
        if ext in _FONT_EXTENSIONS:
            lowered = data.lower()
            for marker in _FONT_EMBEDDED_PAYLOAD_MARKERS:
                if marker in lowered:
                    findings.append(
                        _make_finding(
                            "WORM-FONT-01",
                            "critical",
                            norm_path,
                            f"Suspicious executable/script marker ({marker.decode('ascii')}) embedded inside font file.",
                        )
                    )
                    break
            return findings

    if ext in _FONT_EXTENSIONS:
        findings.extend(_inspect_font_blob(norm_path, ext, data))
        return findings

    if len(data) > _TEXT_SCAN_MAX_BYTES or _looks_binary(data):
        return findings

    text = data.decode("utf-8", errors="replace")
    findings.extend(_inspect_unicode_steganography(norm_path, text))

    if basename == "package.json":
        findings.extend(_inspect_package_json(norm_path, text))

    if _is_mcp_or_editor_config_path(norm_path):
        findings.extend(_inspect_mcp_or_editor_config(norm_path, text))

    if basename == ".gitmodules" or basename in _REGISTRY_CONFIG_FILES:
        findings.extend(_inspect_registry_or_submodules(norm_path, basename, text))

    return findings


def _resolve_commit(repo: Path, ref: str) -> str:
    proc = run_safe_git(repo, ["rev-parse", "--verify", f"{ref}^{{commit}}"])
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise ValueError(f"Unable to resolve Git commit ref '{ref}': {err}")
    return proc.stdout.decode("utf-8", errors="replace").strip()


def _read_blobs_batch(repo: Path, oids: list[str]) -> dict[str, bytes]:
    """Stream committed blob contents via `git cat-file --batch`."""
    if not oids:
        return {}
    payload = ("\n".join(oids) + "\n").encode("ascii")
    try:
        proc = subprocess.run(
            ["git", *SAFE_GIT_CONFIG_ARGS, "-C", str(repo), "cat-file", "--batch"],
            input=payload,
            capture_output=True,
            env=clean_git_env(),
            check=False,
        )
    except OSError as exc:
        raise ValueError(f"Unable to execute git: {exc}") from exc
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise ValueError(f"git cat-file --batch failed: {err}")

    stream = io.BytesIO(proc.stdout)
    results: dict[str, bytes] = {}
    for _expected_oid in oids:
        header_raw = stream.readline()
        if not header_raw:
            break
        parts = header_raw.decode("utf-8", errors="replace").strip().split()
        if len(parts) < 3 or parts[1] == "missing":
            continue
        oid, _kind, size_str = parts[0], parts[1], parts[2]
        size = int(size_str)
        body = stream.read(size)
        # Consume trailing newline emitted by cat-file --batch
        stream.read(1)
        results[oid] = body
    return results


def scan_repository(
    repo_path: Path,
    *,
    ref: str = "HEAD",
    all_refs: bool = False,
) -> dict[str, Any]:
    """Scan committed Git blobs statically without executing repository code."""
    repo = Path(repo_path).resolve()
    if not repo.is_dir():
        raise ValueError(f"Repository path does not exist or is not a directory: {repo}")

    top_proc = run_safe_git(repo, ["rev-parse", "--show-toplevel"])
    if top_proc.returncode != 0:
        err = top_proc.stderr.decode("utf-8", errors="replace").strip()
        raise ValueError(f"Path is not a Git repository ({repo}): {err}")

    commits: set[str] = set()
    scanned_refs: list[str] = []
    if all_refs:
        refs_proc = run_safe_git(repo, ["for-each-ref", "--format=%(refname)", "refs/heads", "refs/remotes"])
        if refs_proc.returncode != 0:
            err = refs_proc.stderr.decode("utf-8", errors="replace").strip()
            raise ValueError(f"Unable to enumerate Git refs: {err}")
        for raw_line in refs_proc.stdout.decode("utf-8", errors="replace").splitlines():
            clean_ref = raw_line.strip()
            if not clean_ref or clean_ref.endswith("/HEAD"):
                continue
            commits.add(_resolve_commit(repo, clean_ref))
            scanned_refs.append(clean_ref)
        if not commits:
            raise ValueError(f"No branch tips found to scan in {repo}")
    else:
        commits.add(_resolve_commit(repo, ref))
        scanned_refs.append(ref)

    oid_to_entries: dict[str, set[tuple[str, str]]] = {}
    for sha in sorted(commits):
        ls_proc = run_safe_git(repo, ["ls-tree", "-rz", sha])
        if ls_proc.returncode != 0:
            err = ls_proc.stderr.decode("utf-8", errors="replace").strip()
            raise ValueError(f"Unable to list Git tree for {sha[:12]}: {err}")
        for entry in ls_proc.stdout.split(b"\0"):
            if not entry or b"\t" not in entry:
                continue
            meta, raw_path = entry.split(b"\t", 1)
            meta_parts = meta.decode("utf-8", errors="replace").split()
            if len(meta_parts) != 3 or meta_parts[1] != "blob":
                continue
            mode, oid = meta_parts[0], meta_parts[2]
            rel_path = raw_path.decode("utf-8", errors="replace")
            oid_to_entries.setdefault(oid, set()).add((rel_path, mode))

    sorted_oids = sorted(oid_to_entries)
    blob_map = _read_blobs_batch(repo, sorted_oids)

    findings: list[dict[str, Any]] = []
    for oid in sorted_oids:
        data = blob_map.get(oid, b"")
        for rel_path, mode in sorted(oid_to_entries[oid]):
            findings.extend(inspect_blob(rel_path, data, mode=mode))

    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f["severity"], 0), f["path"], f["ruleId"], f.get("line", 0)))

    return {
        "tool": "worm-guard",
        "version": __version__,
        "repo": str(repo),
        "refs": scanned_refs,
        "commits": sorted(commits),
        "blobsScanned": len(sorted_oids),
        "findings": findings,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="worm_guard.py",
        description="Static Git-object supply-chain and worm guard (pure Python stdlib).",
    )
    parser.add_argument("--repo", default=".", help="Path to Git repository to scan (default: .)")
    parser.add_argument("--ref", default="HEAD", help="Git ref to scan when --all-refs is not set (default: HEAD)")
    parser.add_argument("--all-refs", action="store_true", help="Scan all local and remote branch tips")
    parser.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low"),
        default="high",
        help="Minimum severity threshold that causes exit code 1 (default: high)",
    )
    parser.add_argument("--json", action="store_true", dest="json_output", help="Print JSON report to stdout")
    parser.add_argument("--out", default="", help="Optional path to write JSON report")
    return parser


def _print_safe(line: str) -> None:
    enc = getattr(sys.stdout, "encoding", None)
    if enc:
        line = line.encode(enc, errors="replace").decode(enc, errors="replace")
    print(line)


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        report = scan_repository(Path(args.repo), ref=args.ref, all_refs=args.all_refs)
    except (ValueError, OSError) as exc:
        print(f"worm-guard error: {exc}", file=sys.stderr)
        return 2

    threshold = SEVERITY_ORDER[args.fail_on]
    blocking = [f for f in report["findings"] if SEVERITY_ORDER.get(f["severity"], 0) >= threshold]
    report["blockingCount"] = len(blocking)
    report["status"] = "FAIL" if blocking else "PASS"

    if args.out:
        try:
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"worm-guard error: unable to write report to '{args.out}': {exc}", file=sys.stderr)
            return 2

    if args.json_output:
        print(json.dumps(report, indent=2))
    else:
        _print_safe(
            f"worm-guard: {report['status']} "
            f"(blobs={report['blobsScanned']}, findings={len(report['findings'])}, blocking={len(blocking)})"
        )
        for item in report["findings"]:
            loc = f"{item['path']}:{item['line']}" if "line" in item else item["path"]
            _print_safe(f"  [{item['severity'].upper()}] {item['ruleId']} {loc} - {item['message']}")

    return 1 if blocking else 0


if __name__ == "__main__":
    raise SystemExit(main())
