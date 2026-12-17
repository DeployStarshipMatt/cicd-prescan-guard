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
import subprocess
import sys
from pathlib import Path
from typing import Any

if __package__:
    from . import worm_guard_inspectors as _inspectors
else:
    _SCRIPTS_DIR = str(Path(__file__).resolve().parent)
    if _SCRIPTS_DIR not in sys.path:
        sys.path.insert(0, _SCRIPTS_DIR)
    import worm_guard_inspectors as _inspectors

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

# Re-export pure blob inspection constants and helpers for backward compatibility.
_BIDI_CODEPOINTS = _inspectors._BIDI_CODEPOINTS
_TAG_BLOCK_RUN_RE = _inspectors._TAG_BLOCK_RUN_RE
_FONT_EXTENSIONS = _inspectors._FONT_EXTENSIONS
_FONT_MAGIC_HEADERS = _inspectors._FONT_MAGIC_HEADERS
_FONT_EMBEDDED_PAYLOAD_MARKERS = _inspectors._FONT_EMBEDDED_PAYLOAD_MARKERS
_LIFECYCLE_KEYS = _inspectors._LIFECYCLE_KEYS
_DANGEROUS_COMMAND_RE = _inspectors._DANGEROUS_COMMAND_RE
_MCP_AND_EDITOR_FILES = _inspectors._MCP_AND_EDITOR_FILES
_SHELL_INTERPRETERS = _inspectors._SHELL_INTERPRETERS
_REGISTRY_CONFIG_FILES = _inspectors._REGISTRY_CONFIG_FILES
_INSECURE_REGISTRY_RE = _inspectors._INSECURE_REGISTRY_RE
_GIT_EXT_TRANSPORT_RE = _inspectors._GIT_EXT_TRANSPORT_RE
_GIT_URL_LINE_RE = _inspectors._GIT_URL_LINE_RE
_LFS_VERSION_LINE = _inspectors._LFS_VERSION_LINE
_LFS_POINTER_PREFIX_BYTES = _inspectors._LFS_POINTER_PREFIX_BYTES
_LFS_OID_RE = _inspectors._LFS_OID_RE
_LFS_SIZE_RE = _inspectors._LFS_SIZE_RE
_LFS_EXT_RE = _inspectors._LFS_EXT_RE
_TEXT_SCAN_MAX_BYTES = _inspectors._TEXT_SCAN_MAX_BYTES

_make_finding = _inspectors._make_finding
_looks_binary = _inspectors._looks_binary
_inspect_unicode_steganography = _inspectors._inspect_unicode_steganography
_find_embedded_font_marker = _inspectors._find_embedded_font_marker
_inspect_font_blob = _inspectors._inspect_font_blob
_inspect_package_json = _inspectors._inspect_package_json
_is_mcp_or_editor_config_path = _inspectors._is_mcp_or_editor_config_path
_token_basename = _inspectors._token_basename
_tokenize_command_string = _inspectors._tokenize_command_string
_extract_command_executable = _inspectors._extract_command_executable
_find_shell_interpreter_in_command = _inspectors._find_shell_interpreter_in_command
_inspect_mcp_or_editor_config = _inspectors._inspect_mcp_or_editor_config
_has_git_ext_transport = _inspectors._has_git_ext_transport
_has_insecure_registry = _inspectors._has_insecure_registry
_inspect_registry_or_submodules = _inspectors._inspect_registry_or_submodules
_classify_lfs_pointer = _inspectors._classify_lfs_pointer
_inspect_lfs_pointer = _inspectors._inspect_lfs_pointer
inspect_blob = _inspectors.inspect_blob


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


def _validate_git_repo(repo_path: Path) -> Path:
    """Resolve ``repo_path`` and verify it is an accessible Git repository directory."""
    repo = Path(repo_path).resolve()
    if not repo.is_dir():
        raise ValueError(f"Repository path does not exist or is not a directory: {repo}")
    top_proc = run_safe_git(repo, ["rev-parse", "--show-toplevel"])
    if top_proc.returncode != 0:
        err = top_proc.stderr.decode("utf-8", errors="replace").strip()
        raise ValueError(f"Path is not a Git repository ({repo}): {err}")
    return repo


def _collect_target_commits(repo: Path, *, ref: str, all_refs: bool) -> tuple[set[str], list[str]]:
    """Resolve the target commit SHAs and scanned ref labels for ``scan_repository``."""
    commits: set[str] = set()
    scanned_refs: list[str] = []
    if not all_refs:
        commits.add(_resolve_commit(repo, ref))
        scanned_refs.append(ref)
        return commits, scanned_refs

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
    return commits, scanned_refs


def _collect_tree_blob_entries(repo: Path, commits: set[str]) -> dict[str, set[tuple[str, str]]]:
    """Map each unique committed blob OID across ``commits`` to its ``(rel_path, mode)`` entries."""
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
    return oid_to_entries


def scan_repository(
    repo_path: Path,
    *,
    ref: str = "HEAD",
    all_refs: bool = False,
) -> dict[str, Any]:
    """Scan committed Git blobs statically without executing repository code."""
    repo = _validate_git_repo(repo_path)
    commits, scanned_refs = _collect_target_commits(repo, ref=ref, all_refs=all_refs)
    oid_to_entries = _collect_tree_blob_entries(repo, commits)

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
