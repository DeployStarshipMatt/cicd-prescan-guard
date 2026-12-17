"""Pure static blob inspectors for scripts/worm_guard.py (Pure Python 3.11+ Stdlib).

Zero runtime dependencies, zero subprocesses, and zero filesystem I/O. Every
function in this module inspects committed Git blob bytes and normalized paths
deterministically in memory.
"""

from __future__ import annotations

import json
import os
import re
import shlex
from typing import Any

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


def _find_embedded_font_marker(rel_path: str, data: bytes) -> dict[str, Any] | None:
    """Return a WORM-FONT-01 finding for the first embedded executable/script marker, if any."""
    lowered = data.lower()
    for marker in _FONT_EMBEDDED_PAYLOAD_MARKERS:
        if marker in lowered:
            return _make_finding(
                "WORM-FONT-01",
                "critical",
                rel_path,
                f"Suspicious executable/script marker ({marker.decode('ascii')}) embedded inside font file.",
            )
    return None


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
    marker_finding = _find_embedded_font_marker(rel_path, data)
    if marker_finding is not None:
        findings.append(marker_finding)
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


def _malformed_lfs_finding(rel_path: str) -> dict[str, Any]:
    return _make_finding(
        "WORM-LFS-01",
        "medium",
        rel_path,
        "Malformed Git LFS pointer missing valid sha256 oid or size field.",
    )


def _inspect_lfs_pointer(rel_path: str, data: bytes) -> list[dict[str, Any]]:
    is_lfs, is_valid = _classify_lfs_pointer(data)
    if is_lfs and not is_valid:
        return [_malformed_lfs_finding(rel_path)]
    return []


def _inspect_symlink_blob(norm_path: str, data: bytes) -> list[dict[str, Any]]:
    """Inspect a Git symlink blob (mode 120000) for Unicode steganography only."""
    if len(data) > _TEXT_SCAN_MAX_BYTES or _looks_binary(data):
        return []
    text = data.decode("utf-8", errors="replace")
    return _inspect_unicode_steganography(norm_path, text)


def _inspect_lfs_blob(norm_path: str, ext: str, data: bytes) -> tuple[bool, list[dict[str, Any]]]:
    """Inspect a potential Git LFS pointer blob and report ``(handled, findings)``.

    Valid LFS pointers and malformed font LFS pointers are terminal (``handled=True``).
    Malformed non-font LFS pointers return ``handled=False`` so text checks still run.
    """
    is_lfs, is_valid_lfs = _classify_lfs_pointer(data)
    if not is_lfs:
        return (False, [])
    if is_valid_lfs:
        return (True, [])
    findings = [_malformed_lfs_finding(norm_path)]
    if ext in _FONT_EXTENSIONS:
        marker_finding = _find_embedded_font_marker(norm_path, data)
        if marker_finding is not None:
            findings.append(marker_finding)
        return (True, findings)
    return (False, findings)


def _inspect_text_blob(norm_path: str, basename: str, data: bytes) -> list[dict[str, Any]]:
    """Run all text-based supply-chain checks when ``data`` is a bounded non-binary blob."""
    if len(data) > _TEXT_SCAN_MAX_BYTES or _looks_binary(data):
        return []
    text = data.decode("utf-8", errors="replace")
    findings = _inspect_unicode_steganography(norm_path, text)
    if basename == "package.json":
        findings.extend(_inspect_package_json(norm_path, text))
    if _is_mcp_or_editor_config_path(norm_path):
        findings.extend(_inspect_mcp_or_editor_config(norm_path, text))
    if basename == ".gitmodules" or basename in _REGISTRY_CONFIG_FILES:
        findings.extend(_inspect_registry_or_submodules(norm_path, basename, text))
    return findings


def inspect_blob(rel_path: str, data: bytes, *, mode: str = "100644") -> list[dict[str, Any]]:
    """Run all static supply-chain and worm checks against a single committed blob."""
    safe_path = rel_path.encode("utf-8", errors="replace").decode("utf-8")
    norm_path = safe_path.replace("\\", "/")
    basename = os.path.basename(norm_path)
    ext = os.path.splitext(basename)[1].lower()

    # Git symlink blobs (mode 120000) store the symlink target path, not file contents.
    if mode == "120000":
        return _inspect_symlink_blob(norm_path, data)

    handled, findings = _inspect_lfs_blob(norm_path, ext, data)
    if handled:
        return findings

    if ext in _FONT_EXTENSIONS:
        findings.extend(_inspect_font_blob(norm_path, ext, data))
        return findings

    findings.extend(_inspect_text_blob(norm_path, basename, data))
    return findings
