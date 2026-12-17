#!/usr/bin/env python3
"""NSA / CISA CI/CD & Supply-Chain Pre-Scan Gate (Pure Python 3.11+ Stdlib).

Zero runtime dependencies. Designed to catch CI/CD workflow injections, unpinned
third-party GitHub Actions, web-shell/dropper patterns, obsolete TLS settings,
hardcoded secrets, malicious package lifecycle hooks, and Reference Integrity
Manifest (RIM) tampering before code or commits leave a machine or merge in CI.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import unicodedata
from collections.abc import Iterator
from pathlib import Path, PurePosixPath, PureWindowsPath


def _load_sibling_module(name: str):
    """Load a regular non-symlink sibling .py file without mutating sys.path (safe under python3 -I)."""
    if not isinstance(name, str) or not name.isidentifier():
        return None
    sibling = Path(__file__).resolve().with_name(f"{name}.py")
    if not sibling.is_file() or sibling.is_symlink():
        return None
    spec = importlib.util.spec_from_file_location(name, sibling)
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        if sys.modules.get(name) is mod:
            sys.modules.pop(name, None)
        raise
    return mod


def _load_optional_sibling_module(name: str):
    """Load an optional sibling .py file, degrading to None on ImportError (e.g. under python3 -I)."""
    try:
        return _load_sibling_module(name)
    except ImportError:
        return None


try:
    import prescan_guard_adapter
except ImportError:  # pragma: no cover - isolated -I invocation loads sibling directly
    prescan_guard_adapter = _load_optional_sibling_module("prescan_guard_adapter")  # type: ignore[assignment]

if prescan_guard_adapter is not None:
    _companions = prescan_guard_adapter.get_companion_registry()
    prescan_workflow_scanner = _companions.workflow_scanner
    secrets_ip_guard = _companions.secrets_ip_guard
    rate_limit_guard = _companions.rate_limit_guard
    auth_rbac_guard = _companions.auth_rbac_guard
    audit_trail = _companions.audit_trail
    backup_recovery = _companions.backup_recovery
    contract_schemas = _companions.contract_schemas
else:  # pragma: no cover - partial/standalone copy without companion adapter module
    prescan_workflow_scanner = _load_sibling_module("prescan_workflow_scanner")  # type: ignore[assignment]
    secrets_ip_guard = _load_optional_sibling_module("secrets_ip_guard")  # type: ignore[assignment]
    rate_limit_guard = _load_optional_sibling_module("rate_limit_guard")  # type: ignore[assignment]
    auth_rbac_guard = _load_optional_sibling_module("auth_rbac_guard")  # type: ignore[assignment]
    audit_trail = _load_optional_sibling_module("audit_trail")  # type: ignore[assignment]
    backup_recovery = _load_optional_sibling_module("backup_recovery")  # type: ignore[assignment]
    contract_schemas = _load_optional_sibling_module("contract_schemas")  # type: ignore[assignment]

__version__ = "0.1.0"

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".next",
    "dist",
    "build",
    "out",
    "__pycache__",
    ".venv",
    "venv",
    "coverage",
    "Library",
    "Temp",
    "Obj",
    ".worktrees",
    ".turbo",
}

SCAN_CODE_EXTS = {
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".py",
    ".php",
    ".jsp",
    ".go",
    ".rs",
    ".sh",
    ".bash",
    ".ps1",
}

_NSA_CISA_CICD_HELP_URI = (
    "https://media.defense.gov/2023/Jun/28/2003249466/-1/-1/0/CSI_DEFENDING_CI_CD_ENVIRONMENTS.PDF"
)


def _rule(
    name: str,
    short_description: str,
    full_description: str,
    *,
    severity: str,
    security_severity: str,
    tags: list[str],
    help_uri: str = _NSA_CISA_CICD_HELP_URI,
) -> dict[str, object]:
    """Build one RULES metadata entry with deterministic key order for SARIF output."""
    return {
        "name": name,
        "shortDescription": short_description,
        "fullDescription": full_description,
        "helpUri": help_uri,
        "defaultSeverity": severity,
        "securitySeverity": security_severity,
        "tags": tags,
    }


_RULE_SPECS: tuple[tuple[str, str, str, str, str, str, tuple[str, ...], str], ...] = (
    (
        "NSA-GHA-01",
        "UnpinnedGitHubAction",
        "Third-party GitHub Action not pinned to a 40-char commit SHA.",
        "Pin external GitHub Actions in `uses:` to immutable 40-character commit SHAs per CISA/NSA Securing GitHub Actions guidance to block upstream tag hijacking.",
        "high",
        "7.8",
        ("security", "ci-cd", "supply-chain", "nsa-cisa"),
        _NSA_CISA_CICD_HELP_URI,
    ),
    (
        "NSA-GHA-02",
        "BroadOrMissingWorkflowPermissions",
        "GitHub Actions workflow lacks explicit least-privilege `permissions:`.",
        "Declare an explicit `permissions:` block (e.g. `permissions: contents: read`) and never use `permissions: write-all`.",
        "high",
        "7.5",
        ("security", "ci-cd", "least-privilege", "nsa-cisa"),
        _NSA_CISA_CICD_HELP_URI,
    ),
    (
        "NSA-GHA-03",
        "PoisonedPipelineExecution",
        "Unsafe `pull_request_target` checks out untrusted PR head code.",
        "Checking out `github.event.pull_request.head.*` inside a `pull_request_target` workflow grants untrusted fork code write/secret access.",
        "critical",
        "9.6",
        ("security", "ci-cd", "ppe", "nsa-cisa"),
        _NSA_CISA_CICD_HELP_URI,
    ),
    (
        "NSA-GHA-04",
        "WorkflowScriptInjection",
        "Untrusted `github.event.*` expression interpolated directly inside `run:`.",
        "Bind untrusted GitHub event fields via step `env:` variables rather than interpolating `${{ github.event.* }}` or `${{ github.head_ref }}` directly inside shell `run:` commands.",
        "critical",
        "9.1",
        ("security", "ci-cd", "injection", "nsa-cisa"),
        _NSA_CISA_CICD_HELP_URI,
    ),
    (
        "NSA-WS-01",
        "WebShellOrObfuscatedDropper",
        "Obfuscated dynamic execution, web-shell sink, or pipe-to-shell dropper.",
        (
            "Detects web-shell superglobal execution (`nsacyber/Mitigating-Web-Shells`), "
            "base64 eval droppers, and `curl|wget ... "
            + "| sh` remote installers."
        ),
        "critical",
        "9.4",
        ("security", "malware", "web-shell", "nsa"),
        "https://github.com/nsacyber/Mitigating-Web-Shells",
    ),
    (
        "NSA-TLS-01",
        "ObsoleteTLSOrCertVerifyBypass",
        "Obsolete SSL/TLS version or disabled TLS certificate verification.",
        (
            "Flags SSLv2/SSLv3/TLS1.0/TLS1.1 protocols and certificate verification bypass flags "
            "(`verify"
            + "=False`, `NODE_TLS_REJECT_UNAUTHORIZED="
            + "0`, `InsecureSkipVerify: "
            + "true`) "
            "per `nsacyber/Mitigating-Obsolete-TLS`."
        ),
        "high",
        "7.4",
        ("security", "tls", "cryptography", "nsa"),
        "https://github.com/nsacyber/Mitigating-Obsolete-TLS",
    ),
    (
        "NSA-SEC-01",
        "HardcodedCredentialOrPrivateKey",
        "Potential credential literal, API secret key, or PEM private key.",
        "Blocks committed AWS keys, GitHub PATs, Stripe live secret keys, and PEM private keys before push or CI merge.",
        "critical",
        "9.8",
        ("security", "secrets", "credentials", "nsa-cisa"),
        _NSA_CISA_CICD_HELP_URI,
    ),
    (
        "NSA-SEC-02",
        "SecretsAndIpDenylistViolation",
        "Proprietary term, restricted IP CIDR, denylisted pattern, or sensitive filename matched.",
        "Enforces configurable proprietary/IP term, IPv4/IPv6 CIDR, regex, and sensitive filename denylists before push or CI merge.",
        "high",
        "8.2",
        ("security", "secrets", "ip-denylist", "dlp", "nsa-cisa"),
        _NSA_CISA_CICD_HELP_URI,
    ),
    (
        "NSA-RATE-01",
        "RateLimitOrScanQuotaViolation",
        "API rate limit, abuse protection threshold, or scan resource quota exceeded.",
        "Enforces configurable sliding-window rate limits, backoff protection, and file/byte/line/finding scan resource quotas to guard CI/CD and pre-push gates against abuse and resource exhaustion.",
        "high",
        "7.5",
        ("security", "rate-limit", "abuse-protection", "dos", "nsa-cisa"),
        _NSA_CISA_CICD_HELP_URI,
    ),
    (
        "NSA-SUP-01",
        "SupplyChainLifecycleOrLockfileRisk",
        "Dangerous package install hook or missing dependency lockfile.",
        "Detects `preinstall`/`postinstall`/`install` hooks invoking network downloaders or inline shells, and flags declared dependencies without a lockfile.",
        "critical",
        "8.9",
        ("security", "supply-chain", "npm", "nsa-cisa"),
        _NSA_CISA_CICD_HELP_URI,
    ),
    (
        "NSA-RIM-01",
        "ReferenceIntegrityManifestMismatch",
        "Critical supply-chain/CI file missing or fails SHA-256 RIM attestation.",
        "Compares protected repository manifests and hooks against a signed or committed SHA-256 Reference Integrity Manifest (`nsacyber/RIM-Tool`).",
        "critical",
        "9.0",
        ("security", "integrity", "rim", "nsa"),
        "https://github.com/nsacyber/RIM-Tool",
    ),
)

RULES: dict[str, dict[str, object]] = {
    rule_id: _rule(
        name,
        short_desc,
        full_desc,
        severity=severity,
        security_severity=security_severity,
        tags=list(tags),
        help_uri=help_uri,
    )
    for rule_id, name, short_desc, full_desc, severity, security_severity, tags, help_uri in _RULE_SPECS
}

if prescan_workflow_scanner is not None:
    _SHA40_RE = prescan_workflow_scanner._SHA40_RE
    _USES_RE = prescan_workflow_scanner._USES_RE
    _TOP_ON_RE = prescan_workflow_scanner._TOP_ON_RE
    _YAML_SEQ_ITEM_RE = prescan_workflow_scanner._YAML_SEQ_ITEM_RE
    _YAML_MAP_KEY_RE = prescan_workflow_scanner._YAML_MAP_KEY_RE
    _YAML_SIMPLE_KEY_RE = prescan_workflow_scanner._YAML_SIMPLE_KEY_RE
    _RUN_LINE_RE = prescan_workflow_scanner._RUN_LINE_RE
    _YAML_BLOCK_SCALAR_RE = prescan_workflow_scanner._YAML_BLOCK_SCALAR_RE
    _PR_HEAD_REF_RE = prescan_workflow_scanner._PR_HEAD_REF_RE
    _UNTRUSTED_CTX_PATH_PATTERN = prescan_workflow_scanner._UNTRUSTED_CTX_PATH_PATTERN
    _UNTRUSTED_CTX_PATH_RE = prescan_workflow_scanner._UNTRUSTED_CTX_PATH_RE
    _UNTRUSTED_CTX_RE = prescan_workflow_scanner._UNTRUSTED_CTX_RE
    _GHA04_INLINE_MESSAGE = prescan_workflow_scanner._GHA04_INLINE_MESSAGE
    _GHA04_BLOCK_MESSAGE = prescan_workflow_scanner._GHA04_BLOCK_MESSAGE
    _iter_yaml_chars = prescan_workflow_scanner._iter_yaml_chars
    _strip_yaml_comment = prescan_workflow_scanner._strip_yaml_comment
    _unquote_yaml_scalar = prescan_workflow_scanner._unquote_yaml_scalar
    _flow_depth_delta = prescan_workflow_scanner._flow_depth_delta
    _collect_yaml_flow = prescan_workflow_scanner._collect_yaml_flow
    _split_yaml_flow_key = prescan_workflow_scanner._split_yaml_flow_key
    _split_yaml_flow_entries = prescan_workflow_scanner._split_yaml_flow_entries
    _flow_contains_pr_target = prescan_workflow_scanner._flow_contains_pr_target
    _is_yaml_doc_marker = prescan_workflow_scanner._is_yaml_doc_marker
    _match_inline_on_trigger = prescan_workflow_scanner._match_inline_on_trigger
    _match_on_block_entry = prescan_workflow_scanner._match_on_block_entry
    _scan_on_block = prescan_workflow_scanner._scan_on_block
    _find_pull_request_target_line = prescan_workflow_scanner._find_pull_request_target_line
    _scan_run_line_for_untrusted_expr = prescan_workflow_scanner._scan_run_line_for_untrusted_expr
    _workflow_permission_findings = prescan_workflow_scanner._workflow_permission_findings
    _unpinned_action_finding = prescan_workflow_scanner._unpinned_action_finding
    _WorkflowLineScanner = prescan_workflow_scanner._WorkflowLineScanner
    _scan_workflow_file = prescan_workflow_scanner.scan_workflow_text
_SECRET_RE = re.compile(
    r"(?:\bAKIA[0-9A-Z]{16}\b|\bghp_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"
    r"|\bsk_live_[A-Za-z0-9]{16,}\b|-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED |DSA )?PRIVATE KEY-----)"
)
_WEBSHELL_RE = re.compile(
    r"(?:\beval\s*\(\s*(?:atob|base64_decode|str_rot13|gzinflate|gzuncompress)\s*\("
    r"|\beval\s*\(\s*Buffer\.from\([^)]*['\"]base64['\"]\)"
    r"|Runtime\.getRuntime\(\)\.exec\(\s*request\.getParameter"
    r"|\b(?:eval|system|passthru|shell_exec)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\b"
    r"|\b(?:execSync|exec)\s*\(\s*(?:req\.(?:query|body|params)|`[^`]*\$\{req\.(?:query|body|params))"
    r"|(?:curl|wget)\s+[^\n|]*\|\s*(?:ba)?sh\b)",
    re.I,
)
_OBSOLETE_TLS_RE = re.compile(
    r"(?:NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0['\"]?"
    r"|rejectUnauthorized\s*:\s*false\b"
    r"|InsecureSkipVerify\s*:\s*true\b"
    r"|\bverify\s*=\s*False\b"
    r"|PROTOCOL_SSLv[23]|PROTOCOL_" + r"TLSv1(?:_1)?\b"
    r"|MinVersion\s*:\s*tls\.Version(?:SSL30|TLS10|TLS11)\b)",
    re.I,
)
_GIT_OID_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_GIT_LOCATION_VARS = frozenset({"GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE"})


def _norm_rel(path: Path, repo: Path) -> str:
    return str(path.relative_to(repo)).replace("\\", "/")


def _is_test_fixture(rel: str) -> bool:
    low = rel.lower()
    if low.startswith(("tests/", "test/")):
        return True
    return any(
        tok in low
        for tok in ("__tests__", "/tests/", "/test/", ".test.", ".spec.", "fixtures/", "examples/", "/runs/", "/probes/")
    )


_SELF_FILE = Path(__file__).resolve()


def _is_self_scanner(path: Path, repo: Path) -> bool:
    """Skip only this scanner when it is scanned from the repository root."""
    try:
        resolved_path = path.resolve()
        resolved_repo = repo.resolve()
        return resolved_path == _SELF_FILE and resolved_path.parent == resolved_repo
    except OSError:
        return False


def _git_env() -> dict[str, str]:
    """Return the environment without the variables that Git hooks set, which override `git -C <repo>`."""
    return {key: value for key, value in os.environ.items() if key.upper() not in _GIT_LOCATION_VARS}


def _resolve_git_base_commit(repo: Path, base_ref: str) -> str:
    """Validate and resolve a Git base ref to an immutable commit OID without option injection."""
    if not isinstance(base_ref, str) or not base_ref or base_ref != base_ref.strip():
        raise ValueError(f"Invalid git base ref {base_ref!r}.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in base_ref):
        raise ValueError(f"Invalid git base ref {base_ref!r}.")
    if base_ref.startswith(("-", "^")):
        raise ValueError(f"Invalid git base ref {base_ref!r}: leading '-' or '^' is not allowed.")

    res = subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "rev-parse",
            "--verify",
            "--quiet",
            "--end-of-options",
            f"{base_ref}^{{commit}}",
        ],
        capture_output=True,
        text=True,
        env=_git_env(),
    )
    oid = res.stdout.strip()
    if res.returncode != 0 or not _GIT_OID_RE.fullmatch(oid):
        raise ValueError(f"Unable to resolve git base ref {base_ref!r} to a commit.")
    return oid


def _git_records(repo: Path, *args: str) -> list[str] | None:
    """Run a Git command and return its NUL-delimited output records, or None if Git fails."""
    res = subprocess.run(
        ["git", "-C", str(repo), "-c", "core.quotepath=false", *args], capture_output=True, env=_git_env()
    )
    if res.returncode != 0:
        return None
    return [os.fsdecode(raw) for raw in res.stdout.split(b"\0") if raw]


def _path_key(path: str) -> str:
    """Return a comparison key, because Git and the disk can differ in Unicode form or letter case."""
    return unicodedata.normalize("NFC", path.replace("\\", "/")).casefold().rstrip("/")


def _is_changed(rel: str, changed: set[str]) -> bool:
    """Match a file or any parent directory; Git lists submodules and nested repos only as directories."""
    path = _path_key(rel)
    while path:
        if path in changed:
            return True
        path = path.rpartition("/")[0]
    return False


def _changed_files_from_git(repo: Path, base_ref: str) -> set[str]:
    """Return `_path_key` values, relative to `repo`, for files changed since `base_ref` or not yet committed."""
    base_oid = _resolve_git_base_commit(repo, base_ref)
    for rev_expr in (f"{base_oid}...HEAD", f"{base_oid}..HEAD", base_oid):
        committed = _git_records(
            repo,
            "diff",
            "--name-only",
            "-z",
            "--relative",
            "--diff-filter=ACMRTUXB",
            "--ignore-submodules=none",
            "--no-ext-diff",
            "--no-textconv",
            "--end-of-options",
            rev_expr,
            "--",
        )
        if committed is not None:
            break
    else:
        raise ValueError(f"Unable to compute git diff against base ref {base_ref!r}.")

    # `git status` paths are relative to the Git root, so strip the prefix when `repo` is a subdirectory.
    prefix = _git_records(repo, "rev-parse", "--show-prefix")
    status = _git_records(
        repo, "status", "--porcelain", "-z", "-uall", "--no-renames", "--ignore-submodules=none", "--", "."
    )
    if prefix is None or status is None:
        raise ValueError(f"Unable to read git working-tree status for {str(repo)!r}.")
    root = unicodedata.normalize("NFC", "".join(prefix).removesuffix("\n"))
    uncommitted = [unicodedata.normalize("NFC", entry[3:]).removeprefix(root) for entry in status]
    return {_path_key(path) for path in committed + uncommitted}


def _finding(rule_id: str, severity: str, file: str, line: int, message: str) -> dict:
    """Build one report finding. The key order is part of the JSON, SARIF and text output."""
    return {"ruleId": rule_id, "severity": severity, "file": file, "line": line, "message": message}


def _safe_file_size(fp: Path) -> int:
    try:
        return max(0, fp.stat().st_size)
    except OSError:
        return 0


def _quota_match_finding(match: rate_limit_guard.QuotaMatch) -> dict:
    return _finding(match.rule_id, match.severity, match.file, match.line, match.message)


def _allow_file_under_quota(
    quota_tracker: rate_limit_guard.ScanQuotaTracker | None,
    fp: Path,
    rel: str,
    findings: list[dict],
) -> bool:
    """Enforce per-file and total-byte scan quotas, appending any NSA-RATE-01 match."""
    if quota_tracker is None:
        return True
    allow_read, quota_match = quota_tracker.check_file(rel, _safe_file_size(fp))
    if quota_match is not None:
        findings.append(_quota_match_finding(quota_match))
    return allow_read


def scan_github_workflows(
    repo: Path,
    only_files: set[str] | None = None,
    quota_tracker: rate_limit_guard.ScanQuotaTracker | None = None,
) -> list[dict]:
    findings: list[dict] = []
    wf_dir = repo / ".github" / "workflows"
    if not wf_dir.is_dir():
        return findings

    workflow_files = sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml")))
    if workflow_files and prescan_workflow_scanner is None:
        raise ValueError("prescan_workflow_scanner module is required to scan GitHub Actions workflows")

    for yml in workflow_files:
        rel = _norm_rel(yml, repo)
        if only_files is not None and not _is_changed(rel, only_files):
            continue
        if not _allow_file_under_quota(quota_tracker, yml, rel, findings):
            continue
        content = yml.read_text(encoding="utf-8", errors="ignore")
        if prescan_guard_adapter is not None:
            findings.extend(
                prescan_guard_adapter.scan_workflow_text(
                    rel, content, scanner_mod=prescan_workflow_scanner, use_default=False
                )
            )
        else:
            findings.extend(prescan_workflow_scanner.scan_workflow_text(rel, content))

    return findings


_LIFECYCLE_HOOKS = ("preinstall", "postinstall", "install", "prepublish", "preprepare", "prepare", "postprepare")
_LIFECYCLE_DOWNLOAD_OR_SHELL_RE = re.compile(r"(?:curl|wget|powershell|iwr|bash\s+-c|sh\s+-c|node\s+-e)", re.I)
_LOCKFILE_NAMES = ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb", "bun.lock")


def _iter_scan_files(repo: Path, only_files: set[str] | None) -> Iterator[tuple[Path, str]]:
    """Yield `(path, repo-relative path)` in sorted walk order, skipping SKIP_DIRS, dot folders and unchanged files."""
    for root, dirs, files in os.walk(repo):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith("."))
        for fn in sorted(files):
            fp = Path(root) / fn
            rel = _norm_rel(fp, repo)
            if only_files is not None and not _is_changed(rel, only_files):
                continue
            yield fp, rel


def _load_package_json(fp: Path, rel: str) -> tuple[dict, list[dict]]:
    """Parse package.json; an unreadable, invalid or non-object file gives `{}` and a critical NSA-SUP-01 finding."""
    findings: list[dict] = []
    try:
        pkg = json.loads(fp.read_text(encoding="utf-8-sig", errors="replace"))
    except (OSError, ValueError, RecursionError) as exc:
        findings.append(
            _finding(
                "NSA-SUP-01",
                "critical",
                rel,
                1,
                f"Failed to parse package.json ({type(exc).__name__}); lifecycle scripts unverified.",
            )
        )
        pkg = {}
    if not isinstance(pkg, dict):
        findings.append(
            _finding(
                "NSA-SUP-01", "critical", rel, 1, "Malformed package.json: top-level JSON value must be an object."
            )
        )
        pkg = {}
    return pkg, findings


def _lifecycle_script_findings(rel: str, pkg: dict) -> list[dict]:
    """NSA-SUP-01: an install-time lifecycle script runs a downloader or an inline shell."""
    scripts = pkg.get("scripts")
    if not isinstance(scripts, dict):
        return []
    findings: list[dict] = []
    for hook in _LIFECYCLE_HOOKS:
        cmd = str(scripts.get(hook) or "")
        if cmd and _LIFECYCLE_DOWNLOAD_OR_SHELL_RE.search(cmd):
            findings.append(
                _finding(
                    "NSA-SUP-01",
                    "critical",
                    rel,
                    1,
                    f"Suspicious lifecycle script `{hook}` runs external shell/download command.",
                )
            )
    return findings


def _missing_lockfile_finding(fp: Path, rel: str, pkg: dict, mode: str) -> dict | None:
    """NSA-SUP-01 (medium, `pr` and `full` modes): dependencies are declared with no lockfile beside package.json."""
    has_lock = any((fp.parent / lf).is_file() for lf in _LOCKFILE_NAMES)
    if (pkg.get("dependencies") or pkg.get("devDependencies")) and not has_lock and mode in ("pr", "full"):
        return _finding("NSA-SUP-01", "medium", rel, 1, "package.json declares dependencies without a companion lockfile.")
    return None


def _package_json_findings(fp: Path, rel: str, mode: str) -> list[dict]:
    pkg, findings = _load_package_json(fp, rel)
    findings.extend(_lifecycle_script_findings(rel, pkg))
    lockfile_finding = _missing_lockfile_finding(fp, rel, pkg, mode)
    if lockfile_finding is not None:
        findings.append(lockfile_finding)
    return findings


def _is_secret_line(line: str) -> bool:
    """Return True when a source line matches a hardcoded secret pattern (excluding placeholders)."""
    if secrets_ip_guard is not None:
        return secrets_ip_guard.match_secret_line(line) is not None
    return bool(_SECRET_RE.search(line) and "EXAMPLE" not in line and "REDACTED" not in line)


def _source_line_findings(
    rel: str,
    text: str,
    denylist: secrets_ip_guard.DenylistConfig | None = None,
    quota_tracker: rate_limit_guard.ScanQuotaTracker | None = None,
) -> list[dict]:
    """NSA-SEC-01, NSA-WS-01, NSA-TLS-01, and optional NSA-SEC-02/NSA-RATE-01 checked per line."""
    findings: list[dict] = []
    for idx, line in enumerate(text.splitlines(), 1):
        if quota_tracker is not None:
            line_match = quota_tracker.check_line_length(rel, idx, line)
            if line_match is not None:
                findings.append(_quota_match_finding(line_match))
                continue
        if _is_secret_line(line):
            findings.append(
                _finding("NSA-SEC-01", "critical", rel, idx, "Potential credential literal or PEM private key detected.")
            )
        if _WEBSHELL_RE.search(line):
            findings.append(
                _finding(
                    "NSA-WS-01",
                    "critical",
                    rel,
                    idx,
                    "Potential obfuscated dropper or web-shell execution pattern (NSA-WS-01).",
                )
            )
        if _OBSOLETE_TLS_RE.search(line):
            findings.append(
                _finding(
                    "NSA-TLS-01",
                    "high",
                    rel,
                    idx,
                    "Obsolete TLS version or disabled certificate verification detected (NSA-TLS-01).",
                )
            )
        if denylist is not None and not denylist.is_empty:
            for match in secrets_ip_guard.scan_denylist_line(line, idx, denylist):
                findings.append(_finding(match.rule_id, match.severity, rel, match.line, match.message))
    return findings


def _is_config_source_file(fp: Path, config: object | None) -> bool:
    source_path = getattr(config, "source_path", "") if config is not None else ""
    if not isinstance(source_path, (str, Path)):
        return False
    source_text = str(source_path)
    if not source_text.strip() or "\x00" in source_text:
        return False
    try:
        return fp.resolve() == Path(source_path).resolve()
    except (OSError, ValueError):
        return False


def _is_denylist_config_file(fp: Path, denylist: secrets_ip_guard.DenylistConfig | None) -> bool:
    return _is_config_source_file(fp, denylist)


def _is_quota_config_file(fp: Path, quota_config: rate_limit_guard.ScanQuotaConfig | None) -> bool:
    return _is_config_source_file(fp, quota_config)


def _source_file_findings(
    fp: Path,
    rel: str,
    repo: Path,
    denylist: secrets_ip_guard.DenylistConfig | None = None,
    quota_tracker: rate_limit_guard.ScanQuotaTracker | None = None,
) -> list[dict]:
    """Scan one file for denylisted filenames and SCAN_CODE_EXTS line rules."""
    quota_cfg = quota_tracker.config if quota_tracker is not None else None
    if (
        _is_test_fixture(rel)
        or _is_self_scanner(fp, repo)
        or _is_denylist_config_file(fp, denylist)
        or _is_quota_config_file(fp, quota_cfg)
    ):
        return []
    findings: list[dict] = []
    if denylist is not None and not denylist.is_empty:
        fn_match = secrets_ip_guard.check_blocked_filename(rel, denylist)
        if fn_match is not None:
            findings.append(_finding(fn_match.rule_id, fn_match.severity, rel, fn_match.line, fn_match.message))
    if fp.suffix.lower() not in SCAN_CODE_EXTS:
        return findings
    if not _allow_file_under_quota(quota_tracker, fp, rel, findings):
        return findings
    try:
        text = fp.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return findings
    findings.extend(_source_line_findings(rel, text, denylist=denylist, quota_tracker=quota_tracker))
    return findings


def scan_code_and_supply_chain(
    repo: Path,
    *,
    mode: str = "full",
    only_files: set[str] | None = None,
    denylist: secrets_ip_guard.DenylistConfig | None = None,
    quota_tracker: rate_limit_guard.ScanQuotaTracker | None = None,
) -> list[dict]:
    findings: list[dict] = []
    for fp, rel in _iter_scan_files(repo, only_files):
        if fp.name == "package.json":
            if not _allow_file_under_quota(quota_tracker, fp, rel, findings):
                continue
            findings.extend(_package_json_findings(fp, rel, mode))
        else:
            findings.extend(_source_file_findings(fp, rel, repo, denylist=denylist, quota_tracker=quota_tracker))
    return findings


def _rim_targets(repo: Path) -> list[Path]:
    targets: list[Path] = []
    for pat in (
        ".github/workflows/*.yml",
        ".github/workflows/*.yaml",
        "action.yml",
        "prescan_guard.py",
        "install_prescan_guard.py",
        "scripts/nsa_cicd_prescan.py",
        ".githooks/pre-push",
        "package-lock.json",
        "pyproject.toml",
    ):
        targets.extend(sorted(repo.glob(pat)))
    seen: set[Path] = set()
    unique: list[Path] = []
    for p in targets:
        rp = p.resolve()
        if p.is_file() and rp not in seen:
            seen.add(rp)
            unique.append(p)
    return unique


def _resolve_safe_rim_path(repo_root: Path, rel: object) -> Path | None:
    if not isinstance(rel, str) or not rel or "\x00" in rel or "\\" in rel:
        return None
    posix = PurePosixPath(rel)
    if posix.is_absolute() or PureWindowsPath(rel).is_absolute():
        return None
    if not posix.parts or any(part in ("..", "") for part in posix.parts) or posix.as_posix() != rel:
        return None
    if posix.parts[0].endswith(":") or (len(rel) >= 2 and rel[1] == ":"):
        return None
    try:
        base_root = repo_root.resolve()
        candidate = base_root.joinpath(*posix.parts)
        resolved = candidate.resolve(strict=False)
    except (OSError, ValueError):
        return None
    if not resolved.is_relative_to(base_root) or resolved == base_root:
        return None
    return resolved


def _rim_finding(file_ref: str, message: str) -> dict:
    return _finding("NSA-RIM-01", "critical", file_ref, 1, message)


def _check_relative_output_path(out_path: Path, *, label: str) -> Path:
    """Reject symlinks, symlinked ancestors, and directories for a relative output path."""
    cur = Path.cwd().resolve()
    for part in out_path.parts:
        if part in ("", "."):
            continue
        if part == "..":
            cur = cur.parent
            continue
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"Refusing to write {label} through symlink path: {out_path}")
    if cur.is_symlink():
        raise ValueError(f"Refusing to write {label} to symlink path: {out_path}")
    if cur.is_dir() or cur.resolve().is_dir():
        raise ValueError(f"Refusing to write {label} to directory path: {out_path}")
    return cur


def generate_rim(repo: Path, out_path: Path) -> dict:
    entries: dict[str, str] = {}
    for fp in _rim_targets(repo):
        rel = _norm_rel(fp, repo)
        entries[rel] = hashlib.sha256(fp.read_bytes()).hexdigest()
    if not entries:
        raise ValueError("No protected RIM target files found to baseline.")
    if out_path.is_absolute():
        out_path = _resolve_safe_output_path(repo, str(out_path), label="RIM manifest")
    else:
        out_path = _check_relative_output_path(out_path, label="RIM manifest")
    manifest = {"schemaVersion": "1.0", "algorithm": "sha256", "files": entries}
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return manifest


def _load_rim_manifest(rim_path: Path) -> tuple[dict | None, dict | None]:
    """Load and validate the RIM manifest header; return `(expected_files, error_finding)`."""
    if not rim_path.is_file():
        return None, _rim_finding(rim_path.name, "Requested RIM manifest file does not exist.")
    try:
        data = json.loads(rim_path.read_text(encoding="utf-8-sig"))
    except Exception:
        return None, _rim_finding(rim_path.name, "RIM manifest is invalid JSON.")
    expected = data.get("files") if isinstance(data, dict) else None
    if not isinstance(expected, dict):
        return None, _rim_finding(rim_path.name, "Malformed RIM manifest (`files` mapping missing).")
    algorithm = data.get("algorithm")
    if algorithm != "sha256":
        return None, _rim_finding(
            rim_path.name,
            f"Unsupported or missing RIM manifest algorithm (expected 'sha256', got {algorithm!r}).",
        )
    return expected, None


def _verify_rim_entry(repo_root: Path, rel: object, exp_sha: object) -> tuple[dict | None, int]:
    """Verify one RIM manifest entry; return `(finding_or_none, checked_increment)`."""
    fp = _resolve_safe_rim_path(repo_root, rel)
    if fp is None:
        return _rim_finding(str(rel), "Invalid protected file path in RIM manifest."), 0
    if not isinstance(exp_sha, str) or not _SHA256_RE.fullmatch(exp_sha):
        return _rim_finding(rel, "Invalid SHA-256 digest in RIM manifest."), 0
    if not fp.is_file():
        return _rim_finding(rel, "Protected file recorded in RIM is missing."), 0
    actual = hashlib.sha256(fp.read_bytes()).hexdigest()
    if actual != exp_sha.lower():
        return (
            _rim_finding(
                rel,
                f"SHA-256 mismatch against RIM baseline ({actual[:12]} != {exp_sha.lower()[:12]}).",
            ),
            1,
        )
    return None, 1


def _verify_rim_with_count(repo: Path, rim_path: Path) -> tuple[list[dict], int]:
    expected, load_err = _load_rim_manifest(rim_path)
    if load_err is not None or expected is None:
        return ([load_err] if load_err is not None else []), 0

    findings: list[dict] = []
    if not expected:
        findings.append(_rim_finding(rim_path.name, "RIM manifest `files` mapping is empty (0 protected files)."))

    repo_root = repo.resolve()
    target_paths = {_norm_rel(fp, repo) for fp in _rim_targets(repo)}
    for missing in sorted(target_paths - set(expected)):
        findings.append(_rim_finding(missing, "Protected file is missing from RIM manifest."))

    checked_count = 0
    for rel, exp_sha in sorted(expected.items()):
        entry_finding, checked = _verify_rim_entry(repo_root, rel, exp_sha)
        checked_count += checked
        if entry_finding is not None:
            findings.append(entry_finding)
    if checked_count == 0 and not findings:
        findings.append(_rim_finding(rim_path.name, "RIM verification checked 0 protected files."))
    return findings, checked_count


def verify_rim(repo: Path, rim_path: Path) -> list[dict]:
    findings, _checked = _verify_rim_with_count(repo, rim_path)
    return findings


_SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
_SARIF_INFO_URI = "https://github.com/DeployStarshipMatt/cicd-prescan-guard"
_SARIF_SEVERITY_TO_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def _sarif_rule(rule_id: str, meta: dict[str, object]) -> dict:
    return {
        "id": rule_id,
        "name": meta["name"],
        "shortDescription": {"text": meta["shortDescription"]},
        "fullDescription": {"text": meta["fullDescription"]},
        "helpUri": meta["helpUri"],
        "properties": {"tags": meta["tags"], "security-severity": meta["securitySeverity"]},
    }


def _coerce_sarif_line(raw: object) -> int:
    """Coerce a finding line number to a positive 1-based integer (rejecting bools, non-ASCII digits, and non-numeric text)."""
    if isinstance(raw, bool) or raw is None:
        return 1
    if isinstance(raw, int):
        return max(1, raw)
    if isinstance(raw, str):
        text = raw.strip()
        if not text or not text.isascii():
            return 1
        digits = text[1:] if text[0] in ("+", "-") else text
        if not digits or not digits.isdigit():
            return 1
        try:
            return max(1, int(text))
        except ValueError:
            return 1
    return 1


def _sarif_result(finding: dict) -> dict:
    line_no = _coerce_sarif_line(finding.get("line", 1))
    raw_sev = finding.get("severity", "medium")
    level = _SARIF_SEVERITY_TO_LEVEL.get(raw_sev, "warning") if isinstance(raw_sev, str) else "warning"
    raw_rule_id = finding.get("ruleId")
    raw_message = finding.get("message")
    raw_file = finding.get("file")
    return {
        "ruleId": raw_rule_id if isinstance(raw_rule_id, str) else "",
        "level": level,
        "message": {"text": raw_message if isinstance(raw_message, str) else ""},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": raw_file if isinstance(raw_file, str) else "",
                        "uriBaseId": "%SRCROOT%",
                    },
                    "region": {"startLine": line_no},
                }
            }
        ],
    }


def validate_report_contract(report: object) -> list[str]:
    """Validate a prescan report against contract_schemas when available, else perform basic shape checks."""
    if prescan_guard_adapter is not None:
        adapted = prescan_guard_adapter.validate_report_payload(
            report, schema_mod=contract_schemas, use_default=False
        )
        if adapted is not None:
            return adapted
    elif contract_schemas is not None:
        return contract_schemas.validate_prescan_report(report)
    if not isinstance(report, dict):
        return ["Report must be a JSON object"]
    errors: list[str] = []
    findings = report.get("findings")
    if not isinstance(findings, list):
        errors.append("findings must be a list")
    if report.get("status") not in ("PASS", "WARN", "FAIL"):
        errors.append("status must be one of ['FAIL', 'PASS', 'WARN']")
    finding_count = report.get("findingCount")
    if finding_count is not None and (
        isinstance(finding_count, bool)
        or not isinstance(finding_count, int)
        or (isinstance(findings, list) and finding_count != len(findings))
    ):
        errors.append("findingCount must match len(findings)")
    return errors


def validate_sarif_contract(payload: object) -> list[str]:
    """Validate a SARIF v2.1.0 payload against contract_schemas when available, else perform basic shape checks."""
    if prescan_guard_adapter is not None:
        adapted = prescan_guard_adapter.validate_sarif_payload(
            payload, schema_mod=contract_schemas, use_default=False
        )
        if adapted is not None:
            return adapted
    elif contract_schemas is not None:
        return contract_schemas.validate_sarif_report(payload)
    if not isinstance(payload, dict):
        return ["SARIF payload must be a JSON object"]
    errors: list[str] = []
    if payload.get("version") != "2.1.0":
        errors.append("SARIF version must be '2.1.0'")
    runs = payload.get("runs")
    if not isinstance(runs, list) or not runs:
        errors.append("SARIF runs must be a non-empty list")
        return errors
    for idx, run in enumerate(runs):
        if not isinstance(run, dict):
            errors.append(f"runs[{idx}] must be an object")
            continue
        tool = run.get("tool")
        driver = tool.get("driver") if isinstance(tool, dict) else None
        name = driver.get("name") if isinstance(driver, dict) else None
        if not isinstance(name, str) or not name.strip():
            errors.append(f"runs[{idx}].tool.driver.name must be a non-empty string")
        if not isinstance(run.get("results"), list):
            errors.append(f"runs[{idx}].results must be a list")
    return errors


class SarifExportAdapter:
    """Typed adapter seam for rendering, validating, and writing OASIS SARIF v2.1.0 reports."""

    def __init__(
        self,
        *,
        schema_uri: str = _SARIF_SCHEMA_URI,
        info_uri: str = _SARIF_INFO_URI,
        tool_name: str = "cicd-prescan-guard",
        tool_version: str | None = None,
    ) -> None:
        self.schema_uri = schema_uri
        self.info_uri = info_uri
        self.tool_name = tool_name
        self.tool_version = tool_version

    def render(self, report: dict) -> dict:
        """Convert a prescan report into an OASIS SARIF v2.1.0 dictionary."""
        findings = report.get("findings", []) if isinstance(report, dict) else []
        if not isinstance(findings, list):
            findings = []
        version = self.tool_version if self.tool_version is not None else __version__
        return {
            "$schema": self.schema_uri,
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": self.tool_name,
                            "version": version,
                            "informationUri": self.info_uri,
                            "rules": [_sarif_rule(rule_id, meta) for rule_id, meta in RULES.items()],
                        }
                    },
                    "results": [_sarif_result(f) for f in findings if isinstance(f, dict)],
                }
            ],
        }

    def validate(self, payload: object) -> list[str]:
        """Validate a rendered SARIF payload against the SARIF v2.1.0 contract."""
        return validate_sarif_contract(payload)

    def write(self, repo: Path, value: str, report: dict) -> Path:
        """Render, validate, and write a SARIF v2.1.0 report to disk."""
        sarif_out = _resolve_safe_output_path(repo, value, label="SARIF output")
        sarif_payload = self.render(report)
        errors = self.validate(sarif_payload)
        if errors:
            raise ValueError(f"Generated SARIF payload failed contract validation: {'; '.join(errors)}")
        sarif_out.parent.mkdir(parents=True, exist_ok=True)
        sarif_out.write_text(json.dumps(sarif_payload, indent=2) + "\n", encoding="utf-8", newline="\n")
        return sarif_out


_DEFAULT_SARIF_ADAPTER = SarifExportAdapter()


def to_sarif(report: dict) -> dict:
    """Convert a prescan report into OASIS SARIF v2.1.0 for GitHub Code Scanning."""
    return _DEFAULT_SARIF_ADAPTER.render(report)


def _load_denylist(denylist_path: Path | None) -> object | None:
    """Load the denylist when a path is given; the secrets/IP guard module must be importable."""
    if denylist_path is None:
        return None
    if prescan_guard_adapter is not None:
        return prescan_guard_adapter.load_denylist_config(
            denylist_path, secrets_mod=secrets_ip_guard, use_default=False
        )
    if secrets_ip_guard is None:
        raise ValueError("secrets_ip_guard module is required to load a denylist file")
    return secrets_ip_guard.load_denylist(denylist_path)


def _load_quota_tracker(
    repo: Path, quota_config_path: Path | None
) -> tuple[rate_limit_guard.ScanQuotaTracker | None, str]:
    """Return the scan-quota tracker (None for no or empty config) and the file name quota findings report.

    Findings name the config relative to the repository when it lives inside it, else by file name only.
    """
    if quota_config_path is None:
        return None, DEFAULT_QUOTA_FILE
    if prescan_guard_adapter is not None:
        tracker, quota_config = prescan_guard_adapter.load_quota_tracker(
            quota_config_path, rate_mod=rate_limit_guard, use_default=False
        )
    else:
        if rate_limit_guard is None:
            raise ValueError("rate_limit_guard module is required to load a quota config file")
        quota_config = rate_limit_guard.load_quota_config(quota_config_path)
        tracker = rate_limit_guard.ScanQuotaTracker(quota_config)
    if quota_config.is_empty:
        return None, DEFAULT_QUOTA_FILE
    resolved_cfg = quota_config_path.resolve()
    resolved_repo = repo.resolve()
    if resolved_cfg.is_relative_to(resolved_repo):
        report_file = _norm_rel(resolved_cfg, resolved_repo)
    else:
        report_file = resolved_cfg.name
    return tracker, report_file


def _rate_limit_finding(
    repo: Path, rate_limiter: rate_limit_guard.SlidingWindowRateLimiter | None, report_file: str
) -> dict | None:
    """The NSA-RATE-01 finding when this invocation is over the rate limit, else None."""
    if rate_limiter is None:
        return None
    if prescan_guard_adapter is not None:
        _, rate_match = prescan_guard_adapter.check_invocation_rate_limit(
            str(repo.resolve()), rate_limiter, rate_mod=rate_limit_guard, use_default=False
        )
    else:
        if rate_limit_guard is None:
            raise ValueError("rate_limit_guard module is required to enforce a rate limiter")
        _, rate_match = rate_limit_guard.check_invocation_rate(str(repo.resolve()), rate_limiter)
    if rate_match is None:
        return None
    return _finding(rate_match.rule_id, rate_match.severity, report_file, rate_match.line, rate_match.message)


def _scan_findings(
    repo: Path,
    *,
    mode: str,
    only_files: set[str] | None,
    denylist: object | None,
    quota_tracker: rate_limit_guard.ScanQuotaTracker | None,
    quota_report_file: str,
    rim_path: Path | None,
) -> tuple[list[dict], int | None]:
    """Workflow, code and supply-chain findings, then RIM findings, capped by the quota; plus the RIM file count."""
    findings = scan_github_workflows(repo, only_files=only_files, quota_tracker=quota_tracker) + (
        scan_code_and_supply_chain(
            repo, mode=mode, only_files=only_files, denylist=denylist, quota_tracker=quota_tracker
        )
    )
    rim_checked_count: int | None = None
    if rim_path is not None:
        rim_findings, rim_checked_count = _verify_rim_with_count(repo, rim_path)
        findings.extend(rim_findings)
    if quota_tracker is not None:
        findings = quota_tracker.apply_findings_cap(findings, report_file=quota_report_file)
    return findings, rim_checked_count


def _severity_counts(findings: list[dict]) -> dict[str, int]:
    """Findings per severity; a finding without one counts as medium."""
    by_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        sev = f.get("severity", "medium")
        by_sev[sev] = by_sev.get(sev, 0) + 1
    return by_sev


def _report_status(by_sev: dict[str, int]) -> str:
    """FAIL on any critical or high finding, WARN on medium, else PASS."""
    if by_sev["critical"] > 0 or by_sev["high"] > 0:
        return "FAIL"
    return "WARN" if by_sev["medium"] > 0 else "PASS"


def run_prescan(
    repo: Path,
    *,
    mode: str = "full",
    rim_path: Path | None = None,
    git_diff_base: str = "",
    denylist_path: Path | None = None,
    quota_config_path: Path | None = None,
    rate_limiter: rate_limit_guard.SlidingWindowRateLimiter | None = None,
) -> dict:
    only_files: set[str] | None = None
    if git_diff_base:
        only_files = _changed_files_from_git(repo, git_diff_base)

    denylist = _load_denylist(denylist_path)
    quota_tracker, quota_report_file = _load_quota_tracker(repo, quota_config_path)

    rim_checked_count: int | None = None
    rate_finding = _rate_limit_finding(repo, rate_limiter, quota_report_file)
    if rate_finding is not None:
        findings = [rate_finding]
    else:
        findings, rim_checked_count = _scan_findings(
            repo,
            mode=mode,
            only_files=only_files,
            denylist=denylist,
            quota_tracker=quota_tracker,
            quota_report_file=quota_report_file,
            rim_path=rim_path,
        )

    by_sev = _severity_counts(findings)
    return {
        "schemaVersion": "1.0",
        "toolVersion": __version__,
        "mode": mode,
        "gitDiffBase": git_diff_base or None,
        "scannedFileFilterCount": len(only_files) if only_files is not None else None,
        "rimCheckedCount": rim_checked_count,
        "status": _report_status(by_sev),
        "findingCount": len(findings),
        "severityCounts": by_sev,
        "findings": findings,
    }

DEFAULT_RIM_MANIFEST = ".rim-manifest.json"
DEFAULT_DENYLIST_FILE = ".prescan-denylist.json"
DEFAULT_QUOTA_FILE = ".prescan-quotas.json"


def _add_file_or_skip(
    ap: argparse.ArgumentParser, flag: str, skip_flag: str, *, file_help: str, skip_help: str
) -> None:
    """Add a `flag FILE` option and its `skip_flag` switch as a mutually exclusive pair."""
    group = ap.add_mutually_exclusive_group()
    group.add_argument(flag, default=None, help=file_help)
    group.add_argument(skip_flag, action="store_true", help=skip_help)


def _add_scan_output_args(ap: argparse.ArgumentParser) -> None:
    """Repository, mode, exit-code, output-format and Git-diff options."""
    ap.add_argument("--repo", default=".", help="Repository root path (default: .)")
    ap.add_argument("--mode", choices=("pre-push", "pr", "full"), default="full")
    ap.add_argument("--strict", action="store_true", help="Exit non-zero on critical or high findings")
    ap.add_argument("--fail-on-warn", action="store_true", help="Also exit non-zero on medium warnings")
    ap.add_argument("--json", action="store_true", help="Emit JSON output")
    ap.add_argument("--sarif", default="", help="Write SARIF v2.1.0 report to file path")
    ap.add_argument("--git-diff", default="", help="Only scan files changed relative to Git base ref (e.g. origin/main)")


def _add_policy_file_args(ap: argparse.ArgumentParser) -> None:
    """RIM, denylist, quota and RBAC policy files, each with a switch to skip its default file."""
    ap.add_argument(
        "--generate-rim",
        default=None,
        help=f"Write SHA-256 Reference Integrity Manifest JSON and exit (write {DEFAULT_RIM_MANIFEST} to have every scan check it)",
    )
    _add_file_or_skip(
        ap,
        "--verify-rim",
        "--no-verify-rim",
        file_help=f"Verify this SHA-256 Reference Integrity Manifest JSON (default: {DEFAULT_RIM_MANIFEST} in --repo when it exists)",
        skip_help=f"Skip the automatic check of {DEFAULT_RIM_MANIFEST}",
    )
    _add_file_or_skip(
        ap,
        "--denylist",
        "--no-denylist",
        file_help=f"Enforce this Secrets & IP Denylist JSON file (default: {DEFAULT_DENYLIST_FILE} in --repo when it exists)",
        skip_help=f"Skip the automatic check of {DEFAULT_DENYLIST_FILE}",
    )
    _add_file_or_skip(
        ap,
        "--rate-limit-config",
        "--no-rate-limit-config",
        file_help=f"Enforce this rate-limit and scan-quota JSON file (default: {DEFAULT_QUOTA_FILE} in --repo when it exists)",
        skip_help=f"Skip the automatic check of {DEFAULT_QUOTA_FILE}",
    )
    _add_file_or_skip(
        ap,
        "--rbac-policy",
        "--no-rbac-policy",
        file_help="Enforce this RBAC policy JSON file (default: .prescan-rbac.json in --repo when it exists)",
        skip_help="Skip the automatic check of .prescan-rbac.json",
    )


def _build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="NSA/CISA CI/CD & Supply-Chain Pre-Scan Gate")
    _add_scan_output_args(ap)
    _add_policy_file_args(ap)
    ap.add_argument(
        "--actor",
        default=None,
        help="Authenticated actor identity evaluated against --rbac-policy",
    )
    ap.add_argument(
        "--audit-log",
        default=None,
        help="Append hash-chained decision/scan audit events to this JSONL file",
    )
    return ap

def _require_path_arg(ap: argparse.ArgumentParser, flag: str, value: str) -> None:
    """Stop with an argparse usage error (exit 2) when a path option is blank or contains a NUL byte."""
    if not value.strip():
        ap.error(f"{flag} requires a non-empty path")
    if "\x00" in value:
        ap.error(f"{flag} path is invalid")


def _resolve_safe_output_path(repo: Path, value: str, *, label: str) -> Path:
    """Resolve an output path while refusing blank/NUL paths, symlinks, and existing directories."""
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise ValueError(f"{label} path must be a non-empty string without NUL bytes.")
    raw_path = Path(value)
    repo_root = repo.resolve()

    rel_to_repo: Path | None = None
    if raw_path.is_absolute():
        for prefix in (*reversed(raw_path.parents), raw_path):
            try:
                if prefix.resolve() == repo_root:
                    rel_to_repo = raw_path.relative_to(prefix)
                    break
            except (OSError, ValueError):
                continue
        if rel_to_repo is None:
            if raw_path.is_symlink():
                raise ValueError(f"Refusing to write {label} to symlink path: {value}")
            if raw_path.is_dir():
                raise ValueError(f"Refusing to write {label} to directory path: {value}")
            return raw_path
    else:
        rel_to_repo = raw_path

    cur = repo_root
    has_parent_ref = False
    for part in rel_to_repo.parts:
        if part == "..":
            has_parent_ref = True
            cur = cur.parent
            continue
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"Refusing to write {label} through symlink path: {value}")

    candidate = repo_root / rel_to_repo
    if candidate.is_symlink():
        raise ValueError(f"Refusing to write {label} to symlink path: {value}")
    if candidate.is_dir():
        raise ValueError(f"Refusing to write {label} to directory path: {value}")
    resolved = candidate.resolve()
    if not has_parent_ref and not resolved.is_relative_to(repo_root):
        raise ValueError(f"Refusing to write {label} outside repository via symlink: {value}")
    if resolved.is_dir():
        raise ValueError(f"Refusing to write {label} to directory path: {value}")
    return resolved


def _generate_rim_command(ap: argparse.ArgumentParser, args: argparse.Namespace, repo: Path) -> int:
    _require_path_arg(ap, "--generate-rim", args.generate_rim)
    try:
        rim_out = _resolve_safe_output_path(repo, args.generate_rim, label="RIM manifest")
        rim = generate_rim(repo, rim_out)
    except (ValueError, OSError) as exc:
        print(f"cicd-prescan-guard error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(rim, indent=2))
    else:
        print(f"Generated RIM manifest covering {len(rim['files'])} protected files -> {rim_out}")
    return 0


def _resolve_policy_path(
    ap: argparse.ArgumentParser,
    repo: Path,
    *,
    flag: str,
    explicit: str | None,
    skip: bool,
    default_name: str,
) -> Path | None:
    """Resolve an explicit policy-file flag, skip when opted out, or fall back to the default repo path."""
    if explicit is not None:
        _require_path_arg(ap, flag, explicit)
        raw_path = Path(explicit)
        return raw_path.resolve() if raw_path.is_absolute() else (repo / raw_path).resolve()
    if skip:
        return None
    candidate = repo / default_name
    return candidate if os.path.lexists(candidate) else None


def _rim_path_to_verify(ap: argparse.ArgumentParser, args: argparse.Namespace, repo: Path) -> Path | None:
    """Return `--verify-rim` (resolved), else the default manifest when present, or None with `--no-verify-rim`."""
    return _resolve_policy_path(
        ap, repo, flag="--verify-rim", explicit=args.verify_rim, skip=args.no_verify_rim, default_name=DEFAULT_RIM_MANIFEST
    )


def _denylist_path_to_use(ap: argparse.ArgumentParser, args: argparse.Namespace, repo: Path) -> Path | None:
    """Return `--denylist` (resolved), else `.prescan-denylist.json` when present, or None with `--no-denylist`."""
    return _resolve_policy_path(
        ap, repo, flag="--denylist", explicit=args.denylist, skip=args.no_denylist, default_name=DEFAULT_DENYLIST_FILE
    )


def _quota_config_path_to_use(ap: argparse.ArgumentParser, args: argparse.Namespace, repo: Path) -> Path | None:
    """Return `--rate-limit-config` (resolved), else `.prescan-quotas.json` when present, or None when disabled."""
    return _resolve_policy_path(
        ap,
        repo,
        flag="--rate-limit-config",
        explicit=args.rate_limit_config,
        skip=args.no_rate_limit_config,
        default_name=DEFAULT_QUOTA_FILE,
    )


def _rbac_policy_path_to_use(ap: argparse.ArgumentParser, args: argparse.Namespace, repo: Path) -> Path | None:
    """Return `--rbac-policy` (resolved), else `.prescan-rbac.json` when present, or None when disabled."""
    if prescan_guard_adapter is not None:
        default_file = prescan_guard_adapter.default_rbac_policy_filename(
            rbac_mod=auth_rbac_guard, use_default=False
        )
    else:
        default_file = auth_rbac_guard.DEFAULT_RBAC_POLICY_FILE if auth_rbac_guard is not None else ".prescan-rbac.json"
    return _resolve_policy_path(
        ap, repo, flag="--rbac-policy", explicit=args.rbac_policy, skip=args.no_rbac_policy, default_name=default_file
    )


def _enforce_rbac(ap: argparse.ArgumentParser, args: argparse.Namespace, repo: Path, action: str) -> str | None:
    """Enforce RBAC policy when configured; return error string on denial/error or None if allowed."""
    policy_path = _rbac_policy_path_to_use(ap, args, repo)
    if policy_path is None:
        return None
    if prescan_guard_adapter is not None:
        return prescan_guard_adapter.enforce_rbac_action(
            policy_path,
            actor=args.actor or "",
            action=action,
            resource=f"repo:{repo.name}",
            rbac_mod=auth_rbac_guard,
            use_default=False,
        )
    if auth_rbac_guard is None:
        return "auth_rbac_guard module is required to enforce an RBAC policy"
    try:
        policy = auth_rbac_guard.load_rbac_policy(policy_path)
    except ValueError as exc:
        return str(exc)
    actor = (args.actor or "").strip()
    principal = auth_rbac_guard.Principal(actor=actor, roles=()) if actor else None
    decision = auth_rbac_guard.authorize(principal, action, policy, resource=f"repo:{repo.name}")
    if not decision.allowed:
        return f"RBAC denied action '{action}' for actor '{actor or '<anonymous>'}': {decision.reason}"
    return None


def _record_audit_event(
    ap: argparse.ArgumentParser,
    args: argparse.Namespace,
    repo: Path,
    *,
    action: str,
    outcome: str,
    details: dict | None = None,
) -> str | None:
    """Append an audit event when `--audit-log` is configured; return error string on failure."""
    if args.audit_log is None:
        return None
    _require_path_arg(ap, "--audit-log", args.audit_log)
    raw_log = Path(args.audit_log)
    log_path = raw_log if raw_log.is_absolute() else (repo / raw_log)
    if prescan_guard_adapter is not None:
        return prescan_guard_adapter.append_audit_event(
            log_path,
            actor=args.actor or "",
            action=action,
            resource=f"repo:{repo.name}",
            outcome=outcome,
            details=details,
            audit_mod=audit_trail,
            use_default=False,
        )
    if audit_trail is None:
        return "audit_trail module is required for --audit-log"
    actor = (args.actor or "").strip() or "local-cli"
    try:
        audit_trail.append_event(
            log_path,
            actor=actor,
            action=action,
            resource=f"repo:{repo.name}",
            outcome=outcome,
            details=details or {},
        )
    except ValueError as exc:
        return str(exc)
    return None


def _write_sarif(repo: Path, value: str, report: dict) -> None:
    _DEFAULT_SARIF_ADAPTER.write(repo, value, report)


def _print_text_report(report: dict, git_diff: str) -> None:
    diff_note = f" diff={git_diff}" if git_diff else ""
    rim_note = f", rimChecked={report['rimCheckedCount']}" if report["rimCheckedCount"] is not None else ""
    print(
        f"NSA/CISA Pre-Scan [{report['mode']}{diff_note}] -> {report['status']} "
        f"(findings={report['findingCount']}, counts={report['severityCounts']}{rim_note})"
    )
    for f in report["findings"][:50]:
        print(f"  [{f['severity'].upper()}] {f['ruleId']} {f['file']}:{f['line']} - {f['message']}")


def _exit_code(report: dict, *, strict: bool, fail_on_warn: bool) -> int:
    if strict and report["status"] == "FAIL":
        return 1
    if fail_on_warn and report["status"] in ("FAIL", "WARN"):
        return 1
    return 0


def _cli_error(message: object) -> int:
    print(f"cicd-prescan-guard error: {message}", file=sys.stderr)
    return 2


def _generate_rim_and_audit(ap: argparse.ArgumentParser, args: argparse.Namespace, repo: Path) -> int:
    """--generate-rim: write the manifest, then record a rim:generate audit event (exit 2 if that fails)."""
    rc = _generate_rim_command(ap, args, repo)
    audit_err = _record_audit_event(
        ap, args, repo, action="rim:generate", outcome="PASS" if rc == 0 else "ERROR", details={"exitCode": rc}
    )
    if audit_err is not None:
        return _cli_error(audit_err)
    return rc


def _scan_and_report(ap: argparse.ArgumentParser, args: argparse.Namespace, repo: Path) -> int:
    """Run the scan with the resolved policy files, audit it, write SARIF and the report, and pick the exit code."""
    if args.sarif:
        _require_path_arg(ap, "--sarif", args.sarif)
    rim_path = _rim_path_to_verify(ap, args, repo)
    denylist_path = _denylist_path_to_use(ap, args, repo)
    quota_config_path = _quota_config_path_to_use(ap, args, repo)
    try:
        report = run_prescan(
            repo,
            mode=args.mode,
            rim_path=rim_path,
            git_diff_base=args.git_diff,
            denylist_path=denylist_path,
            quota_config_path=quota_config_path,
        )
    except ValueError as exc:
        _record_audit_event(ap, args, repo, action="scan:run", outcome="ERROR", details={"error": str(exc)})
        return _cli_error(exc)

    audit_err = _record_audit_event(
        ap,
        args,
        repo,
        action="scan:run",
        outcome=report["status"],
        details={"mode": report["mode"], "findingCount": report["findingCount"]},
    )
    if audit_err is not None:
        return _cli_error(audit_err)

    if args.sarif:
        try:
            _write_sarif(repo, args.sarif, report)
        except (ValueError, OSError) as exc:
            return _cli_error(exc)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_text_report(report, args.git_diff)

    return _exit_code(report, strict=args.strict, fail_on_warn=args.fail_on_warn)


def main(argv: list[str] | None = None) -> int:
    ap = _build_arg_parser()
    args = ap.parse_args(argv)

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        return _cli_error(f"repo path does not exist: {repo}")

    rbac_action = "rim:generate" if args.generate_rim is not None else "scan:run"
    rbac_err = _enforce_rbac(ap, args, repo, rbac_action)
    if rbac_err is not None:
        _record_audit_event(ap, args, repo, action=rbac_action, outcome="DENY", details={"reason": rbac_err})
        return _cli_error(rbac_err)

    if args.generate_rim is not None:
        return _generate_rim_and_audit(ap, args, repo)
    return _scan_and_report(ap, args, repo)

if __name__ == "__main__":
    raise SystemExit(main())
