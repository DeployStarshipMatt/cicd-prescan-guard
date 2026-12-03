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
import json
import os
import re
import subprocess
import sys
from pathlib import Path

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

RULES: dict[str, dict[str, object]] = {
    "NSA-GHA-01": {
        "name": "UnpinnedGitHubAction",
        "shortDescription": "Third-party GitHub Action not pinned to a 40-char commit SHA.",
        "fullDescription": "Pin external GitHub Actions in `uses:` to immutable 40-character commit SHAs per CISA/NSA Securing GitHub Actions guidance to block upstream tag hijacking.",
        "helpUri": "https://media.defense.gov/2023/Jun/28/2003249466/-1/-1/0/CSI_DEFENDING_CI_CD_ENVIRONMENTS.PDF",
        "defaultSeverity": "high",
        "securitySeverity": "7.8",
        "tags": ["security", "ci-cd", "supply-chain", "nsa-cisa"],
    },
    "NSA-GHA-02": {
        "name": "BroadOrMissingWorkflowPermissions",
        "shortDescription": "GitHub Actions workflow lacks explicit least-privilege `permissions:`.",
        "fullDescription": "Declare an explicit `permissions:` block (e.g. `permissions: contents: read`) and never use `permissions: write-all`.",
        "helpUri": "https://media.defense.gov/2023/Jun/28/2003249466/-1/-1/0/CSI_DEFENDING_CI_CD_ENVIRONMENTS.PDF",
        "defaultSeverity": "high",
        "securitySeverity": "7.5",
        "tags": ["security", "ci-cd", "least-privilege", "nsa-cisa"],
    },
    "NSA-GHA-03": {
        "name": "PoisonedPipelineExecution",
        "shortDescription": "Unsafe `pull_request_target` checks out untrusted PR head code.",
        "fullDescription": "Checking out `github.event.pull_request.head.*` inside a `pull_request_target` workflow grants untrusted fork code write/secret access.",
        "helpUri": "https://media.defense.gov/2023/Jun/28/2003249466/-1/-1/0/CSI_DEFENDING_CI_CD_ENVIRONMENTS.PDF",
        "defaultSeverity": "critical",
        "securitySeverity": "9.6",
        "tags": ["security", "ci-cd", "ppe", "nsa-cisa"],
    },
    "NSA-GHA-04": {
        "name": "WorkflowScriptInjection",
        "shortDescription": "Untrusted `github.event.*` expression interpolated directly inside `run:`.",
        "fullDescription": "Bind untrusted GitHub event fields via step `env:` variables rather than interpolating `${{ github.event.* }}` or `${{ github.head_ref }}` directly inside shell `run:` commands.",
        "helpUri": "https://media.defense.gov/2023/Jun/28/2003249466/-1/-1/0/CSI_DEFENDING_CI_CD_ENVIRONMENTS.PDF",
        "defaultSeverity": "critical",
        "securitySeverity": "9.1",
        "tags": ["security", "ci-cd", "injection", "nsa-cisa"],
    },
    "NSA-WS-01": {
        "name": "WebShellOrObfuscatedDropper",
        "shortDescription": "Obfuscated dynamic execution, web-shell sink, or pipe-to-shell dropper.",
        "fullDescription": "Detects web-shell superglobal execution (`nsacyber/Mitigating-Web-Shells`), base64 eval droppers, and `curl|wget ... | sh` remote installers.",
        "helpUri": "https://github.com/nsacyber/Mitigating-Web-Shells",
        "defaultSeverity": "critical",
        "securitySeverity": "9.4",
        "tags": ["security", "malware", "web-shell", "nsa"],
    },
    "NSA-TLS-01": {
        "name": "ObsoleteTLSOrCertVerifyBypass",
        "shortDescription": "Obsolete SSL/TLS version or disabled TLS certificate verification.",
        "fullDescription": "Flags SSLv2/SSLv3/TLS1.0/TLS1.1 protocols and certificate verification bypass flags (`verify=False`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `InsecureSkipVerify: true`) per `nsacyber/Mitigating-Obsolete-TLS`.",
        "helpUri": "https://github.com/nsacyber/Mitigating-Obsolete-TLS",
        "defaultSeverity": "high",
        "securitySeverity": "7.4",
        "tags": ["security", "tls", "cryptography", "nsa"],
    },
    "NSA-SEC-01": {
        "name": "HardcodedCredentialOrPrivateKey",
        "shortDescription": "Potential credential literal, API secret key, or PEM private key.",
        "fullDescription": "Blocks committed AWS keys, GitHub PATs, Stripe live secret keys, and PEM private keys before push or CI merge.",
        "helpUri": "https://media.defense.gov/2023/Jun/28/2003249466/-1/-1/0/CSI_DEFENDING_CI_CD_ENVIRONMENTS.PDF",
        "defaultSeverity": "critical",
        "securitySeverity": "9.8",
        "tags": ["security", "secrets", "credentials", "nsa-cisa"],
    },
    "NSA-SUP-01": {
        "name": "SupplyChainLifecycleOrLockfileRisk",
        "shortDescription": "Dangerous package install hook or missing dependency lockfile.",
        "fullDescription": "Detects `preinstall`/`postinstall`/`install` hooks invoking network downloaders or inline shells, and flags declared dependencies without a lockfile.",
        "helpUri": "https://media.defense.gov/2023/Jun/28/2003249466/-1/-1/0/CSI_DEFENDING_CI_CD_ENVIRONMENTS.PDF",
        "defaultSeverity": "critical",
        "securitySeverity": "8.9",
        "tags": ["security", "supply-chain", "npm", "nsa-cisa"],
    },
    "NSA-RIM-01": {
        "name": "ReferenceIntegrityManifestMismatch",
        "shortDescription": "Critical supply-chain/CI file missing or fails SHA-256 RIM attestation.",
        "fullDescription": "Compares protected repository manifests and hooks against a signed or committed SHA-256 Reference Integrity Manifest (`nsacyber/RIM-Tool`).",
        "helpUri": "https://github.com/nsacyber/RIM-Tool",
        "defaultSeverity": "critical",
        "securitySeverity": "9.0",
        "tags": ["security", "integrity", "rim", "nsa"],
    },
}

_SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*['\"]?([^'\"\s#]+)['\"]?")
_UNTRUSTED_CTX_RE = re.compile(
    r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|discussion|review|pages|head_commit)\."
    r"(?:title|body|name|label|message|head_ref|login)[^}]*\}\}"
    r"|\$\{\{\s*github\.head_ref\s*\}\}"
)
_SECRET_RE = re.compile(
    r"(?:\bAKIA[0-9A-Z]{16}\b|\bghp_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"
    r"|\bsk_live_[A-Za-z0-9]{16,}\b|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"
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
    r"|PROTOCOL_SSLv[23]|PROTOCOL_TLSv1(?:_1)?\b"
    r"|MinVersion\s*:\s*tls\.Version(?:SSL30|TLS10|TLS11)\b)",
    re.I,
)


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


def _is_self_scanner(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1]
    return name in {"prescan_guard.py", "nsa_cicd_prescan.py"}


def _changed_files_from_git(repo: Path, base_ref: str) -> set[str]:
    """Return normalized relative paths modified relative to `base_ref` plus untracked files."""
    changed: set[str] = set()
    for rev_expr in (f"{base_ref}...HEAD", f"{base_ref}..HEAD", base_ref):
        res = subprocess.run(
            ["git", "-C", str(repo), "diff", "--name-only", "--diff-filter=ACMRTUXB", rev_expr],
            capture_output=True,
            text=True,
        )
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                line = line.strip().replace("\\", "/")
                if line:
                    changed.add(line)
            break
    else:
        raise ValueError(f"Unable to compute git diff against base ref `{base_ref}`.")

    st = subprocess.run(
        ["git", "-C", str(repo), "status", "--porcelain"],
        capture_output=True,
        text=True,
    )
    if st.returncode == 0:
        for line in st.stdout.splitlines():
            if len(line) >= 4:
                entry = line[3:].strip()
                if " -> " in entry:
                    entry = entry.split(" -> ", 1)[1].strip()
                if entry:
                    changed.add(entry.replace("\\", "/"))
    return changed


def scan_github_workflows(repo: Path, only_files: set[str] | None = None) -> list[dict]:
    findings: list[dict] = []
    wf_dir = repo / ".github" / "workflows"
    if not wf_dir.is_dir():
        return findings

    for yml in sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml"))):
        rel = _norm_rel(yml, repo)
        if only_files is not None and rel not in only_files:
            continue
        lines = yml.read_text(encoding="utf-8", errors="ignore").splitlines()
        full_txt = "\n".join(lines)

        if "permissions:" not in full_txt:
            findings.append(
                {
                    "ruleId": "NSA-GHA-02",
                    "severity": "high",
                    "file": rel,
                    "line": 1,
                    "message": "Workflow missing explicit least-privilege `permissions:` block.",
                }
            )
        elif re.search(r"permissions:\s*write-all\b", full_txt):
            findings.append(
                {
                    "ruleId": "NSA-GHA-02",
                    "severity": "critical",
                    "file": rel,
                    "line": 1,
                    "message": "Workflow grants broad `permissions: write-all`; scope tokens strictly per job.",
                }
            )

        has_pr_target = bool(re.search(r"^\s*pull_request_target\s*:", full_txt, re.M))
        checks_out_pr_head = bool(re.search(r"github\.event\.pull_request\.head\.", full_txt))
        if has_pr_target and checks_out_pr_head:
            findings.append(
                {
                    "ruleId": "NSA-GHA-03",
                    "severity": "critical",
                    "file": rel,
                    "line": 1,
                    "message": "Poisoned Pipeline Execution risk: `pull_request_target` checks out untrusted PR head ref.",
                }
            )

        in_run_block = False
        run_indent = 0
        for idx, line in enumerate(lines, 1):
            stripped = line.lstrip()
            indent = len(line) - len(stripped)
            if stripped.startswith("#"):
                continue

            m_use = _USES_RE.match(line)
            if m_use:
                ref = m_use.group(1)
                if not ref.startswith("./") and not ref.startswith("docker://") and "@" in ref:
                    action_name, tag = ref.rsplit("@", 1)
                    if not _SHA40_RE.match(tag):
                        findings.append(
                            {
                                "ruleId": "NSA-GHA-01",
                                "severity": "high",
                                "file": rel,
                                "line": idx,
                                "message": f"Third-party action `{action_name}@{tag}` is not pinned to a 40-char commit SHA.",
                            }
                        )

            if re.match(r"^\s*(?:-\s*)?run:\s*", line):
                in_run_block = stripped.endswith("|") or stripped.endswith(">") or stripped.endswith("|-")
                run_indent = indent
                if _UNTRUSTED_CTX_RE.search(line):
                    findings.append(
                        {
                            "ruleId": "NSA-GHA-04",
                            "severity": "critical",
                            "file": rel,
                            "line": idx,
                            "message": "Untrusted GitHub event context interpolated directly in `run:`; pass via `env:` instead.",
                        }
                    )
                continue

            if in_run_block:
                if stripped and indent <= run_indent:
                    in_run_block = False
                elif _UNTRUSTED_CTX_RE.search(line):
                    findings.append(
                        {
                            "ruleId": "NSA-GHA-04",
                            "severity": "critical",
                            "file": rel,
                            "line": idx,
                            "message": "Untrusted GitHub event context interpolated inside multiline `run:` block; bind via `env:`.",
                        }
                    )

    return findings


def scan_code_and_supply_chain(
    repo: Path, *, mode: str = "full", only_files: set[str] | None = None
) -> list[dict]:
    findings: list[dict] = []
    for root, dirs, files in os.walk(repo):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith("."))
        for fn in sorted(files):
            fp = Path(root) / fn
            rel = _norm_rel(fp, repo)
            if only_files is not None and rel not in only_files:
                continue

            if fn == "package.json":
                try:
                    pkg = json.loads(fp.read_text(encoding="utf-8", errors="ignore"))
                except Exception:
                    pkg = {}
                scripts = pkg.get("scripts") if isinstance(pkg, dict) else {}
                if isinstance(scripts, dict):
                    for hook in ("preinstall", "postinstall", "install"):
                        cmd = str(scripts.get(hook) or "")
                        if cmd and re.search(
                            r"(?:curl|wget|powershell|iwr|bash\s+-c|sh\s+-c|node\s+-e)", cmd, re.I
                        ):
                            findings.append(
                                {
                                    "ruleId": "NSA-SUP-01",
                                    "severity": "critical",
                                    "file": rel,
                                    "line": 1,
                                    "message": f"Suspicious lifecycle script `{hook}` runs external shell/download command.",
                                }
                            )
                has_lock = any(
                    (fp.parent / lf).is_file()
                    for lf in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb", "bun.lock")
                )
                if (
                    isinstance(pkg, dict)
                    and (pkg.get("dependencies") or pkg.get("devDependencies"))
                    and not has_lock
                    and mode in ("pr", "full")
                ):
                    findings.append(
                        {
                            "ruleId": "NSA-SUP-01",
                            "severity": "medium",
                            "file": rel,
                            "line": 1,
                            "message": "package.json declares dependencies without a companion lockfile.",
                        }
                    )
                continue

            if fp.suffix not in SCAN_CODE_EXTS:
                continue
            if _is_test_fixture(rel) or _is_self_scanner(rel):
                continue

            try:
                text = fp.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            for idx, line in enumerate(text.splitlines(), 1):
                if _SECRET_RE.search(line) and "EXAMPLE" not in line and "REDACTED" not in line:
                    findings.append(
                        {
                            "ruleId": "NSA-SEC-01",
                            "severity": "critical",
                            "file": rel,
                            "line": idx,
                            "message": "Potential credential literal or PEM private key detected.",
                        }
                    )
                if _WEBSHELL_RE.search(line):
                    if fp.suffix == ".py" and (
                        "remediation" in line or '"detail":' in line or ("curl -" in line and "`curl" in line)
                    ):
                        pass
                    else:
                        findings.append(
                            {
                                "ruleId": "NSA-WS-01",
                                "severity": "critical",
                                "file": rel,
                                "line": idx,
                                "message": "Potential obfuscated dropper or web-shell execution pattern (NSA-WS-01).",
                            }
                        )
                if _OBSOLETE_TLS_RE.search(line):
                    findings.append(
                        {
                            "ruleId": "NSA-TLS-01",
                            "severity": "high",
                            "file": rel,
                            "line": idx,
                            "message": "Obsolete TLS version or disabled certificate verification detected (NSA-TLS-01).",
                        }
                    )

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


def generate_rim(repo: Path, out_path: Path) -> dict:
    entries: dict[str, str] = {}
    for fp in _rim_targets(repo):
        rel = _norm_rel(fp, repo)
        entries[rel] = hashlib.sha256(fp.read_bytes()).hexdigest()
    manifest = {"schemaVersion": "1.0", "algorithm": "sha256", "files": entries}
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return manifest


def verify_rim(repo: Path, rim_path: Path) -> list[dict]:
    findings: list[dict] = []
    if not rim_path.is_file():
        return [
            {
                "ruleId": "NSA-RIM-01",
                "severity": "critical",
                "file": rim_path.name,
                "line": 1,
                "message": "Requested RIM manifest file does not exist.",
            }
        ]
    try:
        data = json.loads(rim_path.read_text(encoding="utf-8"))
    except Exception:
        return [
            {
                "ruleId": "NSA-RIM-01",
                "severity": "critical",
                "file": rim_path.name,
                "line": 1,
                "message": "RIM manifest is invalid JSON.",
            }
        ]
    expected = data.get("files") if isinstance(data, dict) else None
    if not isinstance(expected, dict):
        return [
            {
                "ruleId": "NSA-RIM-01",
                "severity": "critical",
                "file": rim_path.name,
                "line": 1,
                "message": "Malformed RIM manifest (`files` mapping missing).",
            }
        ]
    for rel, exp_sha in sorted(expected.items()):
        fp = repo / rel
        if not fp.is_file():
            findings.append(
                {
                    "ruleId": "NSA-RIM-01",
                    "severity": "critical",
                    "file": rel,
                    "line": 1,
                    "message": "Protected file recorded in RIM is missing.",
                }
            )
            continue
        actual = hashlib.sha256(fp.read_bytes()).hexdigest()
        if actual != exp_sha:
            findings.append(
                {
                    "ruleId": "NSA-RIM-01",
                    "severity": "critical",
                    "file": rel,
                    "line": 1,
                    "message": f"SHA-256 mismatch against RIM baseline ({actual[:12]} != {str(exp_sha)[:12]}).",
                }
            )
    return findings


def to_sarif(report: dict) -> dict:
    """Convert a prescan report into OASIS SARIF v2.1.0 for GitHub Code Scanning."""
    sev_to_level = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
    }
    sarif_rules = []
    for rule_id, meta in RULES.items():
        sarif_rules.append(
            {
                "id": rule_id,
                "name": meta["name"],
                "shortDescription": {"text": meta["shortDescription"]},
                "fullDescription": {"text": meta["fullDescription"]},
                "helpUri": meta["helpUri"],
                "properties": {
                    "tags": meta["tags"],
                    "security-severity": meta["securitySeverity"],
                },
            }
        )

    results = []
    for f in report.get("findings", []):
        line_no = max(1, int(f.get("line", 1) or 1))
        results.append(
            {
                "ruleId": f["ruleId"],
                "level": sev_to_level.get(f.get("severity", "medium"), "warning"),
                "message": {"text": f["message"]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["file"], "uriBaseId": "%SRCROOT%"},
                            "region": {"startLine": line_no},
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "cicd-prescan-guard",
                        "version": __version__,
                        "informationUri": "https://github.com/DeployStarshipMatt/cicd-prescan-guard",
                        "rules": sarif_rules,
                    }
                },
                "results": results,
            }
        ],
    }


def run_prescan(
    repo: Path,
    *,
    mode: str = "full",
    rim_path: Path | None = None,
    git_diff_base: str = "",
) -> dict:
    only_files: set[str] | None = None
    if git_diff_base:
        only_files = _changed_files_from_git(repo, git_diff_base)

    findings = scan_github_workflows(repo, only_files=only_files) + scan_code_and_supply_chain(
        repo, mode=mode, only_files=only_files
    )
    if rim_path is not None:
        findings.extend(verify_rim(repo, rim_path))

    by_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        sev = f.get("severity", "medium")
        by_sev[sev] = by_sev.get(sev, 0) + 1
    status = (
        "FAIL"
        if (by_sev["critical"] > 0 or by_sev["high"] > 0)
        else ("WARN" if by_sev["medium"] > 0 else "PASS")
    )
    return {
        "schemaVersion": "1.0",
        "toolVersion": __version__,
        "mode": mode,
        "gitDiffBase": git_diff_base or None,
        "scannedFileFilterCount": len(only_files) if only_files is not None else None,
        "status": status,
        "findingCount": len(findings),
        "severityCounts": by_sev,
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="NSA/CISA CI/CD & Supply-Chain Pre-Scan Gate")
    ap.add_argument("--repo", default=".", help="Repository root path (default: .)")
    ap.add_argument("--mode", choices=("pre-push", "pr", "full"), default="full")
    ap.add_argument("--strict", action="store_true", help="Exit non-zero on critical or high findings")
    ap.add_argument("--fail-on-warn", action="store_true", help="Also exit non-zero on medium warnings")
    ap.add_argument("--json", action="store_true", help="Emit JSON output")
    ap.add_argument("--sarif", default="", help="Write SARIF v2.1.0 report to file path")
    ap.add_argument("--git-diff", default="", help="Only scan files changed relative to Git base ref (e.g. origin/main)")
    ap.add_argument("--generate-rim", default="", help="Write SHA-256 Reference Integrity Manifest JSON and exit")
    ap.add_argument("--verify-rim", default="", help="Verify existing SHA-256 Reference Integrity Manifest JSON")
    args = ap.parse_args(argv)

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print(f"cicd-prescan-guard error: repo path does not exist: {repo}", file=sys.stderr)
        return 2

    if args.generate_rim:
        rim_out = Path(args.generate_rim)
        if not rim_out.is_absolute():
            rim_out = (repo / rim_out).resolve()
        rim = generate_rim(repo, rim_out)
        if args.json:
            print(json.dumps(rim, indent=2))
        else:
            print(f"Generated RIM manifest covering {len(rim['files'])} protected files -> {rim_out}")
        return 0

    rim_path: Path | None = None
    if args.verify_rim:
        raw_rim = Path(args.verify_rim)
        rim_path = raw_rim.resolve() if raw_rim.is_absolute() else (repo / raw_rim).resolve()

    try:
        report = run_prescan(repo, mode=args.mode, rim_path=rim_path, git_diff_base=args.git_diff)
    except ValueError as exc:
        print(f"cicd-prescan-guard error: {exc}", file=sys.stderr)
        return 2

    if args.sarif:
        sarif_out = Path(args.sarif)
        if not sarif_out.is_absolute():
            sarif_out = (repo / sarif_out).resolve()
        sarif_out.parent.mkdir(parents=True, exist_ok=True)
        sarif_out.write_text(json.dumps(to_sarif(report), indent=2) + "\n", encoding="utf-8", newline="\n")

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        diff_note = f" diff={args.git_diff}" if args.git_diff else ""
        print(
            f"NSA/CISA Pre-Scan [{report['mode']}{diff_note}] -> {report['status']} "
            f"(findings={report['findingCount']}, counts={report['severityCounts']})"
        )
        for f in report["findings"][:50]:
            print(f"  [{f['severity'].upper()}] {f['ruleId']} {f['file']}:{f['line']} - {f['message']}")

    if args.strict and report["status"] == "FAIL":
        return 1
    if args.fail_on_warn and report["status"] in ("FAIL", "WARN"):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
