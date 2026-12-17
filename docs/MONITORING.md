# Monitoring & Runtime Error Telemetry Plan

How to tell whether `cicd-prescan-guard` is working, what its results do not cover, and how runtime errors and CI failures should be monitored without breaking the offline scanner contract.

`cicd-prescan-guard` is a standalone, zero-dependency (`dependencies = []` in [pyproject.toml](../pyproject.toml)) static CLI tool — not a hosted service. By design ([ADR-001](adrs/ADR-001-zero-dependency-static-stdlib-scanner.md), [DECISION-RATIONALE-LOG.md](business/DECISION-RATIONALE-LOG.md) `DR-001` & `DR-007`, [BUSINESS-PLAN.md](business/BUSINESS-PLAN.md) `R-07`), [prescan_guard.py](../prescan_guard.py) and [install_prescan_guard.py](../install_prescan_guard.py) make **zero network calls** and embed **no third-party SDKs** (such as `sentry-sdk` or `opentelemetry-sdk`). Adding phone-home telemetry inside the scanner or installer is explicitly out of scope because it would break the offline, zero-dependency guarantee.

Monitoring therefore operates strictly across **two layers**:

1. **Layer 1 — Local CLI & Hook Diagnostics (Offline, Zero-Network):** Exit codes, stderr diagnostics, JSON/SARIF contracts, and planned structured error/skip counters emitted locally.
2. **Layer 2 — CI Runner Alerting & Opt-In Telemetry (Out-of-Band, CI-Only):** Repository CI status on `main`, the existing optional failure webhook in [.github/workflows/ci.yml](../.github/workflows/ci.yml), and planned opt-in CI-runner error reporting (GlitchTip/Sentry HTTP envelope or OpenTelemetry `OTLP/HTTP` JSON) implemented with Python stdlib `urllib.request` (safe no-op when unconfigured; no scheduled cron workflows).

---

## 1. Is `main` healthy?

```bash
gh run list --workflow ci.yml --branch main --limit 1
```

[.github/workflows/ci.yml](../.github/workflows/ci.yml) runs on every `pull_request`, every `push` to `main`, and manual `workflow_dispatch` (with `permissions: contents: read`, `concurrency` cancellation, and a 10-minute job timeout). If a run fails on `main`, the failing step tells you what broke:

| Failed step (`.github/workflows/ci.yml`) | What it means |
| --- | --- |
| `Bytecode compile check` (lines 29–30) | A syntax error in `prescan_guard.py`, `install_prescan_guard.py`, `secrets_ip_guard.py`, `rate_limit_guard.py`, or unit test suites |
| `Run module-to-test & packaging parity gate` (lines 32–33) | A root or `scripts/*.py` module lacks a direct active `tests/test_*.py` importer (`MOD-TEST-01`), fails full-tree UTF-8/syntax compilation (`MOD-SYNTAX-01`), violates path containment (`MOD-PATH-01`), breaks `pyproject.toml` packaging closure (`MOD-PKG-01`), or breaks `auth_rbac_tokens.py` characterization coverage (`MOD-AUTH-01`); see [SOP-MODULE-TEST-PARITY.md](SOP-MODULE-TEST-PARITY.md) |
| `Run full unit & git integration test suite` (lines 35–36) | A scanner rule, `--git-diff`, SARIF/RIM contract, or hook installer regression |
| `Run secret-scan security check and generate SARIF` (lines 38–41) | The scanner reported a finding in this repository, or `self-scan.sarif` failed the SARIF `2.1.0` / `0`-results assertion |
| `Send optional CI failure alert` (lines 43–77, `if: ${{ failure() }}`) | `CI_FAILURE_WEBHOOK` is invalid (not `https://`), unreachable, timed out (`10s`), or returned non-`2xx` |

People who use the action at `@main` (or the default-branch checkout in `--with-workflow`) get a bad commit on their next run, so fix it quickly or follow [ROLLBACK.md](ROLLBACK.md).

**Alerts (Observed in `.github/workflows/ci.yml:43-77`):**

- **Failure webhook:** On job failure (`if: ${{ failure() }}`), `Send optional CI failure alert` reads `secrets.CI_FAILURE_WEBHOOK`:
  - When unset or blank, it prints `CI_FAILURE_WEBHOOK is not configured; skipping external alert.` and exits `0` (only GitHub's built-in notification fires, which depends on each maintainer's GitHub settings).
  - When set, it validates `urlparse(webhook)` (`scheme == "https"` and non-empty `netloc`) and POSTs `{"text": "CI failed for <repo>: <run_url>"}` with `timeout=10` using stdlib `urllib.request`.
  - Whether `secrets.CI_FAILURE_WEBHOOK` is populated in remote GitHub repository settings, and live webhook delivery on GitHub Actions, are **Unverified**.
- **No scheduled runs:** `ci.yml` intentionally has no `schedule:` cron trigger (keeping Actions usage `$0`). During quiet periods, start a run manually via `workflow_dispatch` from the Actions tab or `gh workflow run ci.yml`.

---

## 2. What the exit code means

### `prescan_guard.py` (Observed, `prescan_guard.py:1084-1184`)

| Exit code | Meaning | What to do |
| --- | --- | --- |
| `0` | No blocking findings (`PASS`, or findings reported when neither `--strict` nor `--fail-on-warn` blocked), or `--generate-rim` succeeded with `>= 1` protected target | Confirm `--strict` (or `--fail-on-warn`) is enabled when blocking is intended |
| `1` | Critical or high findings with `--strict` (`FAIL`), any medium-or-higher finding with `--fail-on-warn`, **or** an unhandled Python exception (e.g., unreadable workflow file, `--sarif`/`--generate-rim` write error, or missing `git` binary with `--git-diff`) | Inspect findings or stderr traceback; fix findings or the runtime I/O/environment error |
| `2` | Validated pre-scan error: missing `--repo` directory, empty/whitespace/NUL-byte `--generate-rim` or `--verify-rim` path, `--verify-rim` given together with `--no-verify-rim`, `--generate-rim` with `0` matching targets, invalid or unresolvable non-empty `--git-diff` ref (whitespace-padded, control characters, leading `-`/`^`, or non-commit object), failed `git diff`/`git status` subprocess, or CLI usage error | Fix the command or Git repository state; nothing was scanned. An empty `--git-diff` value is treated as no filter and runs a full scan (`prescan_guard.py:1050-1051`). |

- **When RIM verification runs:** every scan checks `.rim-manifest.json` at the top of `--repo` when anything exists at that path (`prescan_guard.py:1084-1090, 1152-1153`); `--verify-rim <path>` checks that file instead, and `--no-verify-rim` skips the check. A repository with no `.rim-manifest.json` reports `rimCheckedCount: null` and no `rimChecked=` text, so a `null` count on a repository that should be protected means the manifest is missing from the top folder or was deleted.
- **RIM verification (`--verify-rim` or `.rim-manifest.json`):** A missing manifest, invalid JSON, missing or empty `files` mapping, missing or unsupported `algorithm` (must be `"sha256"`), unlisted live `_rim_targets()` file, invalid or repo-escaping file path, invalid SHA-256 digest, missing protected file, or SHA-256 mismatch is reported as a `critical` `NSA-RIM-01` finding (exit `1` with `--strict`, not exit `2`; `prescan_guard.py:921-977`). JSON output includes `rimCheckedCount` and text output includes `rimChecked=<N>` (`prescan_guard.py:1058-1076, 1172-1176`), failing closed whenever `0` entries are verified.

- **Rate-limit & scan-quota config (`--rate-limit-config` / `.prescan-quotas.json`, `rate_limit_guard.py`):** Invalid or unreadable quota config files fail closed with exit `2`. Quota breaches (`maxFiles`, `maxFileBytes`, `maxTotalBytes`, `maxLineBytes`, `maxFindings`) and sliding-window invocation rate limits emit `high` `NSA-RATE-01` findings (exit `1` with `--strict`). Pass `--no-rate-limit-config` to bypass an auto-detected `.prescan-quotas.json`.
- **Denylist config (`--denylist` / `.prescan-denylist.json`, `secrets_ip_guard.py`):** Invalid or unreadable denylist files fail closed with exit `2`. Proprietary term, CIDR, regex, or blocked-filename matches emit `high` `NSA-SEC-02` findings (exit `1` with `--strict`). Pass `--no-denylist` to bypass an auto-detected `.prescan-denylist.json`.
- **Companion adapter seam (`prescan_guard_adapter.py`):** `prescan_guard.py` routes workflow scanning, denylist, rate-limit/quota, RBAC, audit-log, backup, and contract-schema companion calls through `prescan_guard_adapter.py`. Optional companions degrade to `None` on `ImportError` under isolated `python3 -I -S -B` runs (including when `prescan_guard_adapter.py` is absent or symlinked), while missing or symlinked companions required by an active feature (workflow files, `--denylist`, `--rate-limit-config`, `--rbac-policy`, or `--audit-log`) fail closed with exit `2` and no Python traceback.

### `install_prescan_guard.py` and the `pre-push` hook (Observed, `install_prescan_guard.py:75-173`)

| Surface | Exit code | Meaning |
| --- | --- | --- |
| `install_prescan_guard.py` | `0` | Hook installed (or reinstalled idempotently) and scanner copied to `<git-common-dir>/cicd-prescan-guard.py` |
| `install_prescan_guard.py` | `2` | Refused or invalid Git repo: missing path, non-Git directory, symlink or directory at `pre-push` / `pre-push.before-prescan-guard` / `cicd-prescan-guard.py` (`_guard_targets`), marked hook (`# CICD_PRESCAN_GUARD_V1`) missing backup, pre-existing unowned backup, or CLI usage error |
| `install_prescan_guard.py` | `1` | Unhandled filesystem error (`OSError`/`PermissionError`) writing hook, backup, scanner copy, or `--with-workflow` file |
| Installed `pre-push` hook | `1` or `2` | Scanner blocked the push (`1` findings, `2` pre-scan error or failed stdin read `prescan_refs=$(cat) \|\| exit 2`) without running the chained legacy hook |
| Installed `pre-push` hook | `0`, `1` or `2` plus a stderr `warning:` line | The Python that ran the installer (`prescan_installed_python`) is missing or older than 3.11, so the hook scanned with the first Python 3.11+ found as `python3` or `python` on `PATH` (`install_prescan_guard.py:120-135`). The scan result is unchanged; re-run the installer to store the new Python and silence the warning |
| Installed `pre-push` hook | `2` | No Python 3.11+ found (stored path, `python3`, `python`): the push is blocked with `cicd-prescan-guard: push blocked: no Python 3.11+ found ...` naming every path tried, and the chained legacy hook does not run (`install_prescan_guard.py:128-131`) |

### GitHub Action operational & validation outputs (`action.yml:59-85, 96-121`, Observed)

**In [action.yml](../action.yml), both pre-scan validation and operational scanner errors fail closed with preserved exit code `2` and `outputs.status=FAIL`.** The `strict` input accepts `true` or `false` in any letter case, plus `yes`/`no`, `on`/`off` and `1`/`0`, with surrounding whitespace trimmed; an empty or unset value means the default `true`, and any value other than exact `true` or `false` prints one stderr line saying how it was read (`action.yml:59-85`). Any other value (for example `flase` or `true --fail-on-warn`) fails closed before running the scanner: stderr prints an error diagnostic, `outputs.status` is set to `FAIL` (with `outputs.finding-count` unset), and the step exits `2`. Likewise, when `prescan_guard.py` itself exits `2` (or exits before writing valid JSON to `$tmp_json`), `action.yml:96-121` cleans up `$tmp_json` via `trap ... EXIT`, emits `status=FAIL` to `$GITHUB_OUTPUT` (when set, leaving `finding_count` unset), and preserves the scanner's exact exit code `$rc` (`2` stays `2`; see `MON-04` below and [ADR-003](adrs/ADR-003-composite-github-action-and-sarif-contract.md)).

---

## 3. What a passing scan does not cover

- **Secrets outside source code.** `NSA-SEC-01` only reads the 14 extensions in `SCAN_CODE_EXTS` (`.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`, `.py`, `.php`, `.jsp`, `.go`, `.rs`, `.sh`, `.bash`, `.ps1`, matched case-insensitively). It misses keys in `.env`, `.json`, `.yml`, `.toml`, and `.md` files, and skips lines containing literal `EXAMPLE` or `REDACTED` (`prescan_guard.py:819`).
- **Skipped folders and self-skip.** `NSA-SEC-01`, `NSA-WS-01`, and `NSA-TLS-01` skip `SKIP_DIRS` build/dependency folders, dot-prefixed folders (only `.github/workflows/*.yml|*.yaml` is scanned explicitly), `_is_test_fixture` paths (`tests/`, `test/`, `__tests__`, `.test.`, `.spec.`, `fixtures/`, `examples/`, `/runs/`, `/probes/`), and `prescan_guard.py` itself when scanned at the repository root (`_is_self_scanner`).
- **Git history and Git-ignored/hidden files.** Only current working-tree files are read, even in the `pre-push` hook. A secret committed and later deleted is not found (use the history search in [ROLLBACK.md](ROLLBACK.md)). Under `--git-diff`, Git-ignored files and edits hidden with `git update-index --assume-unchanged` or `--skip-worktree` are not selected ([ADR-001](adrs/ADR-001-zero-dependency-static-stdlib-scanner.md)).
- **Medium findings and mode differences.** Medium findings (`NSA-SUP-01` missing lockfile, evaluated only in `pr` and `full` modes — not `pre-push`) report `WARN` and do not fail `--strict`. Add `--fail-on-warn` to block on them.
- **Long reports.** Text output stops after 50 findings (`prescan_guard.py:1177`). Use `--json` or `--sarif` to inspect all findings.
- **GitHub's Security tab.** CI writes and validates `self-scan.sarif` but does not upload it ([ADR-003](adrs/ADR-003-composite-github-action-and-sarif-contract.md) keeps permissions at `contents: read`), so nothing appears in GitHub Code Scanning unless a consumer adds a separate upload step.
- **Unreadable source files.** Unreadable source files (`prescan_guard.py:813-816`) are currently skipped with no warning or counter (tracked in `MON-02`). Malformed `package.json` files now produce a critical `NSA-SUP-01` finding, so lifecycle scripts are not silently treated as absent.

---

## 4. What ends up in logs & telemetry egress scrubbing

- **Local and CI scanner logs (Observed):** Findings show the relative file path, line number, rule ID, severity, and message (`prescan_guard.py:654`, `819-848`, `967`, `1177-1178`). Most messages are static; workflow action findings include the action name and tag, and RIM mismatch findings include hash prefixes. Matched secret values are never printed. File paths do appear in CI logs, which are public for a public repository.
- **Mandatory egress scrubbing policy for any CI alert or telemetry hook (Planned):**
  - Never send source code snippets, raw file contents, matched secret values, webhook URLs, Sentry/GlitchTip DSNs (which embed project keys), OTLP auth headers, or workstation home paths (`<USER_HOME>` / OS user-profile directories).
  - Limit outbound CI alert/telemetry payloads to low-cardinality operational fields: `repository`, `ref`, `sha`, `workflow`, `job`, `step`, `run_url`, `toolVersion`, `mode`, `exitCode`, `status`, `errorClass`, and rule/severity counts.
  - Wrap `urllib.request.urlopen` calls to catch `urllib.error.HTTPError` / `urllib.error.URLError` and log only HTTP status code / reason class — never print `err.filename`, `err.url`, or raw `os.environ` secret values.

---

## 5. Runtime Error Monitoring & Telemetry Gap Register (`MON-01`–`MON-08`)

Every gap below was verified directly against live source files (**Observed** unless explicitly marked **Unverified**).

| ID | Gap | Live Code Evidence | Severity | Status |
| --- | --- | --- | --- | --- |
| `MON-01` | Malformed `package.json` now produces a critical `NSA-SUP-01` finding; no separate parse-error counter or stderr diagnostic is exposed | `prescan_guard.py:736-761` | `P2 HIGH` | Mitigated; diagnostics remain open |
| `MON-02` | Unreadable source files (`OSError`, e.g., broken symlinks or permission denied) silently skipped with zero stderr warning or `skippedFiles` counter | `prescan_guard.py:813-816` (reproduced locally: exit `0`, `0` findings, empty stderr) | `P2 HIGH` | Open |
| `MON-03` | Uncaught `OSError`/`FileNotFoundError` on workflow reads, `--sarif`/`--generate-rim` writes, RIM file reads, missing `git` binary, or installer writes exit `1` with raw traceback instead of structured exit `2` | `prescan_guard.py:251, 274, 719, 916-917, 962, 1161-1166`; `install_prescan_guard.py:103-149` (reproduced locally) | `P2 HIGH` | Open |
| `MON-04` | `action.yml` operational-error output handling: now uses `trap 'rm -f "$tmp_json"' EXIT`, guards empty/non-JSON `$tmp_json`, emits `status=FAIL` when `GITHUB_OUTPUT` is set, and preserves exit code `$rc` (`2` stays `2`) | `action.yml:96-121`; `tests/test_prescan_action_isolation.py` | `P1 HIGH` | Fixed |
| `MON-05` | CLI JSON report omits runtime health fields (`durationMs`, `filesScanned`, `skippedFiles`, `parseErrors`) and emits no JSON error object when `--json` fails with exit `2` | `prescan_guard.py:1070-1081, 1093-1184` | `P3 MEDIUM` | Open |
| `MON-06` | CI failure webhook posts only repo + run URL (no commit SHA, ref, or failing step), has no explicit URL-redacted exception handler, and remote secret provisioning is **Unverified** | `.github/workflows/ci.yml:43-77` | `P2 MEDIUM` | Open |
| `MON-07` | No opt-in CI-runner error tracking (GlitchTip/Sentry) or OpenTelemetry (`OTLP/HTTP`) hook for CI failures and scan metrics | `.github/workflows/ci.yml` (no Sentry/GlitchTip/OTel hook) | `P2 MEDIUM` | Open |
| `MON-08` | Pinned-SHA and local-hook consumers receive no automated release/fix signal. (The former opaque exit `127` when the installer's Python is removed is fixed: the hook falls back to `python3`/`python` 3.11+ with a stderr warning, or blocks with exit `2` and a clear message.) | `install_prescan_guard.py:120-135`; [ROLLBACK.md](ROLLBACK.md) lines 15–18 | `P3 MEDIUM` | Interpreter part fixed; release signal open |

---

## 6. Target Telemetry Architecture & Phased Implementation Plan

### Architectural Guardrails (Non-Negotiable)

1. **Zero scanner dependencies ([ADR-001](adrs/ADR-001-zero-dependency-static-stdlib-scanner.md)):** Keep `dependencies = []` in [pyproject.toml](../pyproject.toml). Never add `sentry-sdk` or `opentelemetry-sdk` to the package or to CI requirements.
2. **Zero scanner network calls (`DR-007`, `R-07`):** `prescan_guard.py` and `install_prescan_guard.py` must remain 100% offline. All outbound HTTP alerting and error telemetry live strictly in CI-only scripts invoked on CI failure or opt-in CI steps.
3. **Opt-in, safe no-op by default:** Every CI telemetry endpoint (`CI_FAILURE_WEBHOOK`, `SENTRY_DSN` / `GLITCHTIP_DSN`, `OTEL_EXPORTER_OTLP_ENDPOINT`) must be read from CI secrets/env, validate `https://`, scrub payloads per section 4, and exit `0` cleanly when unset.
4. **`$0` CI budget & least privilege:** Keep `permissions: contents: read`, never add `schedule:` cron triggers in GitHub Actions, and keep personal/manual workflows `workflow_dispatch`-only where applicable.

### Recommended Out-of-Band CI Telemetry Hooks (Planned — Not Yet Implemented)

| Hook | Env / Secret | Protocol (Stdlib `urllib.request`) | Emits |
| --- | --- | --- | --- |
| Incident alert webhook (active, needs hardening) | `CI_FAILURE_WEBHOOK` | HTTPS `POST` JSON (`timeout=10`) | Repo, ref, short SHA, failing step, Actions run URL |
| Error tracker (recommended: **GlitchTip** self-hosted or **Sentry** Free Tier) | `SENTRY_DSN` (or `GLITCHTIP_DSN`) | Sentry HTTP Store/Envelope JSON (`X-Sentry-Auth`, `https://` only, zero SDK) | CI failure event with `level`, `release` (SHA), `tags` (`workflow`, `job`, `mode`, `exitCode`), scrubbed error summary |
| Metrics / logs (**OpenTelemetry**) | `OTEL_EXPORTER_OTLP_ENDPOINT` (+ optional `OTEL_EXPORTER_OTLP_HEADERS`) | `OTLP/HTTP` JSON (`application/json`, `timeout=10`, zero SDK) | Low-cardinality counters/gauges: `prescan.ci.run_status`, `prescan.ci.duration_ms`, `prescan.ci.finding_count` |
| GitHub Security tab (consumer opt-in) | Separate step with `security-events: write` | `github/codeql-action/upload-sarif@<40-char-sha>` | `prescan.sarif` (SARIF v2.1.0), without widening `action.yml` permissions |

### Alert Routing Policy (Proposed — Pending Maintainer Sign-Off)

| Priority | Trigger | Channel | Response |
| --- | --- | --- | --- |
| `P1 CRITICAL` | CI failure on `main`, self-scan finding on `main`, or suspected committed secret | `CI_FAILURE_WEBHOOK` + GlitchTip/Sentry (`level=fatal`) | Stop feature merges; execute [ROLLBACK.md](ROLLBACK.md) immediately |
| `P2 HIGH` | Pull-request CI failure on compile/tests/SARIF, or alert/telemetry delivery failure | GitHub PR check + optional GlitchTip/Sentry (`level=error`) | Fix before merge; inspect redacted status code in Actions log |
| `P3 WARN` | Local scan latency > `150 ms` median (`K-05`), skipped unreadable files, or malformed `package.json` | Local stderr / JSON diagnostic fields + weekly [EOS-SCORECARD.md](business/EOS-SCORECARD.md) | Investigate in next maintenance pass |

### Phased Implementation Roadmap (Follow-Up Code Packets)

This document is a **plan only**; no runtime code, dependencies, or workflows were modified alongside it.

- **Phase 1 — Local Diagnostics & Action Error Safety (`MON-01`–`MON-05`):**
  1. Done: hardened [action.yml](../action.yml) lines 96–121 with `trap 'rm -f "$tmp_json"' EXIT`, empty/non-JSON `$tmp_json` handling, `status=FAIL` emission when `GITHUB_OUTPUT` is set, and preserved exit code `$rc` (`2` stays `2`).
  2. In [prescan_guard.py](../prescan_guard.py), catch `OSError`/`FileNotFoundError` for workflow reads, missing `git`, and `--sarif`/`--generate-rim` I/O to return structured exit `2` (and emit a structured JSON error envelope when `--json` is passed).
  3. Record `skippedFiles` and `parseErrors` (for malformed `package.json` and unreadable source files) with concise stderr warnings and optional JSON diagnostic fields (`durationMs`, `filesScanned`, `skippedFiles`, `parseErrors`) without altering the SARIF v2.1.0 schema.
  4. Add negative unit tests in `tests/test_prescan_guard.py` for every failure path above.
- **Phase 2 — Stdlib CI Telemetry & Alert Script (`MON-06`, `MON-07`):**
  1. Extract the inline alert block in [.github/workflows/ci.yml](../.github/workflows/ci.yml) into a dedicated CI-only stdlib module (e.g., `scripts/ci_telemetry.py`, never imported by `prescan_guard.py`) supporting `CI_FAILURE_WEBHOOK`, `SENTRY_DSN`/`GLITCHTIP_DSN`, and `OTEL_EXPORTER_OTLP_ENDPOINT` with strict `https://` validation, secret redaction, and safe no-op when unset.
  2. Add offline mock-HTTP unit tests covering unset env vars (no-op), non-`https://` rejection without URL leakage, HTTP `500`/timeout handling, payload scrubbing, and valid webhook/Sentry/OTLP JSON envelopes.
  3. Verify whether `secrets.CI_FAILURE_WEBHOOK` (and any chosen GlitchTip/Sentry/OTel secret) is provisioned in remote GitHub settings and test one manual `workflow_dispatch` alert path.
- **Phase 3 — Hook Resilience & Release Signaling (`MON-08`):**
  1. Done: the generated `pre-push` hook falls back to `python3`/`python` 3.11+ with a warning when the installer's Python is missing, and blocks with exit `2` and a remediation message when no Python 3.11+ exists (`install_prescan_guard.py:120-135`).
  2. Tag versioned GitHub releases and enable GitHub Private Vulnerability Reporting ([BUSINESS-PLAN.md](business/BUSINESS-PLAN.md) `P-4`, `P-5`) so pinned-SHA and local-hook users have a clear upgrade and reporting channel.

---

## 7. Local Runtime-Error Health Verification Probe (Offline, Zero-Network)

Run from the repository root to exercise the current scanner and installer contracts offline without modifying the working tree. This probe does not execute or validate the inline CI webhook script; URL validation remains documented from source inspection above, while remote secret configuration and delivery remain **Unverified**.

```bash
python3 -B - <<'PY'
import json, pathlib, subprocess, sys, tempfile

root = pathlib.Path(".").resolve()
pg = root / "prescan_guard.py"
inst = root / "install_prescan_guard.py"

def run(cmd, env=None):
    return subprocess.run(cmd, capture_output=True, text=True, env=env)

# 1. Clean self-scan returns exit 0 and valid JSON contract
r_ok = run([sys.executable, "-B", str(pg), "--repo", str(root), "--mode", "full", "--strict", "--json"])
assert r_ok.returncode == 0, r_ok.stderr
data = json.loads(r_ok.stdout)
assert data["status"] == "PASS" and data["findingCount"] == 0

# 2. Missing --repo returns exit 2 with empty stdout and stderr diagnostic
r_missing = run([sys.executable, "-B", str(pg), "--repo", str(root / "__missing_repo__"), "--json"])
assert r_missing.returncode == 2 and r_missing.stdout == "" and "error:" in r_missing.stderr

# 3. Leading-dash --git-diff ref returns exit 2 (option-injection blocked)
r_ref = run([sys.executable, "-B", str(pg), "--repo", str(root), "--git-diff=--bad-opt", "--json"])
assert r_ref.returncode == 2 and r_ref.stdout == "" and "leading '-' or '^'" in r_ref.stderr

# 4. Missing RIM manifest with --strict reports critical NSA-RIM-01 and exits 1
r_rim = run([sys.executable, "-B", str(pg), "--repo", str(root), "--verify-rim", "__missing_rim__.json", "--strict", "--json"])
assert r_rim.returncode == 1 and json.loads(r_rim.stdout)["findings"][0]["ruleId"] == "NSA-RIM-01"

# 5. Installer refuses non-Git directory with exit 2
with tempfile.TemporaryDirectory() as td:
    r_inst = run([sys.executable, "-B", str(inst), td])
    assert r_inst.returncode == 2 and "invalid Git repository" in r_inst.stderr

print("MONITORING PROBE PASS (5/5 offline checks)")
PY
```

---

## 8. Epistemic Status (`Observed` / `Inferred` / `Unverified`)

| Claim | Status | Basis |
| --- | --- | --- |
| Zero runtime dependencies (`dependencies = []`) and zero scanner network calls | **Observed** | [pyproject.toml](../pyproject.toml), [prescan_guard.py](../prescan_guard.py), `test_repo_packaging_action_and_self_scan_are_valid` |
| `.github/workflows/ci.yml` step names, `permissions: contents: read`, no `schedule:`, and optional `CI_FAILURE_WEBHOOK` step | **Observed** | [.github/workflows/ci.yml](../.github/workflows/ci.yml) lines 1–77 |
| `MON-01`..`MON-05` runtime error behaviors (malformed `package.json`, broken symlinks, missing `git`, `--sarif` write error, empty stdout on exit `2`) | **Observed** | Direct source inspection and local subprocess reproduction |
| Hook keeps scanning after the installer's Python is removed (fallback + warning), and blocks with exit `2` and a clear message when no Python 3.11+ exists | **Observed** | `test_hook_falls_back_when_installed_python_is_removed`, `test_hook_blocks_push_with_clear_message_when_no_python_311_exists`, `test_hook_uses_installed_python_without_warning_when_present` in [tests/test_prescan_guard.py](../tests/test_prescan_guard.py) (macOS `/bin/sh`; Windows Git-for-Windows `sh` **Unverified**) |
| [ROLLBACK.md](ROLLBACK.md) revert, pull-request merge, CI-on-`main` check and user-notice blocks run as written: the bad commit is reverted without touching `main`, a red check stops the merge, the notice waits for green CI and names both full SHAs, and the first-commit and merge-commit (`-m 1`) cases behave as described | **Observed** | [tests/test_rollback_runbook.py](../tests/test_rollback_runbook.py) (local bare repository as the remote, fake `gh` on `PATH`). Real GitHub pull-request merge, `gh pr checks` timing and issue creation are **Unverified** |
| Whether `secrets.CI_FAILURE_WEBHOOK` is configured in GitHub repository settings | **Unverified** | Repository secrets cannot be read from local Git checkout |
| Live GitHub Actions failure webhook delivery, remote consumer `action.yml` runs, and GlitchTip/Sentry/OTel endpoint connectivity | **Unverified** | Planned / out-of-band; not executed against remote endpoints |
