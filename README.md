# `cicd-prescan-guard`

**100% Free, Zero-Dependency, MIT Open-Source NSA/CISA CI/CD & Supply-Chain Pre-Scan Gate.**

> Built so no developer, founder, or small team has to learn supply-chain security the hard way. Run it locally before every `git push` or in GitHub Actions on every PR — no accounts, no paid SaaS, no external packages, MIT forever.

Companion open-source repository: **[`DeployStarshipMatt/font-worm-guard`](https://github.com/DeployStarshipMatt/font-worm-guard)** (static Git upload guard blocking maliciously crafted font containers and repository worm droppers).

---

## Why This Exists

Modern compromises rarely slip in through a single loud bug — they arrive through **unpinned GitHub Actions (`@v4` tag hijacking)**, **over-privileged `GITHUB_TOKEN` scopes**, **`pull_request_target` poisoned pipeline execution (PPE)**, **`${{ github.event.* }}` shell injection**, **malicious `postinstall` hooks**, **disabled TLS verification (`verify=False`)**, **committed API keys/PEMs**, and **tampered CI scripts**.

`cicd-prescan-guard` distills core controls from NSA/CISA's published cybersecurity advisories into a single fast (<150ms), pure Python 3.11+ stdlib gate.

## Implemented NSA / CISA Controls

| Rule ID | Severity | Source Guidance | What It Catches |
| --- | --- | --- | --- |
| `NSA-GHA-01` | High | CISA/NSA *Defending CI/CD Environments* | Third-party GitHub Actions `uses:` not pinned to a 40-char commit SHA |
| `NSA-GHA-02` | High / Critical | CISA/NSA *Defending CI/CD Environments* | Workflows missing explicit `permissions:` or granting `permissions: write-all` |
| `NSA-GHA-03` | Critical | CISA/NSA *Defending CI/CD Environments* | Poisoned Pipeline Execution (`pull_request_target` checking out PR head ref) |
| `NSA-GHA-04` | Critical | CISA/NSA *Defending CI/CD Environments* | Untrusted `${{ github.event.* }}` / `github.head_ref` inside shell `run:` |
| `NSA-WS-01` | Critical | `nsacyber/Mitigating-Web-Shells` | Web-shell execution sinks, base64 eval droppers, `curl ... | sh` installers |
| `NSA-TLS-01` | High | `nsacyber/Mitigating-Obsolete-TLS` | Obsolete SSL/TLS (`TLSv1`, `SSLv3`) & disabled cert validation (`verify=False`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `InsecureSkipVerify: true`) |
| `NSA-SEC-01` | Critical | NSA/CISA Credential Hygiene | Hardcoded AWS keys, GitHub tokens, Stripe live keys, PEM private keys |
| `NSA-SEC-02` | High | Configurable DLP & IP Denylist | Proprietary/IP terms, IPv4/IPv6 CIDRs, custom regexes, and sensitive filenames (`.prescan-denylist.json` / `--denylist`, `secrets_ip_guard.py`) |
| `NSA-RATE-01` | High | Abuse & Resource-Exhaustion Protection | Sliding-window rate limits, backoff protection, and file/byte/line/finding scan resource quotas (`.prescan-quotas.json` / `--rate-limit-config`, `rate_limit_guard.py`) |
| `NSA-SUP-01` | Critical / Medium | CISA/NSA Software Supply Chain | Malicious npm `preinstall`/`postinstall` downloaders & missing lockfiles |
| `NSA-RIM-01` | Critical | `nsacyber/RIM-Tool` (HIRS) | Missing, unlisted, or tampered critical CI/hook/manifest files vs SHA-256 RIM baseline (checked on every scan when `.rim-manifest.json` exists, or with `--verify-rim <path>`) |

---

## 30-Second Quick Start

### 1. Run Directly (Zero Install Required)

```bash
python3 prescan_guard.py --repo . --mode full --strict
```

Emit **OASIS SARIF v2.1.0** for GitHub Code Scanning / Security tab:

```bash
python3 prescan_guard.py --repo . --mode pr --strict --sarif prescan.sarif
```

Scan only files changed relative to `origin/main`:

```bash
python3 prescan_guard.py --repo . --mode pre-push --git-diff origin/main --strict
```

### 2. Install as a Local `git push` Blocker

Preserves any existing `pre-push` hook safely and installs a standalone copy into `.git/hooks/`:

```bash
python3 install_prescan_guard.py /path/to/your/repo
```

If the Python that ran the installer is later removed, the hook uses `python3` or `python` (3.11+) from your `PATH` and prints a warning until you re-run the installer. With no Python 3.11+ at all, it blocks the push (exit `2`) and says what to install.

Pass `--with-workflow` to also drop a least-privilege workflow into `.github/workflows/nsa-prescan.yml`.

### 3. Add to Any GitHub Repository (`action.yml`)

```yaml
permissions:
  contents: read

jobs:
  prescan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - uses: DeployStarshipMatt/cicd-prescan-guard@main # Pin to release commit SHA!
        with:
          mode: pr
          strict: "true"
          sarif-file: prescan-results.sarif
```

See [`examples/nsa-prescan.yml`](examples/nsa-prescan.yml) for a full workflow template.

### 4. Generate & Verify a SHA-256 Reference Integrity Manifest (`NSA-RIM-01`)

```bash
# Baseline critical CI workflows, hooks, lockfiles, and manifests (fails exit 2 if 0 targets match):
python3 prescan_guard.py --repo . --generate-rim .rim-manifest.json

# Commit .rim-manifest.json. From then on every scan checks it with no extra flag: the pre-push hook,
# action.yml, examples/nsa-prescan.yml and any plain CLI run. It fails loudly on missing/tampered files,
# newly added unlisted RIM targets, empty/0-entry manifests, invalid paths, or non-sha256 algorithms:
python3 prescan_guard.py --repo . --mode full --strict

# A manifest stored somewhere else is checked only when named; --no-verify-rim skips the automatic check:
python3 prescan_guard.py --repo . --mode full --verify-rim path/to/other-manifest.json --strict
```

> **RIM scope notes:** Every scan checks `.rim-manifest.json` at the top of `--repo` whenever anything exists at that path, so a manifest that is a folder, unreadable, or not valid JSON fails the scan instead of being skipped. `--verify-rim <path>` (or `action.yml`'s `verify-rim` input) checks that file instead, and `--no-verify-rim` turns the automatic check off. Hooks installed before this change keep their old scanner copy until you re-run `install_prescan_guard.py`. Repositories with no `.rim-manifest.json` scan exactly as before (`rimCheckedCount` is `null`). Auto-discovery covers the fixed `_rim_targets()` set (`.github/workflows/*.yml|*.yaml`, `action.yml`, `prescan_guard.py`, `install_prescan_guard.py`, `scripts/nsa_cicd_prescan.py`, `.githooks/pre-push`, `package-lock.json`, `pyproject.toml`); non-target files are only checked when listed in the manifest. Both JSON (`rimCheckedCount`) and text (`rimChecked=<N>`) outputs report the count of checked manifest entries.

### 5. Enforce Scan Resource Quotas & Rate Limiting (`NSA-RATE-01`)

Add a `.prescan-quotas.json` file at the repository root (auto-detected on every scan, or pass `--rate-limit-config <path>` / `--no-rate-limit-config`) to cap scan resource consumption (`maxFiles`, `maxFileBytes`, `maxTotalBytes`, `maxLineBytes`, `maxFindings`) and configure sliding-window rate-limit policies (`rateLimit`) via `rate_limit_guard.py`:

```bash
python3 prescan_guard.py --repo . --mode full --rate-limit-config .prescan-quotas.json --strict
```

---

## Companion Adapter Seam (`prescan_guard_adapter.py`)

[`prescan_guard_adapter.py`](prescan_guard_adapter.py) provides the single typed boundary through which [`prescan_guard.py`](prescan_guard.py) loads and invokes companion guard modules (`prescan_workflow_scanner`, `secrets_ip_guard`, `rate_limit_guard`, `auth_rbac_guard`, `audit_trail`, `backup_recovery`, and `contract_schemas`) without direct cross-domain imports.

- **Inputs & Outputs:**
  - `get_companion_registry() -> CompanionRegistry` exposes the frozen snapshot of bound companion modules and `available_names() -> tuple[str, ...]`.
  - `scan_workflow_text(rel_path, content, ...) -> list[dict]` delegates GitHub Actions workflow scanning (`NSA-GHA-01`..`04`).
  - `validate_report_payload(report, ...)` and `validate_sarif_payload(payload, ...) -> list[str] | None` delegate JSON/SARIF v2.1.0 schema checks (`None` when `contract_schemas` is absent).
  - `default_rbac_policy_filename(...) -> str`, `enforce_rbac_action(policy_path, *, actor, action, resource, ...) -> str | None`, and `append_audit_event(log_path, *, actor, action, resource, outcome, details=..., ...) -> str | None` enforce RBAC policies and hash-chained audit logging.
  - `load_denylist_config(denylist_path, ...)`, `load_quota_tracker(quota_config_path, ...) -> tuple[ScanQuotaTracker, QuotaConfig]`, and `check_invocation_rate_limit(scope_key, rate_limiter, ...) -> tuple[RateLimitDecision, QuotaMatch | None]` handle `NSA-SEC-02` denylists and `NSA-RATE-01` scan quotas / rate limits.
- **Invariants:**
  - Pure Python `3.11+` standard library only (`dependencies = []` in [`pyproject.toml`](pyproject.toml)) and strictly offline (zero network calls).
  - `_load_sibling_module()` validates Python identifiers, rejects symlinks and directories, loads sibling modules without mutating `sys.path` (safe under `python3 -I -S -B`), and pops partial entries from `sys.modules` if module execution fails.
  - Shipped alongside `prescan_guard.py` in [`pyproject.toml`](pyproject.toml) (`py-modules`) and copied by [`install_prescan_guard.py`](install_prescan_guard.py) into `<git-common-dir>/` (refusing symlink or directory targets with exit `2`).
- **Failure Modes:**
  - **Missing or symlinked required companions fail closed (CLI exit `2`):** `scan_workflow_text`, `load_denylist_config`, `load_quota_tracker`, and `check_invocation_rate_limit` raise `ValueError` when the required companion is `None`; `enforce_rbac_action` and `append_audit_event` return a diagnostic error string on missing modules, policy denial, malformed policy JSON, or unsafe/symlinked audit targets.
  - **Graceful isolated `-I` optional fallback:** Optional companions (`secrets_ip_guard`, `rate_limit_guard`, `auth_rbac_guard`, `audit_trail`, `backup_recovery`, `contract_schemas`) degrade to `None` on `ImportError` both inside `prescan_guard_adapter.py` and in `prescan_guard.py`'s fallback loader (`_load_optional_sibling_module`) when `prescan_guard_adapter.py` is absent or symlinked alongside sibling companion files under `python3 -I -S -B`.

---

## Running the Test Suite

```bash
python3 -B -m unittest discover -s tests -v
```

Write fake keys in tests as joined strings, such as `"AKIA" + "IOSFODNN7EXAMPLE"`. GitHub push protection reads every commit you push, and a literal fake key can block it. `tests/test_publishable_tree.py` fails if any tracked line looks like a live key.

## License

Released under the [MIT License](LICENSE). Free forever for personal, open-source, and commercial use.
