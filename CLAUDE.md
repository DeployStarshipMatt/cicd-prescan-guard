# `cicd-prescan-guard` Agent & Engineering Rules (`AGENTS.md` == `CLAUDE.md`)

> Pure Python `3.11+` stdlib MIT open-source NSA/CISA CI/CD, pre-push, OASIS SARIF v2.1.0, and SHA-256 RIM security gate. Keep `CLAUDE.md` **byte-identical (SHA-256)** to `AGENTS.md` and concise (`<= 120` lines).

## 1. Repository Map

| Surface | Path | Role |
| --- | --- | --- |
| Scanner CLI (`cicd-prescan-guard`) | [`prescan_guard.py`](prescan_guard.py), [`prescan_guard_adapter.py`](prescan_guard_adapter.py), [`secrets_ip_guard.py`](secrets_ip_guard.py), [`rate_limit_guard.py`](rate_limit_guard.py) | Static scanner (`NSA-GHA-01`..`04`, `NSA-WS-01`, `NSA-TLS-01`, `NSA-SEC-01`..`02`, `NSA-RATE-01`, `NSA-SUP-01`, `NSA-RIM-01`), typed companion adapter seam, `--git-diff`, JSON/SARIF v2.1.0, `--generate-rim`/`--verify-rim`/`--no-verify-rim`, `--denylist`/`--no-denylist`, and `--rate-limit-config`/`--no-rate-limit-config`. |
| Hook Installer (`install-prescan-guard`) | [`install_prescan_guard.py`](install_prescan_guard.py) | Reversible `pre-push` hook installer (`--with-workflow` optional) copying `prescan_guard.py`, `prescan_guard_adapter.py`, and companion guards (`secrets_ip_guard.py`, `rate_limit_guard.py`, etc.) to `<git-common-dir>/`. |
| GitHub Action & CI | [`action.yml`](action.yml), [`.github/workflows/ci.yml`](.github/workflows/ci.yml), [`examples/nsa-prescan.yml`](examples/nsa-prescan.yml), [`scripts/module_test_parity.py`](scripts/module_test_parity.py) | Composite GitHub Action (`INPUT_*` env bindings), self-scan CI workflow, module-to-test & packaging parity gate, and consumer workflow template. |
| Tests & Packaging | [`tests/test_prescan_guard.py`](tests/test_prescan_guard.py), [`tests/test_prescan_guard_adapter.py`](tests/test_prescan_guard_adapter.py), [`tests/test_secrets_ip_guard.py`](tests/test_secrets_ip_guard.py), [`tests/test_rate_limit_guard.py`](tests/test_rate_limit_guard.py), [`tests/test_module_test_parity.py`](tests/test_module_test_parity.py), [`tests/test_rollback_runbook.py`](tests/test_rollback_runbook.py), [`tests/test_publishable_tree.py`](tests/test_publishable_tree.py), [`pyproject.toml`](pyproject.toml), [`.gitignore`](.gitignore) | Stdlib `unittest` suite (including adapter, denylist, rate-limit/quota, module-test parity, rollback runbook, and publishable-tree secret-hygiene tests), PEP 621 metadata (`dependencies = []`), and ignore rules (`*.sarif`, `__pycache__/`). |
| Security, Ops & ADRs | [`SECURITY.md`](SECURITY.md), [`docs/ROLLBACK.md`](docs/ROLLBACK.md), [`docs/MONITORING.md`](docs/MONITORING.md), [`docs/SOP-MODULE-TEST-PARITY.md`](docs/SOP-MODULE-TEST-PARITY.md), [`docs/adrs/README.md`](docs/adrs/README.md) | Vulnerability policy, revert/hook-removal runbook, exit-code/coverage guide, module-test parity SOP, and [`ADR-001`](docs/adrs/ADR-001-zero-dependency-static-stdlib-scanner.md), [`ADR-002`](docs/adrs/ADR-002-reversible-pre-push-hook-chaining.md), [`ADR-003`](docs/adrs/ADR-003-composite-github-action-and-sarif-contract.md). |

## 2. Non-Negotiable Architecture & Security Invariants

1. **Zero Runtime Dependencies (`ADR-001`):** Keep `dependencies = []` in [`pyproject.toml`](pyproject.toml). Import Python `3.11+` standard library modules only (`git` subprocesses are allowed only for `--git-diff` and hook/common-dir resolution).
2. **Static, Offline Analysis (`ADR-001`, [`SECURITY.md`](SECURITY.md)):** Never execute scanned repository files, install target dependencies, or make network calls from the scanner.
3. **Deterministic CLI Exit Codes:**
   - `prescan_guard.py`: exit `0` when clean or non-blocking; `1` on `FAIL` with `--strict` or `FAIL`/`WARN` with `--fail-on-warn`; `2` on missing `--repo`, invalid/unresolvable `--git-diff` ref or Git command failure, or CLI usage error (`action.yml` preserves exit `2` and emits `status=FAIL`; see [`docs/MONITORING.md`](docs/MONITORING.md)).
   - `install_prescan_guard.py`: exit `2` on missing/non-Git paths, symlink or directory targets (`_guard_targets`), pre-existing unowned `pre-push.before-prescan-guard`, marked hooks (`# CICD_PRESCAN_GUARD_V1`) missing their backup, or CLI usage error.
4. **Reversible Hook Chaining (`ADR-002`):** Resolve destinations via `git rev-parse --path-format=absolute --git-path hooks` and `--git-common-dir`, preserve prior hooks verbatim in `pre-push.before-prescan-guard` (written without execute bits), emit safe POSIX no-op `:` for empty or comment-only POSIX/no-shebang hooks, run the scanner with the stored interpreter, else the first `python3`/`python` passing a 3.11+ check (stderr warning; exit `2` with a remediation message when none passes), and forward stdin refs and `"$@"` only after the pre-scan exits `0`.
5. **Dogfood Every Workflow Control (`ADR-003`):** Maintain explicit least-privilege `permissions: contents: read`, 40-char SHA-pinned third-party `uses:`, and step `env:` bindings (never direct `${{ inputs.* }}` or untrusted `${{ github.event.* }}` interpolation in `run:`) across [`.github/workflows/ci.yml`](.github/workflows/ci.yml), [`action.yml`](action.yml), [`examples/nsa-prescan.yml`](examples/nsa-prescan.yml), and `EXAMPLE_WORKFLOW`.
6. **Clean-Room & Secret Hygiene:** Never commit real credentials, private keys, personal user-home paths, proprietary/client identifiers, or scratch reports (`*.sarif`). Use inert synthetic snippets in tests (note `NSA-SEC-01` skips `tests/` and lines containing `EXAMPLE` or `REDACTED`).

## 3. Source-of-Truth, Verification & Release Discipline

- **Live Code Beats Prose:** Treat live source files and executed checks as authoritative over stale notes or external claims. Distinguish directly observed local results from unexercised environments (e.g., remote consumer runs of `action.yml`, Security-tab SARIF upload, or Windows hooks), and never report unrun checks as passing.
- **Regression & Doc Parity:** Add unit/integration tests in [`tests/test_prescan_guard.py`](tests/test_prescan_guard.py) for every rule, CLI, SARIF, RIM, or installer change. Update [`docs/MONITORING.md`](docs/MONITORING.md), [`docs/ROLLBACK.md`](docs/ROLLBACK.md), or [`docs/adrs/`](docs/adrs/README.md) whenever contracts, coverage limits, or recovery steps change.
- **Fake Keys Built at Runtime:** Write fake keys in tests as joined strings (`"AKIA" + "IOSFODNN7EXAMPLE"`, `'-----BEGIN DSA ' + 'PRIVATE KEY-----'`), never literally. The scanner skips `tests/`, but GitHub push protection and other push-time secret checks read every line of every commit being pushed, so one literal fake key holds back that commit and all later ones. [`tests/test_publishable_tree.py`](tests/test_publishable_tree.py) fails on any.
- **Immutable `main` History:** Never force-push `main` because consumers pin commit SHAs; revert regressions and respond to committed secrets per [`docs/ROLLBACK.md`](docs/ROLLBACK.md).

## 4. Verified Commands (CI Parity)

Run from the repository root (one command per line, no `&&` chaining required):

```bash
python3 -B -m py_compile prescan_guard.py install_prescan_guard.py secrets_ip_guard.py rate_limit_guard.py tests/test_prescan_guard.py tests/test_secrets_ip_guard.py tests/test_rate_limit_guard.py
python3 -B scripts/module_test_parity.py --repo .
python3 -B -m unittest discover -s tests -v
python3 -B prescan_guard.py --repo . --mode full --strict --sarif self-scan.sarif
python3 -B -c "import json, pathlib; p = pathlib.Path('self-scan.sarif'); d = json.loads(p.read_text(encoding='utf-8')); assert d['version'] == '2.1.0' and d['runs'][0]['results'] == []; p.unlink()"
python3 -B -c "import hashlib, pathlib; a = pathlib.Path('AGENTS.md').read_bytes(); c = pathlib.Path('CLAUDE.md').read_bytes(); assert hashlib.sha256(a).hexdigest() == hashlib.sha256(c).hexdigest(); assert len(a.decode('utf-8').splitlines()) <= 120"
```

Common standalone CLI invocations:

```bash
python3 prescan_guard.py --repo . --mode pr --git-diff origin/main --strict
python3 prescan_guard.py --repo . --generate-rim .rim-manifest.json
python3 prescan_guard.py --repo . --mode full --strict
python3 install_prescan_guard.py /path/to/target-repo
```

## 5. Definition of Done

- [ ] `AGENTS.md` and `CLAUDE.md` are byte-identical (SHA-256) and `<= 120` lines.
- [ ] `py_compile`, full `unittest` suite, and strict `--mode full --strict --sarif` self-scan (`0` findings, SARIF `2.1.0`) all pass.
- [ ] [`pyproject.toml`](pyproject.toml) retains `dependencies = []`, and no secrets, personal paths, or unrelated files are introduced.
