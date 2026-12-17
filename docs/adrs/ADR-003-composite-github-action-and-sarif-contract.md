# ADR-003: Composite GitHub Action, SARIF v2.1.0 Output, and SHA-256 RIM Attestation

- **Status:** Accepted
- **Date:** 2026-12-02
- **Applies To:** [`action.yml`](../../action.yml), [`prescan_guard.py`](../../prescan_guard.py), [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml), [`examples/nsa-prescan.yml`](../../examples/nsa-prescan.yml), [`docs/MONITORING.md`](../MONITORING.md)

## Context

Local `pre-push` hooks ([ADR-002](ADR-002-reversible-pre-push-hook-chaining.md)) can be skipped with `git push --no-verify` or omitted by contributors who have not run the installer. Server-side enforcement in GitHub Actions needs to satisfy four constraints:

1. **Zero container or build infrastructure:** Consumers should not wait on Docker image pulls or depend on bundled Node.js packages to run a pure-Python stdlib scanner ([ADR-001](ADR-001-zero-dependency-static-stdlib-scanner.md)).
2. **Safe input handling and least privilege:** The action itself must conform to the controls it enforces—specifically no `${{ inputs.* }}` shell injection (`NSA-GHA-04`), explicit `permissions: contents: read` (`NSA-GHA-02`), and 40-char SHA-pinned third-party actions (`NSA-GHA-01`).
3. **Standard security reporting:** CI pipelines and GitHub Code Scanning consume OASIS SARIF v2.1.0 rather than custom CLI text.
4. **Tamper evidence for critical CI/supply-chain files:** Repositories need a way, with no per-caller setup, to verify that workflows, hooks, and manifests match an expected SHA-256 baseline (`NSA-RIM-01`).

## Decision

1. **Composite GitHub Action (`action.yml`):**
   - Implement [`action.yml`](../../action.yml) with `using: "composite"` and a single `bash` step invoking `python3 -I -S -B "${GITHUB_ACTION_PATH}/prescan_guard.py"` so neither the scanner nor the output parser can import untrusted modules from the scanned repository working directory, `GITHUB_ACTION_PATH`, `PYTHONPATH`, or `site-packages`.
   - Pass all six inputs (`repo-path`, `mode`, `strict`, `sarif-file`, `git-diff`, `verify-rim`) through step `env:` variables (`INPUT_*`) rather than interpolating `${{ inputs.* }}` directly inside `run:`.
   - Validate `INPUT_STRICT` before launching the scanner. After trimming surrounding whitespace, accept `true`/`yes`/`on`/`1` and `false`/`no`/`off`/`0` in any letter case (ASCII letters only, matched with explicit `[Tt]`-style patterns so the runner's locale cannot change the result); treat an empty or unset value as the documented default `true`; and print one stderr line naming how any non-canonical value was read. Fail closed on every other value (typos such as `flase`, extra words, flags, or shell metacharacters) by logging to stderr, emitting `status=FAIL` to `$GITHUB_OUTPUT` without `finding_count`, and exiting `2`, so a malformed input never silently disables blocking. (Changed by `IMP-30`: exact-literal matching stopped valid spellings such as `True` or an empty repository variable with exit `2` before the scan.)
   - Always pass `--json` to a temporary file cleaned up via `trap 'rm -f "$tmp_json"' EXIT`, print non-empty JSON reports to stdout, extract `status` and `finding_count` into `$GITHUB_OUTPUT` (when set) using isolated `python3 -I -S -B -` (emitting `status=FAIL` with `finding_count` unset when `$tmp_json` is empty or non-JSON), and exit with the scanner's exact return code (`0`, `1`, or `2`).
2. **OASIS SARIF v2.1.0 generation without automatic upload:**
   - Provide `--sarif <path>` (`to_sarif()` in [`prescan_guard.py`](../../prescan_guard.py)) producing SARIF v2.1.0 (`$schema: https://json.schemastore.org/sarif-2.1.0.json`) with full rule metadata (`helpUri`, `tags`, `security-severity`), `%SRCROOT%` relative locations, and severity mapping (`critical`/`high` -> `error`, `medium` -> `warning`, `low` -> `note`).
   - Do **not** bundle `github/codeql-action/upload-sarif` inside [`action.yml`](../../action.yml) or [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml). Keeping upload separate allows workflows to run with `permissions: contents: read` alone; consumers who want GitHub Security tab alerts opt in with a separate upload step and `security-events: write`.
3. **SHA-256 Reference Integrity Manifest (`NSA-RIM-01`), on when the manifest exists:**
   - Provide `--generate-rim <file>` and `--verify-rim <file>` using deterministic, sorted-key JSON (`schemaVersion: "1.0"`, `algorithm: "sha256"`) over the fixed target list in `_rim_targets()`: `.github/workflows/*.yml`, `.github/workflows/*.yaml`, `action.yml`, `prescan_guard.py`, `install_prescan_guard.py`, `scripts/nsa_cicd_prescan.py`, `.githooks/pre-push`, `package-lock.json`, and `pyproject.toml`. `--generate-rim` fails closed (exit `2`, no file written) if `0` targets match, and both flags reject empty/whitespace or NUL-byte paths with exit `2`.
   - Read manifests as `utf-8-sig` (UTF-8 with optional BOM), require `algorithm == "sha256"`, non-empty `files`, repo-relative safe POSIX paths (rejecting absolute paths, `..`, backslashes, or symlinks escaping the repository), valid 64-hex SHA-256 digests, and full coverage of live `_rim_targets()` (so newly added workflows or targets unlisted in the manifest fail loudly). Report any violation, missing protected file, or SHA-256 mismatch as a `critical` `NSA-RIM-01` finding, and emit the checked entry count (`rimCheckedCount` in JSON, `rimChecked=<N>` in text output).
   - Check `.rim-manifest.json` at the top of `--repo` on every scan when anything exists at that path (`DEFAULT_RIM_MANIFEST`), so the installed `pre-push` hook, `action.yml`, `examples/nsa-prescan.yml` and `.github/workflows/ci.yml` all enforce a committed manifest without passing a flag. A folder, broken link or unreadable file at that path fails as `NSA-RIM-01` rather than being skipped. `--verify-rim <path>` (or `action.yml`'s optional `verify-rim` input) checks a different file instead; `--no-verify-rim` turns the automatic check off and cannot be combined with `--verify-rim` (exit `2`). This repository keeps no `.rim-manifest.json` because almost every commit changes `prescan_guard.py`, a protected file.
4. **Strict self-scan in repository CI:**
   - [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) runs on `push` to `main`, `pull_request`, and `workflow_dispatch` with `permissions: contents: read` and SHA-pinned `actions/checkout` and `actions/setup-python`, executing bytecode compilation (`py_compile`), the full `unittest` suite, and a strict self-scan that asserts valid SARIF v2.1.0 output with `0` results.

## Alternatives Considered

- **Docker container action:** Guarantees an exact Python version across runners, but slows every CI job with container build/pull overhead, restricts execution to Linux runners, and requires maintaining a container image.
- **JavaScript (`node20`) action:** Native to GitHub Actions runners, but would require either porting the scanner to JavaScript or shelling out to `python3` anyway while adding a JS runtime wrapper and build step.
- **Built-in SARIF upload in `action.yml`:** Reduces boilerplate for GitHub Advanced Security repositories, but forces `security-events: write` on all callers and fails on repositories where Code Scanning is disabled.
- **Cryptographically signed RIM envelopes (e.g., Sigstore/Cosign or GPG):** Stronger tamper resistance than a plain SHA-256 JSON manifest, but requires external key management, network/OIDC calls, or third-party cryptographic packages that conflict with [ADR-001](ADR-001-zero-dependency-static-stdlib-scanner.md).

## Consequences

### Positive

- **Minimal CI permissions and zero image overhead:** Runs with `contents: read` directly on standard GitHub runners with Python 3 installed.
- **Standardized machine outputs:** Downstream jobs can inspect structured `status`/`finding-count` outputs, full JSON reports, or SARIF v2.1.0 artifacts.
- **Built-in integrity check without extra tooling:** Teams can baseline and verify CI workflows, hooks, and lockfiles using the same single-file binary.

### Known Tradeoffs and Limitations

- **Error-path behavior in `action.yml` on exit code `2`:** When `prescan_guard.py` fails before scanning (e.g., missing `--repo` or invalid `--git-diff` ref), it writes diagnostics to stderr and leaves stdout (`$tmp_json`) empty. [`action.yml`](../../action.yml) cleans up `$tmp_json` via `trap ... EXIT`, emits `status=FAIL` (leaving `finding_count` unset) when `$GITHUB_OUTPUT` is set, and exits with the scanner's exact exit code `2` ([`docs/MONITORING.md`](../MONITORING.md)).
- **Version pinning vs. automatic rollback propagation:** Consumers referencing `@main` (or the default-branch checkout in [`examples/nsa-prescan.yml`](../../examples/nsa-prescan.yml) and `EXAMPLE_WORKFLOW`) receive fixes and rollbacks immediately on their next run, whereas security-hardened consumers pinned to a 40-char commit SHA (per `NSA-GHA-01`) must manually update their pin ([`docs/ROLLBACK.md`](../ROLLBACK.md)).
- **Trust boundary of repo-committed RIM files:** A `.rim-manifest.json` stored inside the same repository detects unintended drift and casual tampering, but relies on GitHub branch protection / `CODEOWNERS` (or an externally stored baseline) to stop an attacker with direct write access from regenerating the manifest alongside a malicious workflow change.
- **Fixed `_rim_targets()` scope & manifest-presence enforcement:** Lockfiles outside `package-lock.json` (such as `pnpm-lock.yaml`, `yarn.lock`, or `poetry.lock`) and arbitrary non-target source files are not automatically discovered by `_rim_targets()` during `--generate-rim` or unlisted-file checks during `verify_rim()`, though `verify_rim()` still verifies any safe repo-relative path explicitly listed in the manifest's `files` mapping. Enforcement starts when a repository commits `.rim-manifest.json` at its top folder (or passes `--verify-rim <path>`). Deleting that file turns the automatic check off, so protect it with the same branch protection / `CODEOWNERS` rule as the workflows it covers, and watch for `rimCheckedCount: null` on a repository that should be protected.

### Revisit Triggers

- Expand `_rim_targets()` (or add an opt-in `--rim-include` flag) if consumers request automatic RIM coverage for additional lockfile ecosystems (`pnpm-lock.yaml`, `yarn.lock`, `Cargo.lock`, `go.sum`).
