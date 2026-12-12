# ADR-001: Zero-Dependency Pure Python Stdlib Static Scanner Architecture

- **Status:** Accepted
- **Date:** 2026-12-02
- **Applies To:** [`prescan_guard.py`](../../prescan_guard.py), [`pyproject.toml`](../../pyproject.toml), [`SECURITY.md`](../../SECURITY.md), [`docs/MONITORING.md`](../MONITORING.md)

## Context

`cicd-prescan-guard` enforces NSA/CISA CI/CD and supply-chain security controls both locally on every `git push` and in GitHub Actions pull-request checks. A pre-scan gate faces two immediate constraints:

1. **Supply-chain irony:** Pulling third-party YAML parsers, regex engines, or cloud SDKs at runtime introduces the exact transitive-dependency risk the tool is meant to guard against.
2. **Adoption friction:** Local hooks and CI workflows break or get disabled (`--no-verify`) when a scanner requires virtualenvs, package-index downloads, accounts, API keys, or multi-second startup times.

The scanner also inspects untrusted pull requests and repository branches, so it must never execute scanned repository code or install target dependencies.

## Decision

1. **Pure Python 3.11+ standard library only:** Keep `dependencies = []` in [`pyproject.toml`](../../pyproject.toml) (enforced by `test_repo_packaging_action_and_self_scan_are_valid` in [`tests/test_prescan_guard.py`](../../tests/test_prescan_guard.py)) and implement scanning in a single self-contained module, [`prescan_guard.py`](../../prescan_guard.py), using only stdlib modules (`argparse`, `hashlib`, `json`, `os`, `re`, `subprocess`, `sys`, `unicodedata`, `pathlib`) plus `git` subprocess calls when `--git-diff` is requested.
2. **Strictly static, offline inspection:** Read workflow YAML, `package.json`, source files, and optional Reference Integrity Manifest (RIM) JSON directly from disk with zero network calls and zero execution of scanned files ([`SECURITY.md`](../../SECURITY.md)).
3. **Explicit NSA/CISA rule taxonomy:** Define 9 versioned rules in `RULES`:
   - GitHub Actions (`scan_github_workflows` over `.github/workflows/*.yml|*.yaml`): `NSA-GHA-01` (third-party `uses:` references containing `@`, excluding `./` and `docker://`, not pinned to a 40-char commit SHA), `NSA-GHA-02` (missing `permissions:` substring or `permissions: write-all`), `NSA-GHA-03` (top-level `on:` `pull_request_target` trigger in scalar, block/flow list, or block/flow mapping syntax combined with non-comment `github.event.pull_request.head.*` references), `NSA-GHA-04` (untrusted `${{ ... }}` expressions matching `_UNTRUSTED_CTX_PATH_RE` — including `github.head_ref`, `github.event.pull_request.head.ref`/`.label`/`.repo.*`, `github.event.commits[...].message`, `github.event.head_commit.author.*`, `github.event.workflow_run.*`, and direct `github.event.<object>.<field>` fields — inside single-line, multiline plain/quoted, or YAML block-scalar `run:` blocks including `|`, `>`, `|-`, `>-`, `|+`, `>+`, indentation indicators, and trailing `#` comments).
   - Source and supply chain (`scan_code_and_supply_chain`): `NSA-WS-01` (web-shell sinks, obfuscated `eval`, pipe-to-shell droppers), `NSA-TLS-01` (obsolete SSL/TLS protocols and certificate-verification bypasses), `NSA-SEC-01` (AWS keys, GitHub PATs, Stripe live keys, and RSA/EC/OPENSSH/ENCRYPTED/DSA/generic PEM private keys), `NSA-SUP-01` (fail-closed UTF-8 BOM/malformed/non-object `package.json` parse errors, suspicious lifecycle hooks [`preinstall`, `postinstall`, `install`, `prepublish`, `preprepare`, `prepare`, `postprepare`], plus missing-lockfile warnings in `pr` and `full` modes).
   - Integrity (`verify_rim` / `_verify_rim_with_count`): `NSA-RIM-01` (SHA-256 RIM attestation, run on every scan when `.rim-manifest.json` exists at the top of `--repo` or when `--verify-rim <path>` is given, skipped with `--no-verify-rim`, checking `utf-8-sig` JSON, `algorithm == "sha256"`, non-empty `files`, safe repo-relative paths, valid 64-hex digests, full `_rim_targets()` coverage including newly added unlisted workflows, missing protected files, and SHA-256 mismatches, while reporting `rimCheckedCount` / `rimChecked=<N>`).
4. **Scoped exclusions to prevent self-triggering and noise:**
   - Skip build/vendor directories listed in `SKIP_DIRS` and dot-prefixed directories during `os.walk` (while scanning `.github/workflows/` explicitly).
   - Restrict line-based code rules (`NSA-SEC-01`, `NSA-WS-01`, `NSA-TLS-01`) to the 14 extensions in `SCAN_CODE_EXTS` matched case-insensitively (`fp.suffix.lower()`), excluding test/example paths (`_is_test_fixture`) and secret lines containing `EXAMPLE` or `REDACTED`. The only self-skip is by location, not by filename: `_is_self_scanner` skips the running scanner file when it sits at the root of the scanned repository. Any other file named `prescan_guard.py` is still scanned.
5. **Deterministic severity and exit-code contract:**
   - Compute `status` as `FAIL` (any `critical` or `high` finding), `WARN` (only `medium` findings), or `PASS`.
   - Exit `0` on `PASS` (or on findings when neither `--strict` nor `--fail-on-warn` triggers a block), `1` on blocking findings (`FAIL` with `--strict` or `--fail-on-warn`; `WARN` with `--fail-on-warn`), and `2` on invalid `--repo` paths, empty/whitespace/NUL-byte `--generate-rim` or `--verify-rim` paths, `--generate-rim` with `0` matching targets, invalid/unresolvable `--git-diff` refs (including leading `-`/`^`, control characters, whitespace-padded values, or non-commit objects), failed `git diff`/`git status` subprocesses, or CLI usage errors.

## Alternatives Considered

- **Third-party YAML and AST parsers (`PyYAML`, `ruamel.yaml`, `tree-sitter`):** Provides full YAML grammar handling (anchors, job-level vs. workflow-level `permissions`, flow mappings) and language-aware AST matching, but breaks zero-dependency installation, complicates standalone file copying into `.git/cicd-prescan-guard.py` ([ADR-002](ADR-002-reversible-pre-push-hook-chaining.md)), and adds third-party supply-chain exposure.
- **Compiled Go or Rust CLI binary:** Eliminates the Python 3.11+ runtime requirement and offers faster scanning on very large monorepos, but requires cross-platform release builds, binary distribution channels, and checksum verification instead of directly auditable source checkout.
- **Wrapping external security scanners (e.g., gitleaks, semgrep, actionlint):** Broader rule coverage out of the box, but requires external tool installation, per-OS binary management, and license/runtime coordination.

## Consequences

### Positive

- **Zero setup and zero transitive dependencies:** Runs immediately anywhere Python 3.11+ is installed, offline and with no external packages or credentials.
- **Single-file auditability and portability:** Copying `prescan_guard.py` into `.git/cicd-prescan-guard.py` or invoking it from a GitHub composite action requires no packaging step.
- **Fast feedback loop:** Pure-stdlib scanning completes quickly enough for pre-push gating and self-verification in CI.

### Known Tradeoffs and Limitations

- **Line/heuristic YAML parsing boundaries (`NSA-GHA-03` & `NSA-GHA-04`):** Workflow scanning uses lightweight pure-stdlib YAML helpers rather than a full YAML 1.2 loader. While `NSA-GHA-03` handles scalar, block/flow sequence, and block/flow mapping `on:` triggers and `NSA-GHA-04` covers nested/indexed dot-notation expressions and standard YAML block/plain/quoted `run:` scalars (including `|-`, `>-`, `|+`, `>+`, indentation indicators, and trailing `#` comments), exotic YAML features (such as YAML anchors/aliases, flow-style top-level documents, or string-bracket expression indexing like `github.event['pull_request']['head']['ref']`) remain outside coverage.
- **File-level `NSA-GHA-02` heuristics:** `scan_github_workflows` checks file-level substring presence of `permissions:` rather than parsing per-job YAML structure, so job-level permission overrides (or `permissions:` inside comments) are not distinguished, and broad per-scope permissions other than `permissions: write-all` are not flagged.
- **Extension-scoped secret scanning:** `NSA-SEC-01` inspects only `SCAN_CODE_EXTS` (`.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`, `.py`, `.php`, `.jsp`, `.go`, `.rs`, `.sh`, `.bash`, `.ps1`, matched case-insensitively) and skips test/fixture paths and dot-directories. Secrets placed in `.env`, `.json`, `.yml`, `.toml`, or `.md` files are not detected (documented in [`docs/MONITORING.md`](../MONITORING.md)).
- **Working-tree only (no Git history scan):** Even in `--mode pre-push`, only current working-tree files are scanned; secrets committed and removed in earlier commits require history inspection ([`docs/ROLLBACK.md`](../ROLLBACK.md)).
- **Diff filtering boundary:** `--git-diff` first validates the base ref (rejecting empty/whitespace-padded values, control characters, and leading `-`/`^`) and resolves it to an immutable 40/64-hex commit OID via `git rev-parse --verify --quiet --end-of-options <ref>^{commit}`. It then combines the committed changes from `git diff --name-only -z --relative --diff-filter=ACMRTUXB --ignore-submodules=none --no-ext-diff --no-textconv --end-of-options <rev_expr> --` with the uncommitted and untracked files from `git status --porcelain -z -uall --no-renames --ignore-submodules=none -- .`, both relative to `--repo`, preventing Git argument injection and external diff/textconv side effects while covering subfolders of a Git repository, non-ASCII names, names with spaces, and new untracked folders. Names are compared without regard to letter case or Unicode form, and a changed submodule or nested repository selects every file inside it. If either Git command fails, the scan exits `2` instead of passing. Git always reads the repository that contains `--repo`: the `GIT_DIR`, `GIT_WORK_TREE`, `GIT_COMMON_DIR`, and `GIT_INDEX_FILE` values that Git sets for hooks are ignored. Files that Git ignores are not selected, and neither are uncommitted edits hidden with `git update-index --assume-unchanged` or `--skip-worktree`, so a full scan can report a finding in those files that `--git-diff` does not. Deleting a lockfile does not select an unchanged `package.json`. `--verify-rim` always checks every entry declared in the RIM manifest as well as all live `_rim_targets()` files.

### Revisit Triggers

- Revisit the lightweight YAML helpers to close remaining gaps in `NSA-GHA-02` (per-job permission scopes and comment filtering) and exotic YAML/expression forms (anchors/aliases or bracket-key indexing), preferring a minimal pure-stdlib parser before introducing optional third-party extras.
- Revisit `SCAN_CODE_EXTS` and dot-file handling if secret scanning is expanded to cover configuration formats (`.env`, `.toml`, `.yaml`, `.json`) without creating excessive false positives.
