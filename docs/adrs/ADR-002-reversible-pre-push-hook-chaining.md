# ADR-002: Reversible Pre-Push Hook Chaining and Standalone Scanner Copy

- **Status:** Accepted
- **Date:** 2026-12-02
- **Applies To:** [`install_prescan_guard.py`](../../install_prescan_guard.py), [`docs/ROLLBACK.md`](../ROLLBACK.md), [`tests/test_prescan_guard.py`](../../tests/test_prescan_guard.py)

## Context

Local enforcement before `git push` catches hardcoded credentials, obsolete TLS settings, web-shell patterns, and unsafe GitHub Actions changes before they ever leave a developer's workstation. Installing a `pre-push` hook safely in arbitrary repositories has several failure modes:

1. **Destructive overwrite:** Target repositories frequently already have a `pre-push` hook (custom shell script, Python/Node script, or comment-only template). Overwriting it silently breaks existing developer workflows.
2. **Working-tree tampering:** If `.git/hooks/pre-push` executes a scanner located inside the tracked working tree, switching to an untrusted branch or PR commit could modify or disable the scanner before push.
3. **Worktree and `core.hooksPath` drift:** Hardcoding `.git/hooks/pre-push` fails in linked Git worktrees (where `.git` is a file) and ignores custom `core.hooksPath` settings.
4. **Symlink and shell-chaining hazards:** Writing through a symlinked hook path risks overwriting arbitrary files outside `.git/`, and inlining a comment-only POSIX hook inside a shell function produces a POSIX syntax error (`prescan_previous_hook() { # comment }` is invalid in `sh`).

## Decision

1. **Resolve paths via Git plumbing:** In `install()` ([`install_prescan_guard.py`](../../install_prescan_guard.py)), locate the hooks directory with `git rev-parse --path-format=absolute --git-path hooks` and the shared Git directory with `git rev-parse --path-format=absolute --git-common-dir`.
2. **Copy scanner out of the working tree:** Copy `prescan_guard.py` by value to `<git-common-dir>/cicd-prescan-guard.py` and quote both the resolved Python interpreter (`sys.executable`, stored as `prescan_installed_python`) and copied scanner path using `shlex.quote`.
3. **Find a working Python at push time:** The hook tries `prescan_installed_python`, then `python3`, then `python` on `PATH`, and uses the first that passes an isolated (`-I -S`) Python 3.11+ check. If it is not the stored interpreter, the hook prints a stderr warning naming both and asking for a re-install. If none passes, it blocks the push with exit `2` and a message naming every path tried.
4. **Fail closed on unsafe targets and ambiguous backups (`exit 2`):**
   - `_guard_targets()` refuses to proceed if `pre-push`, `pre-push.before-prescan-guard`, or `cicd-prescan-guard.py` is a symlink or a directory.
   - Use marker `# CICD_PRESCAN_GUARD_V1` (`MARK`) to distinguish fresh installs from idempotent reinstalls:
     - Fresh install (`MARK` absent): refuse if `pre-push.before-prescan-guard` already exists; otherwise preserve the existing hook text (or empty string) in `pre-push.before-prescan-guard`.
     - Reinstall (`MARK` present): require `pre-push.before-prescan-guard` to exist and re-read the preserved original hook from it so repeated installs never double-wrap.
5. **Buffer stdin and chain the legacy hook safely:**
   - Generate a `#!/bin/sh` wrapper (`chmod +x` via `| 0o111`) that captures Git's ref-update lines from stdin (`prescan_refs=$(cat) || exit 2`), runs the standalone scanner with `--repo "$(git rev-parse --show-toplevel)" --mode pre-push --strict`, and aborts the push immediately on any non-zero exit code (`1` findings or `2` runtime error) without running the legacy hook.
   - On scan pass, pipe `"$prescan_refs"` into `prescan_previous_hook "$@"`, whose body is computed by `legacy_hook_body(previous, backup)`:
     - Empty/whitespace-only hooks emit `:`.
     - POSIX shells (`sh`, `dash`, `ash`, including via `env`) and no-shebang scripts are inlined when `_has_shell_command()` finds an executable line, or emit `:` when comment-only (ensuring valid `/bin/sh -n` syntax while leaving the backup untouched).
     - Non-POSIX hooks (such as `#!/usr/bin/env python3`, `bash`, or `env -S ...`) invoke the backed-up file via its parsed, `shlex.quote`-escaped shebang interpreter and forward `"$@"`.
6. **Optional workflow scaffolding:** Keep CI workflow creation opt-in (`--with-workflow`), writing `EXAMPLE_WORKFLOW` to `.github/workflows/nsa-prescan.yml` with `permissions: contents: read` and 40-char SHA-pinned `actions/checkout` and `actions/setup-python` steps. The checkout of `DeployStarshipMatt/cicd-prescan-guard` omits `ref:` (tracking the default branch; see [ADR-003](ADR-003-composite-github-action-and-sarif-contract.md)), and any existing `nsa-prescan.yml` is overwritten without backup.

## Alternatives Considered

- **Configuring `git config core.hooksPath .githooks` by default:** Shares hooks via Git history, but would override any pre-existing per-repo `.git/hooks/*` hooks (such as `pre-commit` or `commit-msg`) and intentionally place the active gate inside the mutable working tree. (When a target repository *already* sets `core.hooksPath` into a tracked directory, `install()` honors that path; see Known Tradeoffs and Limitations below.)
- **Invoking `prescan_guard.py` from the installer checkout path or `PATH`:** Avoids stale local copies when the upstream tool updates, but breaks if the user moves/deletes the clone or switches Python virtualenvs, and exposes pushes to unreviewed changes in a mutable checkout.
- **Unconditionally executing `pre-push.before-prescan-guard` as a subprocess:** Simpler than inspecting shebangs, but fails if the original hook lacked execute bits or was empty, and still requires safe handling for missing/comment-only prior hooks.

## Consequences

### Positive

- **Reversible and idempotent:** Developers can upgrade safely by re-running `install_prescan_guard.py`, or restore their exact prior hook using the removal procedure in [`docs/ROLLBACK.md`](../ROLLBACK.md).
- **Worktree-safe with out-of-tree scanner copy:** Using `--git-common-dir` and `$(git rev-parse --show-toplevel)` lets linked worktrees share the copied scanner outside the working tree while scanning the active worktree root. Under default `.git/hooks`, both the wrapper hook and copied scanner stay outside tracked branches.
- **Preserves existing automation:** Legacy POSIX and non-POSIX hooks receive their original positional arguments (`"$@"`) and stdin ref stream once the pre-scan passes.

### Known Tradeoffs and Limitations

- **Pre-existing working-tree `core.hooksPath` exposes the wrapper to branch tampering and local-path leaks:** Because `install()` resolves the hook destination via `git rev-parse --path-format=absolute --git-path hooks`, if the target repository already sets `core.hooksPath` to a tracked directory (for example `core.hooksPath=.githooks`), the installer still places `cicd-prescan-guard.py` in `<git-common-dir>`, but writes the `pre-push` wrapper and `pre-push.before-prescan-guard` into that tracked directory with machine-local absolute interpreter (`sys.executable`) and scanner paths. Switching branches or pulling commits can therefore modify or disable the hook gate, and committing the generated wrapper leaks workstation paths and breaks other clones.
- **`--with-workflow` tracks the unpinned scanner default branch and overwrites without backup:** In `EXAMPLE_WORKFLOW`, only `actions/checkout` and `actions/setup-python` are pinned to 40-char commit SHAs; the checkout of `DeployStarshipMatt/cicd-prescan-guard` omits `ref:` and follows the default branch on every run (as noted in [ADR-003](ADR-003-composite-github-action-and-sarif-contract.md) and [`docs/ROLLBACK.md`](../ROLLBACK.md)) unless consumers pin a commit SHA manually. Furthermore, `--with-workflow` writes `.github/workflows/nsa-prescan.yml` directly via `write_text()`, overwriting any existing `nsa-prescan.yml` without creating a backup or running `_guard_targets()` symlink/directory checks.
- **Point-in-time scanner copies do not auto-update:** Upstream bugfixes or rollbacks on `main` never propagate automatically to already-installed `.git/cicd-prescan-guard.py` copies; users must re-run the installer ([`docs/ROLLBACK.md`](../ROLLBACK.md)).
- **Interpreter fallback uses `PATH`:** When the stored `sys.executable` is gone or older than 3.11, the hook runs the scanner with whichever `python3`/`python` comes first on the developer's `PATH` (an activated virtualenv wins). The scanner is stdlib-only, so any Python 3.11+ gives the same result, but a `PATH` that lists a writable or repository-relative directory first could substitute the interpreter. Each fallback push prints a warning until the installer is re-run.
- **Full working-tree scan on `pre-push`:** The generated hook invokes `--mode pre-push --strict` without `--git-diff`, which omits `NSA-SUP-01` missing-lockfile medium warnings (only active in `pr`/`full`) and does not inspect prior commits in Git history ([`docs/MONITORING.md`](../MONITORING.md)).
- **Shell-function inlining semantics:** Inlined POSIX hooks execute inside `prescan_previous_hook()` in `/bin/sh`; hooks that rely on bash-specific extensions without a `#!/usr/bin/env bash` or `#!/bin/bash` shebang may fail under strict `/bin/sh`.

### Revisit Triggers

- Revisit `core.hooksPath` handling to warn or fail closed (unless explicitly opted in) whenever `git rev-parse --path-format=absolute --git-path hooks` resolves inside the repository working tree (`--show-toplevel`).
- Revisit `--with-workflow` to guard against overwriting an existing `.github/workflows/nsa-prescan.yml` (or symlink) without backup and to allow pinning `DeployStarshipMatt/cicd-prescan-guard` to a 40-char commit SHA.
- Revisit stdin/diff integration if users need the `pre-push` hook to inspect pushed commit ranges (`$prescan_refs`) or `--git-diff` rather than only the working tree.
- Revisit interpreter discovery if the `PATH` fallback (`python3`, `python`) picks the wrong interpreter in practice, for example on Windows where `python3` can be a Microsoft Store alias.
