# Rollback Runbook

How to undo a bad change to `cicd-prescan-guard`, and how to get the fix to the people who run it.

There is no server, database, or package-registry release to roll back. People run the code straight from this repository, so **a rollback is a revert on `main`**.

**If a secret was committed, start with [section 5](#5-if-a-secret-was-committed).** A revert does not remove it.

## 1. Who gets the rollback

| How they run it | When the revert reaches them | What they must do |
| --- | --- | --- |
| Action at `@main` | Their next workflow run | Nothing |
| Workflow from `--with-workflow` or `examples/nsa-prescan.yml` | Their next workflow run (it checks out the default branch) | Nothing |
| Action pinned to a commit SHA | Never | Change the pin to a good commit |
| Local `pre-push` hook | Never (the hook runs its own copy of the scanner) | Re-run the installer ([section 4](#4-fix-or-remove-a-local-hook)) |

Nothing notifies the last two groups. Open a GitHub issue that names the bad commit and the good one ([section 3](#3-check-it-then-ship-it) has the command).

## 2. Revert the bad change

Find the last commit that passed CI on `main`:

```bash
gh run list --workflow ci.yml --branch main --status success --limit 5
```

Then revert on a new branch. Set `BAD` to the commit you want to undo; `origin/main` is the newest one. Run every block in this section and the next in the same shell. `BAD` holds the full commit SHA, so it still names the bad commit after `main` moves.

```bash
git fetch origin
BAD=$(git rev-parse --verify origin/main)
git switch -c rollback origin/main
if git rev-parse --verify --quiet "$BAD^" > /dev/null; then
  git revert --no-edit "$BAD"
else
  echo "Stopped: this is the first commit. Reverting it deletes every file."
  false
fi
```

- **If it stopped:** there is no earlier version to go back to. Fix the bug in a new commit instead.
- **Merge commit:** add `-m 1` to `git revert`.
- **Never force-push `main`** to roll back. Commit SHAs that people have pinned could stop resolving.

## 3. Check it, then ship it

Run the same checks as CI. Every command must succeed.

```bash
python3 -B -m py_compile prescan_guard.py install_prescan_guard.py tests/test_prescan_guard.py &&
python3 -B -m unittest discover -s tests &&
python3 -B prescan_guard.py --repo . --mode full --strict
```

A broken scanner can also pass everything, so confirm it still catches a bad workflow. This must print an `NSA-GHA-02` finding:

```bash
T=$(mktemp -d)
mkdir -p "$T/.github/workflows"
printf 'on: push\njobs: {}\n' > "$T/.github/workflows/bad.yml"
python3 -B prescan_guard.py --repo "$T" --strict | grep NSA-GHA-02 && rm -r "$T"
```

Push the `rollback` branch, open a pull request, and merge it once its checks pass. `gh pr checks` waits for them and stops at the first failure, so nothing is merged after a red check. If it says no checks were reported yet, wait a few seconds and run the last two lines again.

```bash
git push -u origin rollback
gh pr create --base main --head rollback --fill
gh pr checks rollback --watch --fail-fast &&
gh pr merge rollback --merge
```

Then check that CI also passed on the new `main`. This stores the new `main` commit as `GOOD`. If CI is still running, wait and run the block again.

```bash
git fetch origin
GOOD=$(git rev-parse --verify origin/main)
CI=$(gh run list --workflow ci.yml --commit "$GOOD" --limit 1 --json conclusion --jq '.[0].conclusion')
if [ "$CI" = success ]; then
  echo "CI passed on main at $GOOD"
else
  echo "Not yet: CI on main at $GOOD is '${CI:-still running}'. Wait, then run this block again."
  false
fi
```

Finally, tell the people the revert does not reach ([section 1](#1-who-gets-the-rollback)). This opens the issue with both full commit SHAs. It stops without opening anything if `BAD` or `GOOD` is not set.

```bash
if [ -n "$BAD" ] && [ -n "$GOOD" ]; then
  gh issue create --title "Scanner rollback: do not use commit $(git rev-parse --short "$BAD")" --body "Commit $BAD broke the scanner. Use commit $GOOD or newer.

- Action pinned to a commit SHA: change the pin to $GOOD.
- Local pre-push hook: check out $GOOD, then run python3 install_prescan_guard.py /path/to/your/repo again.
- Action at @main, or the example workflow: nothing to do."
else
  echo "Stopped: set BAD (section 2) and GOOD (the CI check above) first."
  false
fi
```

## 4. Fix or remove a local hook

**To replace a bad scanner copy,** run the installer from a good checkout of this repository. It keeps any hook you had before.

```bash
python3 install_prescan_guard.py /path/to/your/repo
```

**To remove the guard** and put back the hook you had before:

```bash
REPO=/path/to/your/repo
HOOKS=$(git -C "$REPO" rev-parse --path-format=absolute --git-path hooks)
COMMON=$(git -C "$REPO" rev-parse --path-format=absolute --git-common-dir)
if grep -q CICD_PRESCAN_GUARD_V1 "$HOOKS/pre-push"; then
  if [ -s "$HOOKS/pre-push.before-prescan-guard" ]; then
    mv -f "$HOOKS/pre-push.before-prescan-guard" "$HOOKS/pre-push"
    chmod +x "$HOOKS/pre-push"
  else
    rm -f "$HOOKS/pre-push" "$HOOKS/pre-push.before-prescan-guard"
  fi
  rm -f "$COMMON/cicd-prescan-guard.py"
fi
```

**If you use an integrity manifest (`.rim-manifest.json`, or a file passed with `--verify-rim`)** and it lists a file the rollback changed, the next scan reports `NSA-RIM-01`. Confirm the file matches the good commit, then regenerate the manifest with `--generate-rim .rim-manifest.json` and commit it with the rollback. Until then the pre-push hook and the action block with `NSA-RIM-01`. `--no-verify-rim` skips the check only for a scan you run by hand.

## 5. If a secret was committed

1. **Revoke or rotate the secret first.** This repository is public, so treat the secret as stolen.
2. **Remove it from the current files** with a normal commit.
3. **Search the history.** The scanner only reads current files, so a passing scan says nothing about old commits. This lists every commit that added or removed a matching key:

   ```bash
   git log --all -m --oneline --name-only -G'AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk_live_[A-Za-z0-9]{16,}|BEGIN (RSA |EC |OPENSSH |ENCRYPTED |DSA )?PRIVATE KEY'
   ```

   No output means no match for these key formats. Other kinds of secret need their own search.
4. **Ask the repository owner before rewriting history.** It needs a force-push, which can break pinned SHAs, and it does not reach forks or existing clones. Rotating the secret is what protects you.
