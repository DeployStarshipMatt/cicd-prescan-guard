# Marketing Playbook

What to say about `cicd-prescan-guard`, how to show it working, and how to answer people.

**Do not post anything until the launch checklist in [GTM-PLAN.md](GTM-PLAN.md) section 2 is done.** The owner approves every post.

Claims were checked on 2026-12-03 (UTC), with the local code at `c40ac45`. **Observed** means read in the code or seen when run.

## 1. What you can say

| Say this | Not this | Why (Observed) |
| --- | --- | --- |
| "Its rules point to public NSA and CISA guidance" | "NSA-approved" or "CISA-certified" | Each rule in [prescan_guard.py](../../prescan_guard.py) links to its source. Nothing shows an endorsement |
| "Catches 9 kinds of risky code and settings" | "Keeps you safe from supply-chain attacks" | There are 9 rules, and [SECURITY.md](../../SECURITY.md) says a clean pass is not a guarantee |
| "Finds some API keys and private keys in source files" | "Finds all your secrets" | It does not read `.env` files or old commits ([MONITORING.md](../MONITORING.md) section 3) |
| "Scans this small repository in well under a second" | "Always under 150 ms" | The median was about 55 ms, but 1 of 40 scans took 1.5 seconds ([BUSINESS-PLAN.md](BUSINESS-PLAN.md) section 3) |
| "Writes its findings as a SARIF 2.1.0 report" | "Shows up in your Security tab" | Users must add their own upload step ([ADR-003](../adrs/ADR-003-composite-github-action-and-sarif-contract.md)) |

Do not claim any number of users. None is known.

## 2. The demo

This is the best thing to show. It takes a workflow that a stranger could hijack through a pull request title, blocks the push, then lets the fixed version through. It uses temporary folders and contacts no server.

Run it from the repository root:

```bash
D=$(mktemp -d)
R=$(mktemp -d)
git init -q --bare "$R"
git init -q "$D"
git -C "$D" remote add origin "$R"
mkdir -p "$D/.github/workflows"
save_and_push() {
  git -C "$D" add -A
  git -C "$D" -c user.name=demo -c user.email=demo@example.com commit -q -m "$1"
  git -C "$D" push -q origin HEAD && echo "PUSHED" || echo "BLOCKED"
}

python3 install_prescan_guard.py "$D"

# 1. Unsafe: the pull request title becomes part of a shell command
cat > "$D/.github/workflows/build.yml" <<'YAML'
on: pull_request
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.pull_request.title }}"
YAML
save_and_push "unsafe workflow"

# 2. Fixed: the title is passed as plain text
cat > "$D/.github/workflows/build.yml" <<'YAML'
on: pull_request
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - env:
          TITLE: ${{ github.event.pull_request.title }}
        run: echo "$TITLE"
YAML
save_and_push "safe workflow"
```

Expect one critical `NSA-GHA-04` finding and `BLOCKED`, then a `PASS` and `PUSHED`. **Observed** with both the local code and public `main` (`ae5535d`).

## 3. Ready-to-use text

**GitHub description:**

> Free scanner that checks GitHub Actions workflows and source code for risky patterns before you push. Runs offline on Python 3.11+. MIT license. Not endorsed by the NSA or CISA.

**Launch post:**

> I made a free tool that checks your repository before `git push`. It looks for problems like GitHub Actions workflows that a stranger's pull request could hijack, actions that aren't pinned to an exact commit, and API keys in source files.
>
> It runs on your own machine and needs only Python 3.11 and Git. It sends nothing anywhere. The rules point to public NSA and CISA guidance, but neither agency endorses it.
>
> It won't catch everything, and the docs list what it misses. If it blocks something it shouldn't, please open an issue.

Add two links: the repository, and [MONITORING.md](../MONITORING.md) for the limits.

## 4. Answering people

GitHub issues are the only contact channel in this repository. There is no mailing list.

| Someone says | What to do |
| --- | --- |
| "It blocked my push and I don't know why" | Ask for the rule ID and the finding line, then explain the fix. Do not tell them to skip the check |
| "This is a false alarm" | Ask for a small example with no real secrets. Fix the rule and add a test for it |
| "I found a way around it" | Keep the details out of public comments. Ask for a private report, and follow [SECURITY.md](../../SECURITY.md) |
| "How do I remove it?" | Send them to [ROLLBACK.md](../ROLLBACK.md) section 4 |
| "Does it work with GitLab?" | The scanner runs on any Git repository, but its workflow rules only read GitHub Actions files |
