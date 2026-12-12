# Go-To-Market Plan

How people will find `cicd-prescan-guard`, try it, and keep using it.

**Do not promote it yet.** Public `main` is 17 commits behind the local code, and the README's GitHub Action sample fails the scanner's own check. Finish the [launch checklist](#2-launch-checklist) first.

Every figure here was checked on 2026-12-03 (UTC), with the local code at `c40ac45` and public `main` at `ae5535d`.

- **Observed:** read in the code, or seen when the command was run.
- **Inferred:** a reasonable conclusion that nobody has tested.
- **Unverified:** no evidence yet.

## 1. Position

> A free scanner that stops a risky `git push` before it leaves your machine, and checks the same rules on every pull request.

[BUSINESS-PLAN.md](BUSINESS-PLAN.md) section 1 covers who it is for and who it does not suit. Whether those people want it is **Unverified**, because no user has been interviewed.

| Why someone would pick it | Evidence |
| --- | --- |
| Nothing else to install. It needs Python 3.11 or newer, plus Git for the push check. | Observed: `dependencies = []` in [pyproject.toml](../../pyproject.toml) |
| Code stays private. The scanner makes no network calls. | Observed: no network code in [prescan_guard.py](../../prescan_guard.py) |
| It keeps the push hook you already have. | Observed: [ADR-002](../adrs/ADR-002-reversible-pre-push-hook-chaining.md) and its tests |
| It is free, including for commercial use. | Observed: [LICENSE](../../LICENSE) |

Other scanners cover more. [ADR-001](../adrs/ADR-001-zero-dependency-static-stdlib-scanner.md) names gitleaks, semgrep, and actionlint as having broader rules. Compete on easy setup, not on coverage.

## 2. Launch checklist

Promotion starts when every row is done. The P and R numbers come from [BUSINESS-PLAN.md](BUSINESS-PLAN.md), and the K numbers from [EOS-SCORECARD.md](EOS-SCORECARD.md).

| Step | Why it comes first | Now (Observed) | Done when |
| --- | --- | --- | --- |
| Publish the local commits (P-1). The owner must approve the push. | New users would get old code with known bugs | 17 commits behind (the commit that adds this page makes 18) | K-02 is `0` and K-01 is green |
| Fix the README's GitHub Action sample (P-2) | Copying it fails a new user's first scan | 1 high finding | K-07 is `0` |
| Turn on private vulnerability reporting (P-4) | Anyone who finds a way around the scanner needs a private way to say so | Off | K-09 is `true` |
| Tag a first release (P-5) | The README tells users to pin to one | None exist | K-10 is at least `1` |
| Say in the README that the NSA and CISA do not endorse the tool (R-05) | The README's opening line could be read as a government product | Not stated | The sentence is in the README |

## 3. Channels

All of these are free. Nobody has tested whether any of them brings users, so results are **Unverified**.

| Channel | What exists today (Observed) | Next step after launch |
| --- | --- | --- |
| GitHub search | A public repository with a description and 6 topics | Replace the description with the one in [MARKETING-PLAYBOOK.md](MARKETING-PLAYBOOK.md) section 3 |
| GitHub Marketplace | [action.yml](../../action.yml) has a name, description, and icon. There is no release to list | Read GitHub's current listing rules, then decide |
| Companion project | Our README links to [font-worm-guard](https://github.com/DeployStarshipMatt/font-worm-guard). Its README does not link back | Add the link back |
| Users' own repositories | `install_prescan_guard.py --with-workflow` adds a workflow that names this project, so teammates see it. The file passes the scanner, but nobody has run it on GitHub | Run it once on GitHub before recommending it |
| One launch post | Not written or posted. No community account is recorded in this repository | The owner picks where to post the draft in [MARKETING-PLAYBOOK.md](MARKETING-PLAYBOOK.md) section 3 |

**Not planned:** paid ads, because there is no revenue to pay for them, and email campaigns, because the tool collects no addresses.

## 4. Funnel

The scanner sends no data, so GitHub's counts are the only usage numbers. The repository was created on 2026-12-03 (UTC), the day of this baseline, and GitHub's traffic counts arrive late. Read the zeros as "too early to tell."

| Stage | Question | Number | Baseline |
| --- | --- | --- | --- |
| Acquisition | Do people find it? | Unique visitors in 14 days | 0 (Observed) |
| Activation | Does the first try work? | K-07: findings in the README sample | 1 high (Observed) |
| Retention | Do they keep using it? | Cannot be measured without tracking users | Unverified |
| Referral | Do they tell others? | Sites that send visitors; stars and forks (K-12) | None; 0 and 0 (Observed) |
| Revenue | Do they pay? | Does not apply. The tool is free | $0 (Observed) |

The scorecard already has commands for the K numbers. These two cover the rest. Run them from the repository root with a signed-in `gh` that has push access:

```bash
# Unique visitors in the last 14 days
gh api 'repos/{owner}/{repo}/traffic/views' --jq .uniques

# Sites that sent visitors (prints nothing when there are none)
gh api 'repos/{owner}/{repo}/traffic/popular/referrers' --jq '.[].referrer'
```

## 5. When to change course

These rules are proposed. The owner has not approved them. Check them 14 days after the launch post, because GitHub shows only the last 14 days of traffic.

| If this happens | Do this |
| --- | --- |
| Fewer than 10 unique visitors | Try one more place to post. If that also fails, stop promoting and only maintain the tool |
| 10 or more visitors, but no stars, forks, or issues | Ask someone new to follow the README while you watch, then fix where they get stuck |
| 3 or more issues about false alarms | Fix those rules before promoting again |
