# Business Plan & Unit Economics

`cicd-prescan-guard` is a free security scanner that checks a repository before code is pushed or merged. It earns no money and has no servers to pay for. The main cost is maintainer time.

**Biggest problem today:** the fixes are not published. On 2026-12-03 (UTC), public `main` was at `ae5535d`, 6 commits behind the local code at `be373e3`. Publishing comes first ([section 5](#5-priorities)).

Every figure here was checked on 2026-12-03 (UTC), with the local code at `be373e3`. Weekly numbers and the commands behind them are in [EOS-SCORECARD.md](EOS-SCORECARD.md).

- **Observed:** read in the code, or seen when the command was run.
- **Inferred:** a reasonable conclusion that nobody has tested.
- **Unverified:** no evidence yet.

## 1. Who it is for

The README names developers, founders, and small teams ([README.md](../../README.md), line 5). No user has been interviewed, so demand for each group is **Unverified**. What the code does for them is **Observed**.

| Customer | What they need | What they use |
| --- | --- | --- |
| Solo developer or founder | Stop a risky push before it leaves their machine | Pre-push hook: [install_prescan_guard.py](../../install_prescan_guard.py) |
| Small team on GitHub | Check every pull request without a paid service | GitHub Action: [action.yml](../../action.yml) |
| Open-source maintainer | Notice when a CI workflow or `package-lock.json` was changed | File fingerprints: `generate_rim` and `verify_rim` in [prescan_guard.py](../../prescan_guard.py) |

**Not a good fit (Observed):** teams that need secrets found in `.env` files or old commits, or workflow checks for a CI system other than GitHub Actions. [MONITORING.md](../MONITORING.md) section 3 lists the scanner's limits.

## 2. Pricing

| Question | Answer | Evidence |
| --- | --- | --- |
| What does it cost? | Nothing. The license is MIT. | Observed: [LICENSE](../../LICENSE) |
| Is there a paid plan? | No. There is no billing, account, or license-key code. | Observed: `prescan_guard.py`, `install_prescan_guard.py`, `action.yml` |
| Could the scanner become paid later? | Not without breaking a promise. The README says "Free forever for personal, open-source, and commercial use." | Observed: [README.md](../../README.md), line 103 |

Any paid offer, such as support, would be a new decision for the owner. None has been made.

## 3. Unit economics

| Item | Amount | Evidence |
| --- | --- | --- |
| Revenue per user | $0 | Observed: no way to pay exists |
| Maintainer's cost per scan | $0 | Observed: scans run on the user's machine or CI runner, and the scanner makes no network calls |
| User's time per scan | About 55 ms (median) for this repository, which had 19 tracked files | Observed on one Mac; 1 of 40 scans took 1.5 seconds. Larger repositories are Unverified |
| CI time per change to `main` | 11 seconds | Observed: one run, at `ae5535d` |
| CI bill | $0 | Inferred: GitHub does not normally charge public repositories for standard runners. No bill was checked |
| Maintainer time | Unknown | Unverified: nobody tracks it |

Profit margin and customer payback time do not apply, because there is no revenue and no advertising spend. The spending rule is simple: **add no server, paid service, or runtime dependency.** A test enforces the dependency part (`test_repo_packaging_action_and_self_scan_are_valid`). The rest is policy.

## 4. Risks

| ID | Risk | Evidence | Response |
| --- | --- | --- | --- |
| R-01 | Public users run old code. It misses at least one form of a critical workflow attack (`NSA-GHA-03`), and it blocks every push for anyone whose existing hook contains only comments. | Observed: both reproduced at `ae5535d`, both fixed at `be373e3` | P-1 |
| R-02 | A new user who copies the README's GitHub Action sample fails their first scan. The sample uses `@main`, which the scanner reports as `NSA-GHA-01`. | Observed: 1 high finding and exit code `1` in a local scan. It was not run on GitHub | P-2 |
| R-03 | On public `main`, `--git-diff` can pass code that a full scan fails. It is off by default in both the hook and the Action. | Observed: at `be373e3` it skipped a file in a new, untracked folder, and a changed file when `--repo` pointed to a subfolder of the Git repository. Both are fixed in the local code, with tests ([ADR-001](../adrs/ADR-001-zero-dependency-static-stdlib-scanner.md)) | P-1 |
| R-04 | Someone who finds a way around the scanner has no private way to report it on GitHub. | Observed: private vulnerability reporting is off | P-4 |
| R-05 | Users may think the NSA or CISA endorses the tool. The README does not say it is independent. | Inferred | Add one sentence to the README |
| R-06 | One person maintains the project. | Observed: all 7 commits up to `be373e3` have one author | Keep [ROLLBACK.md](../ROLLBACK.md) current so someone else can step in |
| R-07 | Real usage cannot be counted, because the scanner sends no data. | Observed: no network code | Accept it. Tracking users would break the offline promise |

## 5. Priorities

Do these in order. All except P-3 were open on 2026-12-03 (UTC).

| ID | Do this | Done when |
| --- | --- | --- |
| P-1 | Publish the local commits to `main`. The owner must approve the push. | K-02 is `0` and K-01 is green |
| P-2 | Replace `@main` in the README sample with the full commit SHA from P-1. | K-07 is `0` |
| P-3 | **Done in the local code.** Make `--git-diff` catch both cases in R-03, and add a test for each. P-1 publishes it. | K-08 is `1` and both tests pass |
| P-4 | Turn on private vulnerability reporting in the GitHub settings. | K-09 is `true` |
| P-5 | Tag a first release. The README tells people to pin to one, and none exists. | K-10 is at least `1` |
