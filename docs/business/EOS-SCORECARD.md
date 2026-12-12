# Weekly EOS Scorecard

One page to check each week: is `cicd-prescan-guard` healthy, and can people rely on it?

**Result on 2026-12-03 (UTC), at `be373e3`:** 6 green, 5 red, 1 not measurable. The plan for each red item is in [BUSINESS-PLAN.md](BUSINESS-PLAN.md), section 5.

## 1. Who owns what

Every commit up to `be373e3` has the same author, so the maintainer holds every seat today.

| Seat | Accountable for | Numbers |
| --- | --- | --- |
| Product | The scanner works and catches what it claims to | K-03 to K-06, K-08 |
| Release and security | Users get fixes, and problems can be reported | K-01, K-02, K-09 to K-11 |
| Growth | New users succeed on the first try | K-07, K-12 |

## 2. Scorecard

All baselines are **Observed**: the commands in section 3 produced them. K-12 counts are Observed too, but what they say about real usage is **Unverified**.

| ID | Number | Target | Baseline | Status |
| --- | --- | --- | --- | --- |
| K-01 | Latest CI run on public `main` | success | success (the only run so far, at `ae5535d`) | Green |
| K-02 | Local commits missing from public `main` | 0 | 6 at `be373e3` (the commit that adds this page makes 7) | **Red** |
| K-03 | Tests passing | all | 29 of 29 | Green |
| K-04 | Findings when the scanner checks this repository | 0 | 0 | Green |
| K-05 | Median scan time for this repository | under 150 ms ([README.md](../../README.md), line 15) | about 55 ms (1 of 40 scans took 1.5 seconds) | Green |
| K-06 | Runtime dependencies | 0 | 0 | Green |
| K-07 | Findings in the README's GitHub Action sample | 0 | 1 high (`NSA-GHA-01`) | **Red** |
| K-08 | Exit code when `--git-diff` meets a bad file in a new folder | `1` (caught) | `1` (caught; it was `0` at `be373e3`) | Green |
| K-09 | Private vulnerability reporting | on (`true`) | off (`false`) | **Red** |
| K-10 | Published releases | at least 1 | 0 | **Red** |
| K-11 | Open GitHub issues | 0 | 0 | Green |
| K-12 | Stars, forks, and unique cloners in 14 days | no target yet | 0, 0, and 0 | Not measurable |

**Read K-11 and K-12 with care.** The GitHub repository was created on 2026-12-03 (UTC), the day of this baseline. Zero issues may only mean that nobody has tried the tool, and GitHub's traffic counts arrive late.

## 3. How to measure

Run these from the repository root. K-01, K-02, and K-09 to K-12 need internet access. All of those except K-02 also need a signed-in `gh`, and the K-12 clone count needs push access. If a command cannot run, record that number as **Unverified**, not green.

```bash
# K-01: latest CI run on public main
gh run list --workflow ci.yml --branch main --limit 1

# K-02: local commits missing from public main
PUBLIC=$(git ls-remote origin refs/heads/main | cut -f1)
git rev-list --count "$PUBLIC"..HEAD

# K-03 and K-04: tests, then a scan of this repository
python3 -B -m unittest discover -s tests
python3 -B prescan_guard.py --repo . --mode full --strict

# K-05: median and slowest of 20 scans, in milliseconds
python3 -B - <<'PY'
import statistics, subprocess, sys, time
times = []
for _ in range(20):
    start = time.perf_counter()
    subprocess.run([sys.executable, "-B", "prescan_guard.py", "--repo", ".", "--strict"], capture_output=True, check=True)
    times.append((time.perf_counter() - start) * 1000)
print("median", round(statistics.median(times)), "slowest", round(max(times)))
PY

# K-06: runtime dependencies (expect an empty list)
grep '^dependencies' pyproject.toml

# K-07: scan the README's GitHub Action sample
T=$(mktemp -d)
mkdir -p "$T/.github/workflows"
{ echo 'on: pull_request'; sed -n '/^permissions:/,/sarif-file:/p' README.md; } > "$T/.github/workflows/sample.yml"
python3 -B prescan_guard.py --repo "$T" --mode pr --strict || true

# K-08: diff scan of a bad file in a new folder (1 = caught, 0 = missed)
D=$(mktemp -d)
git -C "$D" init -q
git -C "$D" -c user.name=probe -c user.email=probe@example.com commit -q --allow-empty -m start
mkdir "$D/new"
echo 'get(url, verify=False)' > "$D/new/app.py"
K08=0
python3 -B prescan_guard.py --repo "$D" --strict --git-diff HEAD || K08=$?
echo "K-08 exit code: $K08"

# K-09 to K-12: GitHub settings and activity (K-10 and K-11 print nothing when the count is 0)
gh api 'repos/{owner}/{repo}/private-vulnerability-reporting' --jq .enabled
gh release list
gh issue list --state open
gh repo view --json stargazerCount,forkCount
gh api 'repos/{owner}/{repo}/traffic/clones' --jq .uniques
```

## 4. Weekly routine

This is policy. No code enforces it.

1. Run the commands and update the baselines, the date, and the commit.
2. For each red number, check that [BUSINESS-PLAN.md](BUSINESS-PLAN.md) has a priority for it. If it does not, add one.
3. If K-01, K-03, or K-04 is red, stop other work and follow [ROLLBACK.md](../ROLLBACK.md).
