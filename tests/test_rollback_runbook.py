"""Run the shell blocks in docs/ROLLBACK.md against scratch Git repositories.

The revert, pull-request merge, CI check and user notice steps are executed exactly as
written in the runbook. A local bare repository stands in for GitHub, and a fake `gh`
on PATH records every call. Its `pr merge` writes the merge commit inside the bare
repository, the way GitHub does, so the maintainer's clone only sees it after a fetch.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNBOOK = ROOT / "docs" / "ROLLBACK.md"

FAKE_GH = """\
import json
import os
import subprocess
import sys

args = sys.argv[1:]
with open(os.environ["FAKE_GH_LOG"], "a", encoding="utf-8") as log:
    log.write(json.dumps(args) + "\\n")
if args[:2] == ["pr", "checks"]:
    sys.exit(int(os.environ.get("FAKE_GH_CHECKS_EXIT", "0")))
if args[:2] == ["pr", "merge"]:
    def origin_git(*git_args):
        return subprocess.run(
            ["git", "-C", os.environ["FAKE_GH_ORIGIN"], *git_args], check=True, capture_output=True, text=True
        ).stdout.strip()

    merged = origin_git("commit-tree", "rollback^{tree}", "-p", "main", "-p", "rollback", "-m", "Merge pull request")
    origin_git("update-ref", "refs/heads/main", merged)
if args[:2] == ["run", "list"]:
    print(os.environ.get("FAKE_GH_CI_CONCLUSION", ""))
"""


def runbook_bash_blocks() -> list[str]:
    blocks: list[str] = []
    current: list[str] | None = None
    for line in RUNBOOK.read_text(encoding="utf-8").splitlines():
        if current is None:
            if line.strip() == "```bash":
                current = []
        elif line.strip() == "```":
            blocks.append("\n".join(current) + "\n")
            current = None
        else:
            current.append(line)
    return blocks


def runbook_block(marker: str) -> str:
    found = [block for block in runbook_bash_blocks() if marker in block]
    if len(found) != 1:
        raise AssertionError(f"expected one ```bash block containing {marker!r} in {RUNBOOK}, found {len(found)}")
    return found[0]


REVERT = runbook_block("git revert --no-edit")
SHIP = runbook_block("gh pr create")
CI_CHECK = runbook_block("gh run list --workflow ci.yml --commit")
NOTICE = runbook_block("gh issue create")


class TestRollbackRunbook(unittest.TestCase):
    def setUp(self) -> None:
        if shutil.which("bash") is None or shutil.which("git") is None:
            self.skipTest("bash and git are required to run the rollback runbook")
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.origin = self.tmp / "origin.git"
        self.seed = self.tmp / "seed"
        self.work = self.tmp / "work"
        self.log = self.tmp / "gh-calls.jsonl"
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir()
        gh = bin_dir / "gh"
        gh.write_text(f"#!{sys.executable}\n{FAKE_GH}", encoding="utf-8")
        gh.chmod(0o755)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "FAKE_GH_")) and k not in {"BAD", "GOOD", "CI"}}
        self.env.update(
            PATH=f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
            GIT_CONFIG_GLOBAL=os.devnull,
            GIT_CONFIG_NOSYSTEM="1",
            GIT_AUTHOR_NAME="Test User",
            GIT_AUTHOR_EMAIL="test@example.com",
            GIT_COMMITTER_NAME="Test User",
            GIT_COMMITTER_EMAIL="test@example.com",
            FAKE_GH_LOG=str(self.log),
            FAKE_GH_ORIGIN=str(self.origin),
        )

    def git(self, repo: Path, *args: str) -> str:
        return subprocess.run(
            ["git", "-C", str(repo), *args], env=self.env, check=True, capture_output=True, text=True
        ).stdout.strip()

    def commit(self, text: str, message: str) -> str:
        (self.seed / "prescan_guard.py").write_text(text, encoding="utf-8")
        self.git(self.seed, "add", "prescan_guard.py")
        self.git(self.seed, "commit", "-q", "-m", message)
        return self.git(self.seed, "rev-parse", "HEAD")

    def publish(self) -> None:
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(self.origin)], env=self.env, check=True)
        subprocess.run(["git", "init", "-q", "-b", "main", str(self.seed)], env=self.env, check=True)
        self.git(self.seed, "remote", "add", "origin", str(self.origin))

    def push_and_clone(self) -> None:
        self.git(self.seed, "push", "-q", "origin", "main")
        subprocess.run(["git", "clone", "-q", str(self.origin), str(self.work)], env=self.env, check=True)

    def good_then_bad(self) -> tuple[str, str]:
        self.publish()
        good = self.commit("SCANNER = 'good'\n", "good scanner")
        bad = self.commit("SCANNER = 'broken'\n", "bad scanner")
        self.push_and_clone()
        return good, bad

    def run_blocks(self, *blocks: str, **extra_env: str) -> subprocess.CompletedProcess[str]:
        # Same shell for every block, and stop at the first block that fails (as a maintainer would).
        script = "".join(f"{{\n{block}}} || exit $?\n" for block in blocks)
        return subprocess.run(
            ["bash", "-c", script],
            cwd=self.work,
            env={**self.env, **extra_env},
            capture_output=True,
            text=True,
            timeout=120,
        )

    def gh_calls(self) -> list[list[str]]:
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]

    def origin_main(self) -> str:
        return self.git(self.origin, "rev-parse", "main")

    def tree(self, repo: Path, rev: str) -> str:
        return self.git(repo, "rev-parse", f"{rev}^{{tree}}")

    def test_full_rollback_reverts_merges_and_names_bad_and_good_commits(self) -> None:
        good, bad = self.good_then_bad()

        result = self.run_blocks(REVERT, SHIP, CI_CHECK, NOTICE, FAKE_GH_CI_CONCLUSION="success")

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        fixed = self.origin_main()
        self.assertNotEqual(fixed, bad)
        self.assertEqual(self.tree(self.origin, fixed), self.tree(self.origin, good))
        self.assertEqual(self.git(self.origin, "rev-parse", f"{fixed}^1"), bad)
        self.assertEqual(self.git(self.origin, "rev-parse", f"{fixed}^2"), self.git(self.origin, "rev-parse", "rollback"))
        self.assertIn(f"CI passed on main at {fixed}", result.stdout)

        calls = self.gh_calls()
        self.assertEqual([call[:2] for call in calls], [["pr", "create"], ["pr", "checks"], ["pr", "merge"], ["run", "list"], ["issue", "create"]])
        self.assertEqual(calls[0][2:], ["--base", "main", "--head", "rollback", "--fill"])
        self.assertEqual(calls[1][2:], ["rollback", "--watch", "--fail-fast"])
        self.assertEqual(calls[2][2:], ["rollback", "--merge"])
        self.assertEqual(calls[3][calls[3].index("--commit") + 1], fixed)
        issue = calls[4]
        title = issue[issue.index("--title") + 1]
        body = issue[issue.index("--body") + 1]
        self.assertIn(bad[:7], title)
        self.assertIn(f"Commit {bad} broke the scanner. Use commit {fixed} or newer.", body)
        self.assertIn(f"change the pin to {fixed}", body)
        self.assertIn(f"check out {fixed}, then run python3 install_prescan_guard.py", body)

    def test_red_pull_request_checks_stop_the_merge(self) -> None:
        _, bad = self.good_then_bad()

        result = self.run_blocks(REVERT, SHIP, CI_CHECK, NOTICE, FAKE_GH_CHECKS_EXIT="1", FAKE_GH_CI_CONCLUSION="success")

        self.assertNotEqual(result.returncode, 0)
        self.assertEqual([call[:2] for call in self.gh_calls()], [["pr", "create"], ["pr", "checks"]])
        self.assertEqual(self.origin_main(), bad)

    def test_ci_check_on_main_stops_until_ci_passes(self) -> None:
        _, bad = self.good_then_bad()
        shipped = self.run_blocks(REVERT, SHIP)
        self.assertEqual(shipped.returncode, 0, shipped.stdout + shipped.stderr)
        fixed = self.origin_main()

        for conclusion, shown in (("", "'still running'"), ("failure", "'failure'"), ("cancelled", "'cancelled'")):
            with self.subTest(conclusion=conclusion):
                result = self.run_blocks(CI_CHECK, NOTICE, BAD=bad, FAKE_GH_CI_CONCLUSION=conclusion)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"Not yet: CI on main at {fixed} is {shown}", result.stdout)
        self.assertNotIn(["issue", "create"], [call[:2] for call in self.gh_calls()])

    def test_notice_opens_nothing_until_both_commits_are_set(self) -> None:
        _, bad = self.good_then_bad()

        for extra in ({}, {"BAD": bad}, {"GOOD": bad}, {"BAD": "", "GOOD": bad}):
            with self.subTest(env=extra):
                result = self.run_blocks(NOTICE, **extra)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Stopped: set BAD (section 2) and GOOD (the CI check above) first.", result.stdout)
        self.assertEqual(self.gh_calls(), [])

    def test_revert_stops_on_the_first_commit(self) -> None:
        self.publish()
        only = self.commit("SCANNER = 'first'\n", "first commit")
        self.push_and_clone()

        result = self.run_blocks(REVERT, SHIP)

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Stopped: this is the first commit. Reverting it deletes every file.", result.stdout)
        self.assertEqual(self.git(self.work, "rev-parse", "HEAD"), only)
        self.assertEqual(self.git(self.work, "branch", "--show-current"), "rollback")
        self.assertEqual(self.gh_calls(), [])

    def test_merge_commit_needs_dash_m_1(self) -> None:
        self.assertIn("**Merge commit:** add `-m 1` to `git revert`.", RUNBOOK.read_text(encoding="utf-8"))
        self.publish()
        self.commit("SCANNER = 'base'\n", "base")
        self.git(self.seed, "switch", "-q", "-c", "feature")
        (self.seed / "feature.py").write_text("BROKEN = True\n", encoding="utf-8")
        self.git(self.seed, "add", "feature.py")
        self.git(self.seed, "commit", "-q", "-m", "bad feature")
        self.git(self.seed, "switch", "-q", "main")
        good = self.commit("SCANNER = 'good'\n", "good change on main")
        self.git(self.seed, "merge", "-q", "--no-ff", "-m", "merge bad feature", "feature")
        self.push_and_clone()

        without_m = self.run_blocks(REVERT)
        self.assertNotEqual(without_m.returncode, 0)

        self.git(self.work, "switch", "-q", "main")
        self.git(self.work, "branch", "-D", "rollback")
        with_m = self.run_blocks(REVERT.replace("git revert --no-edit", "git revert --no-edit -m 1"))
        self.assertEqual(with_m.returncode, 0, with_m.stdout + with_m.stderr)
        self.assertEqual(self.tree(self.work, "HEAD"), self.tree(self.work, good))


if __name__ == "__main__":
    unittest.main()
