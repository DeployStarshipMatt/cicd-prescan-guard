"""CLI, run_prescan and installer integration tests for NSA-RATE-01 rate limits and scan quotas."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from prescan_guard_test_helpers import _init_git_repo  # noqa: E402
from rate_limit_guard_test_helpers import write_quota_config  # noqa: E402
import install_prescan_guard  # noqa: E402
import prescan_guard  # noqa: E402
import rate_limit_guard  # noqa: E402


def _run_prescan_cli(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = prescan_guard.main(list(argv))
    return rc, out.getvalue(), err.getvalue()


def _run_prescan_json(*argv: str) -> tuple[int, dict[str, object]]:
    rc, out, _ = _run_prescan_cli(*argv, "--json")
    return rc, json.loads(out)


def _make_git_repo(root: Path, name: str) -> Path:
    repo = root / name
    repo.mkdir()
    _init_git_repo(repo)
    return repo


class TestPrescanGuardRateLimitIntegration(unittest.TestCase):
    def test_default_quota_file_enforced_by_cli_sarif_and_skippable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            write_quota_config(repo, {"maxFiles": 2, "maxLineBytes": 40})
            (repo / "a.py").write_text("x = 1\n" + ("y = '" + "a" * 60 + "'\n"), encoding="utf-8")
            (repo / "b.py").write_text("z = 2\n", encoding="utf-8")
            (repo / "c.py").write_text("w = 3\n", encoding="utf-8")

            rc, report = _run_prescan_json("--repo", str(repo), "--strict")
            self.assertEqual(rc, 1)
            self.assertEqual(report["status"], "FAIL")
            findings = report["findings"]
            assert isinstance(findings, list)
            rule_ids = [f["ruleId"] for f in findings]
            self.assertEqual(rule_ids.count("NSA-RATE-01"), 2)
            # Quota file itself must not trigger findings.
            self.assertFalse(any(f["file"] == ".prescan-quotas.json" for f in findings))

            # SARIF includes NSA-RATE-01 rule and results.
            sarif = prescan_guard.to_sarif(report)
            sarif_rules = [r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]]
            self.assertIn("NSA-RATE-01", sarif_rules)
            self.assertEqual(len(sarif["runs"][0]["results"]), 2)

            # --no-rate-limit-config bypasses default .prescan-quotas.json.
            rc_skip, skip_report = _run_prescan_json("--repo", str(repo), "--no-rate-limit-config", "--strict")
            self.assertEqual(rc_skip, 0)
            self.assertEqual(skip_report["findingCount"], 0)

    def test_external_quota_config_and_invalid_cli_flags_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            repo.mkdir()
            (repo / "app.py").write_text("requests.get(u, verify=False)\n" * 4, encoding="utf-8")

            ext_cfg = write_quota_config(root, {"maxFindings": 2}, filename="external-quotas.json")

            rc, rep = _run_prescan_json("--repo", str(repo), "--rate-limit-config", str(ext_cfg), "--strict")
            self.assertEqual(rc, 1)
            self.assertEqual(rep["findingCount"], 3)
            findings = rep["findings"]
            assert isinstance(findings, list)
            self.assertEqual(findings[-1]["ruleId"], "NSA-RATE-01")
            self.assertEqual(findings[-1]["file"], "external-quotas.json")

            # Missing explicit config exits 2 fail-closed.
            rc_missing, _, err = _run_prescan_cli("--repo", str(repo), "--rate-limit-config", "nope.json")
            self.assertEqual(rc_missing, 2)
            self.assertIn("does not exist", err)

            # Mutually exclusive flags exit 2 via argparse.
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
                prescan_guard.main(["--repo", str(repo), "--rate-limit-config", str(ext_cfg), "--no-rate-limit-config"])
            self.assertEqual(cm.exception.code, 2)

    def test_run_prescan_enforces_invocation_rate_limiter_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "app.py").write_text("print('ok')\n", encoding="utf-8")
            now = [100.0]
            limiter = rate_limit_guard.SlidingWindowRateLimiter(
                rate_limit_guard.RateLimitPolicy(max_requests=1, window_seconds=30.0),
                clock=lambda: now[0],
            )

            first = prescan_guard.run_prescan(repo, rate_limiter=limiter)
            self.assertEqual(first["status"], "PASS")
            self.assertEqual(first["findingCount"], 0)

            second = prescan_guard.run_prescan(repo, rate_limiter=limiter)
            self.assertEqual(second["status"], "FAIL")
            self.assertEqual(second["findingCount"], 1)
            self.assertEqual(second["findings"][0]["ruleId"], "NSA-RATE-01")
            self.assertIn("rate limit exceeded", second["findings"][0]["message"])

            # After window expires, scanning succeeds again.
            now[0] = 131.0
            third = prescan_guard.run_prescan(repo, rate_limiter=limiter)
            self.assertEqual(third["status"], "PASS")

    def test_installer_copies_rate_limit_guard_and_refuses_symlink_or_directory(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _make_git_repo(root, "repo")
            install_prescan_guard.install(repo)
            copied = repo / ".git" / "rate_limit_guard.py"
            self.assertTrue(copied.is_file())
            self.assertEqual(copied.read_bytes(), (Path(install_prescan_guard.__file__).with_name("rate_limit_guard.py")).read_bytes())

            dir_repo = _make_git_repo(root, "dir-repo")
            (dir_repo / ".git" / "rate_limit_guard.py").mkdir()
            with self.assertRaisesRegex(ValueError, "Refusing to overwrite directory at rate-limit module copy:"):
                install_prescan_guard.install(dir_repo)

            if os.name != "nt":
                sym_repo = _make_git_repo(root, "sym-repo")
                sentinel = root / "sentinel.txt"
                sentinel.write_text("keep\n", encoding="utf-8")
                (sym_repo / ".git" / "rate_limit_guard.py").symlink_to(sentinel)
                with self.assertRaisesRegex(ValueError, "Refusing to overwrite symlinked rate-limit module copy:"):
                    install_prescan_guard.install(sym_repo)
                self.assertEqual(sentinel.read_text(encoding="utf-8"), "keep\n")


if __name__ == "__main__":
    unittest.main()
