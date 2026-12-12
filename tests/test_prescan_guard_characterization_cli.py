"""Characterization of the prescan CLI parser, run_prescan's guard/quota/rate-limit wiring, and main's branches."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import prescan_guard  # noqa: E402
import rate_limit_guard  # noqa: E402

# A workflow with two findings: no top-level permissions and an unpinned third-party action.
_WORKFLOW = """name: ci
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
"""


def _repo(tmp: str) -> Path:
    repo = Path(tmp) / "repo"
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / ".github" / "workflows" / "ci.yml").write_text(_WORKFLOW, encoding="utf-8")
    return repo


def _summary(report: dict) -> list[tuple[str, str, str, int]]:
    return [(f["ruleId"], f["severity"], f["file"], f["line"]) for f in report["findings"]]


def _main(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = prescan_guard.main(list(argv))
    return rc, out.getvalue(), err.getvalue()


class TestArgParserCharacterization(unittest.TestCase):
    def test_help_text_and_defaults_are_stable(self) -> None:
        ap = prescan_guard._build_arg_parser()
        self.assertEqual(ap.description, "NSA/CISA CI/CD & Supply-Chain Pre-Scan Gate")
        self.assertEqual(
            [
                [a.option_strings, a.dest, a.help, a.default, list(a.choices) if a.choices else None, type(a).__name__]
                for a in ap._actions
            ],
            EXPECTED_ACTIONS,
        )
        self.assertEqual(
            [[a.option_strings for a in g._group_actions] for g in ap._mutually_exclusive_groups],
            [
                [["--verify-rim"], ["--no-verify-rim"]],
                [["--denylist"], ["--no-denylist"]],
                [["--rate-limit-config"], ["--no-rate-limit-config"]],
                [["--rbac-policy"], ["--no-rbac-policy"]],
            ],
        )
        self.assertEqual(
            vars(ap.parse_args([])),
            {
                "repo": ".",
                "mode": "full",
                "strict": False,
                "fail_on_warn": False,
                "json": False,
                "sarif": "",
                "git_diff": "",
                "generate_rim": None,
                "verify_rim": None,
                "no_verify_rim": False,
                "denylist": None,
                "no_denylist": False,
                "rate_limit_config": None,
                "no_rate_limit_config": False,
                "rbac_policy": None,
                "no_rbac_policy": False,
                "actor": None,
                "audit_log": None,
            },
        )

    def test_each_file_option_conflicts_with_its_skip_flag(self) -> None:
        ap = prescan_guard._build_arg_parser()
        for flag, skip in (
            ("--verify-rim", "--no-verify-rim"),
            ("--denylist", "--no-denylist"),
            ("--rate-limit-config", "--no-rate-limit-config"),
            ("--rbac-policy", "--no-rbac-policy"),
        ):
            with self.subTest(flag=flag), contextlib.redirect_stderr(io.StringIO()) as err:
                with self.assertRaises(SystemExit) as cm:
                    ap.parse_args([flag, "x.json", skip])
                self.assertEqual(cm.exception.code, 2)
                self.assertIn(f"argument {skip}: not allowed with argument {flag}", err.getvalue())
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            ap.parse_args(["--mode", "nightly"])


class TestRunPrescanWiringCharacterization(unittest.TestCase):
    def test_report_shape_and_status_for_plain_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            report = prescan_guard.run_prescan(_repo(tmp))
        self.assertEqual(
            list(report),
            [
                "schemaVersion", "toolVersion", "mode", "gitDiffBase", "scannedFileFilterCount",
                "rimCheckedCount", "status", "findingCount", "severityCounts", "findings",
            ],
        )
        self.assertEqual(
            {k: report[k] for k in ("mode", "gitDiffBase", "scannedFileFilterCount", "rimCheckedCount", "status", "findingCount", "severityCounts")},
            EXPECTED_PLAIN,
        )
        self.assertEqual(_summary(report), EXPECTED_PLAIN_FINDINGS)

    def test_quota_findings_cap_names_the_config_inside_or_outside_the_repo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(tmp)
            (repo / "cfg").mkdir()
            inside = repo / "cfg" / "quota.json"
            inside.write_text(json.dumps({"maxFindings": 1}), encoding="utf-8")
            outside = Path(tmp) / "outside-quota.json"
            outside.write_text(json.dumps({"maxFindings": 1}), encoding="utf-8")
            empty = Path(tmp) / "empty-quota.json"
            empty.write_text("{}", encoding="utf-8")
            got_inside = prescan_guard.run_prescan(repo, quota_config_path=inside)
            got_outside = prescan_guard.run_prescan(repo, quota_config_path=outside)
            got_empty = prescan_guard.run_prescan(repo, quota_config_path=empty)
        self.assertEqual(_summary(got_inside), EXPECTED_CAP_INSIDE)
        self.assertEqual(_summary(got_outside), EXPECTED_CAP_OUTSIDE)
        self.assertEqual(_summary(got_empty), EXPECTED_PLAIN_FINDINGS)

    def test_rate_limited_run_reports_only_the_rate_finding(self) -> None:
        limiter = rate_limit_guard.SlidingWindowRateLimiter(
            rate_limit_guard.RateLimitPolicy(max_requests=1, window_seconds=60.0), clock=lambda: 100.0
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(tmp)
            first = prescan_guard.run_prescan(repo, rate_limiter=limiter)
            second = prescan_guard.run_prescan(repo, rate_limiter=limiter)
        self.assertEqual(_summary(first), EXPECTED_PLAIN_FINDINGS)
        self.assertEqual(_summary(second), EXPECTED_RATE_LIMITED)
        self.assertEqual(second["status"], EXPECTED_RATE_STATUS)
        self.assertIsNone(second["rimCheckedCount"])

    def test_missing_companion_modules_raise_in_order(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(tmp)
            cfg = Path(tmp) / "x.json"
            cfg.write_text("{}", encoding="utf-8")
            limiter = rate_limit_guard.SlidingWindowRateLimiter(
                rate_limit_guard.RateLimitPolicy(max_requests=5, window_seconds=60.0)
            )
            with mock.patch.object(prescan_guard, "secrets_ip_guard", None):
                with self.assertRaisesRegex(ValueError, "^secrets_ip_guard module is required to load a denylist file$"):
                    prescan_guard.run_prescan(repo, denylist_path=cfg, quota_config_path=cfg)
            with mock.patch.object(prescan_guard, "rate_limit_guard", None):
                with self.assertRaisesRegex(ValueError, "^rate_limit_guard module is required to load a quota config file$"):
                    prescan_guard.run_prescan(repo, quota_config_path=cfg, rate_limiter=limiter)
                with self.assertRaisesRegex(ValueError, "^rate_limit_guard module is required to enforce a rate limiter$"):
                    prescan_guard.run_prescan(repo, rate_limiter=limiter)


class TestMainBranchesCharacterization(unittest.TestCase):
    def test_missing_repo_generate_rim_and_scan_error_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(tmp)
            rc, out, err = _main("--repo", str(Path(tmp) / "nope"))
            self.assertEqual((rc, out), (2, ""))
            self.assertTrue(err.startswith("cicd-prescan-guard error: repo path does not exist: "))

            rc, out, err = _main("--repo", str(repo), "--generate-rim", "rim.json", "--audit-log", "audit.jsonl")
            self.assertEqual((rc, err), (0, ""))
            self.assertTrue((repo / "rim.json").is_file())
            events = [json.loads(line) for line in (repo / "audit.jsonl").read_text(encoding="utf-8").splitlines()]
            self.assertEqual([(e["action"], e["outcome"]) for e in events], [("rim:generate", "PASS")])

            bad = repo / "bad-deny.json"
            bad.write_text("not json", encoding="utf-8")
            rc, out, err = _main("--repo", str(repo), "--denylist", "bad-deny.json", "--audit-log", "audit.jsonl", "--no-verify-rim")
            self.assertEqual((rc, out), (2, ""))
            self.assertTrue(err.startswith("cicd-prescan-guard error: "))
            events = [json.loads(line) for line in (repo / "audit.jsonl").read_text(encoding="utf-8").splitlines()]
            self.assertEqual([(e["action"], e["outcome"]) for e in events], [("rim:generate", "PASS"), ("scan:run", "ERROR")])

    def test_scan_json_sarif_and_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(tmp)
            rc, out, err = _main("--repo", str(repo), "--json", "--sarif", "out.sarif", "--audit-log", "audit.jsonl")
            report = json.loads(out)
            sarif = json.loads((repo / "out.sarif").read_text(encoding="utf-8"))
            events = [json.loads(line) for line in (repo / "audit.jsonl").read_text(encoding="utf-8").splitlines()]
            rc_strict, _, _ = _main("--repo", str(repo), "--strict")
            rc_warn, _, _ = _main("--repo", str(repo), "--fail-on-warn")
        self.assertEqual((rc, err), (0, ""))
        self.assertEqual(_summary(report), EXPECTED_PLAIN_FINDINGS)
        self.assertEqual(len(sarif["runs"][0]["results"]), len(EXPECTED_PLAIN_FINDINGS))
        self.assertEqual(
            [(e["action"], e["outcome"], e.get("details")) for e in events],
            [("scan:run", EXPECTED_PLAIN["status"], {"mode": "full", "findingCount": EXPECTED_PLAIN["findingCount"]})],
        )
        self.assertEqual((rc_strict, rc_warn), EXPECTED_STRICT_WARN_RC)


# Values observed on the code before run_prescan, _build_arg_parser and main were split up.
EXPECTED_ACTIONS: list = [
    [["-h", "--help"], "help", "show this help message and exit", "==SUPPRESS==", None, "_HelpAction"],
    [["--repo"], "repo", "Repository root path (default: .)", ".", None, "_StoreAction"],
    [["--mode"], "mode", None, "full", ["pre-push", "pr", "full"], "_StoreAction"],
    [["--strict"], "strict", "Exit non-zero on critical or high findings", False, None, "_StoreTrueAction"],
    [["--fail-on-warn"], "fail_on_warn", "Also exit non-zero on medium warnings", False, None, "_StoreTrueAction"],
    [["--json"], "json", "Emit JSON output", False, None, "_StoreTrueAction"],
    [["--sarif"], "sarif", "Write SARIF v2.1.0 report to file path", "", None, "_StoreAction"],
    [["--git-diff"], "git_diff", "Only scan files changed relative to Git base ref (e.g. origin/main)", "", None, "_StoreAction"],
    [["--generate-rim"], "generate_rim", "Write SHA-256 Reference Integrity Manifest JSON and exit (write .rim-manifest.json to have every scan check it)", None, None, "_StoreAction"],
    [["--verify-rim"], "verify_rim", "Verify this SHA-256 Reference Integrity Manifest JSON (default: .rim-manifest.json in --repo when it exists)", None, None, "_StoreAction"],
    [["--no-verify-rim"], "no_verify_rim", "Skip the automatic check of .rim-manifest.json", False, None, "_StoreTrueAction"],
    [["--denylist"], "denylist", "Enforce this Secrets & IP Denylist JSON file (default: .prescan-denylist.json in --repo when it exists)", None, None, "_StoreAction"],
    [["--no-denylist"], "no_denylist", "Skip the automatic check of .prescan-denylist.json", False, None, "_StoreTrueAction"],
    [["--rate-limit-config"], "rate_limit_config", "Enforce this rate-limit and scan-quota JSON file (default: .prescan-quotas.json in --repo when it exists)", None, None, "_StoreAction"],
    [["--no-rate-limit-config"], "no_rate_limit_config", "Skip the automatic check of .prescan-quotas.json", False, None, "_StoreTrueAction"],
    [["--rbac-policy"], "rbac_policy", "Enforce this RBAC policy JSON file (default: .prescan-rbac.json in --repo when it exists)", None, None, "_StoreAction"],
    [["--no-rbac-policy"], "no_rbac_policy", "Skip the automatic check of .prescan-rbac.json", False, None, "_StoreTrueAction"],
    [["--actor"], "actor", "Authenticated actor identity evaluated against --rbac-policy", None, None, "_StoreAction"],
    [["--audit-log"], "audit_log", "Append hash-chained decision/scan audit events to this JSONL file", None, None, "_StoreAction"],
]
EXPECTED_PLAIN: dict = {
    "mode": "full",
    "gitDiffBase": None,
    "scannedFileFilterCount": None,
    "rimCheckedCount": None,
    "status": "FAIL",
    "findingCount": 3,
    "severityCounts": {"critical": 0, "high": 3, "medium": 0, "low": 0},
}
_WF = ".github/workflows/ci.yml"
EXPECTED_PLAIN_FINDINGS: list = [("NSA-GHA-02", "high", _WF, 1), ("NSA-GHA-01", "high", _WF, 7), ("NSA-GHA-01", "high", _WF, 8)]
EXPECTED_CAP_INSIDE: list = [("NSA-GHA-02", "high", _WF, 1), ("NSA-RATE-01", "high", "cfg/quota.json", 1)]
EXPECTED_CAP_OUTSIDE: list = [("NSA-GHA-02", "high", _WF, 1), ("NSA-RATE-01", "high", "outside-quota.json", 1)]
EXPECTED_RATE_LIMITED: list = [("NSA-RATE-01", "high", ".prescan-quotas.json", 1)]
EXPECTED_RATE_STATUS = "FAIL"
EXPECTED_STRICT_WARN_RC = (1, 1)

if __name__ == "__main__":
    unittest.main()
