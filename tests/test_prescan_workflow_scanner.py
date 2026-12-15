"""Characterization and unit tests for GitHub Actions workflow & YAML scanning."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import prescan_guard  # noqa: E402
import prescan_workflow_scanner  # noqa: E402
import rate_limit_guard  # noqa: E402


class TestWorkflowYamlHelpersCharacterization(unittest.TestCase):
    """Pin YAML comment stripping, flow splitting, and expression scanning helpers."""

    def test_strip_yaml_comment_preserves_quoted_hashes_and_non_space_hashes(self) -> None:
        self.assertEqual(prescan_guard._strip_yaml_comment("uses: actions/checkout@v4 # tag"), "uses: actions/checkout@v4")
        self.assertEqual(prescan_guard._strip_yaml_comment("name: 'foo # bar' # comment"), "name: 'foo # bar'")
        self.assertEqual(prescan_guard._strip_yaml_comment('name: "a \\" # b" # tail'), 'name: "a \\" # b"')
        self.assertEqual(prescan_guard._strip_yaml_comment("ref: foo#bar"), "ref: foo#bar")
        self.assertEqual(prescan_guard._strip_yaml_comment("# full comment"), "")

    def test_split_yaml_flow_entries_handles_nested_and_malformed_flows(self) -> None:
        self.assertEqual(prescan_guard._split_yaml_flow_entries(""), (False, []))
        self.assertEqual(prescan_guard._split_yaml_flow_entries("plain_scalar"), (False, []))
        is_map, entries = prescan_guard._split_yaml_flow_entries(
            "{ push: { branches: [main, dev] }, 'pull_request_target': { types: [opened] } }"
        )
        self.assertTrue(is_map)
        self.assertEqual(len(entries), 2)
        self.assertTrue(
            prescan_guard._flow_contains_pr_target(
                "{ push: { branches: [main, dev] }, 'pull_request_target': { types: [opened] } }"
            )
        )
        self.assertFalse(
            prescan_guard._flow_contains_pr_target("{ push: { branches: [pull_request_target] } }")
        )
        is_map_seq, seq_entries = prescan_guard._split_yaml_flow_entries('["a,b", pull_request_target]')
        self.assertFalse(is_map_seq)
        self.assertEqual(len(seq_entries), 2)

    def test_scan_run_line_for_untrusted_expr_handles_single_and_multiline_expressions(self) -> None:
        self.assertEqual(
            prescan_guard._scan_run_line_for_untrusted_expr("echo ${{ github.event.issue.title }}"),
            (True, False),
        )
        self.assertEqual(
            prescan_guard._scan_run_line_for_untrusted_expr("echo ${{ github.sha }}"),
            (False, False),
        )
        matched_1, in_expr_1 = prescan_guard._scan_run_line_for_untrusted_expr("echo ${{", False)
        self.assertEqual((matched_1, in_expr_1), (False, True))
        matched_2, in_expr_2 = prescan_guard._scan_run_line_for_untrusted_expr(
            "  github.event.pull_request.title", in_expr_1
        )
        self.assertEqual((matched_2, in_expr_2), (True, True))
        matched_3, in_expr_3 = prescan_guard._scan_run_line_for_untrusted_expr("}}", in_expr_2)
        self.assertEqual((matched_3, in_expr_3), (False, False))


class TestWorkflowRuleChecksCharacterization(unittest.TestCase):
    """Pin NSA-GHA-01 through NSA-GHA-04 rule checks and edge cases."""

    def test_workflow_permission_findings_covers_missing_write_all_and_clean(self) -> None:
        missing = prescan_guard._workflow_permission_findings(".github/workflows/ci.yml", "name: ci\non: push\n")
        self.assertEqual([(f["ruleId"], f["severity"], f["line"]) for f in missing], [("NSA-GHA-02", "high", 1)])

        write_all = prescan_guard._workflow_permission_findings(
            ".github/workflows/ci.yml", "permissions: write-all\n"
        )
        self.assertEqual(
            [(f["ruleId"], f["severity"], f["line"]) for f in write_all],
            [("NSA-GHA-02", "critical", 1)],
        )

        clean = prescan_guard._workflow_permission_findings(
            ".github/workflows/ci.yml", "permissions:\n  contents: read\n"
        )
        self.assertEqual(clean, [])

    def test_unpinned_action_finding_distinguishes_sha40_local_docker_and_tags(self) -> None:
        sha40 = "a" * 40
        self.assertIsNone(prescan_guard._unpinned_action_finding("w.yml", 5, f"  - uses: actions/checkout@{sha40}"))
        self.assertIsNone(prescan_guard._unpinned_action_finding("w.yml", 5, f"  - uses: actions/checkout@{sha40.upper()}"))
        self.assertIsNone(prescan_guard._unpinned_action_finding("w.yml", 5, "  - uses: ./local-action"))
        self.assertIsNone(prescan_guard._unpinned_action_finding("w.yml", 5, "  - uses: docker://alpine:3.20"))
        self.assertIsNone(prescan_guard._unpinned_action_finding("w.yml", 5, "  - uses: no-at-sign"))

        unpinned = prescan_guard._unpinned_action_finding("w.yml", 7, "  - uses: actions/checkout@v4")
        self.assertIsNotNone(unpinned)
        assert unpinned is not None
        self.assertEqual((unpinned["ruleId"], unpinned["severity"], unpinned["line"]), ("NSA-GHA-01", "high", 7))
        self.assertIn("actions/checkout@v4", unpinned["message"])

    def test_scan_workflow_file_covers_bom_block_scalars_pending_run_and_ppe(self) -> None:
        wf = (
            "\ufeffname: risk\n"
            "on:\n"
            "  pull_request_target:\n"
            "permissions:\n"
            "  contents: read\n"
            "jobs:\n"
            "  build:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "        with:\n"
            "          ref: ${{ github.event.pull_request.head.sha }}\n"
            "      - run: |\n"
            "          # ${{ github.event.issue.title }}\n"
            "          echo ok\n"
            "      - run:\n"
            "          \"echo # ${{ github.head_ref }}\"\n"
            "      - run:\n"
            "        env:\n"
            "          SAFE: ${{ github.event.issue.title }}\n"
        )
        findings = prescan_guard._scan_workflow_file(".github/workflows/risk.yml", wf)
        by_rule = [(f["ruleId"], f["severity"], f["line"]) for f in findings]
        self.assertIn(("NSA-GHA-03", "critical", 3), by_rule)
        self.assertIn(("NSA-GHA-01", "high", 10), by_rule)
        self.assertIn(("NSA-GHA-04", "critical", 14), by_rule)
        self.assertIn(("NSA-GHA-04", "critical", 17), by_rule)
        # Line 20 is under `env:`, not a `run:` value, so it must not trigger NSA-GHA-04.
        self.assertNotIn(("NSA-GHA-04", "critical", 20), by_rule)

    def test_scan_github_workflows_filters_only_files_and_respects_quota(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self.assertEqual(prescan_guard.scan_github_workflows(repo), [])

            wf_dir = repo / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "a.yml").write_text("name: a\non: push\n", encoding="utf-8")
            (wf_dir / "b.yaml").write_text("name: b\non: push\n", encoding="utf-8")

            only_b = prescan_guard.scan_github_workflows(repo, only_files={".github/workflows/b.yaml"})
            self.assertEqual([f["file"] for f in only_b], [".github/workflows/b.yaml"])

            tracker = rate_limit_guard.ScanQuotaTracker(
                rate_limit_guard.ScanQuotaConfig(max_files=1, max_file_bytes=1024, max_total_bytes=4096)
            )
            quota_findings = prescan_guard.scan_github_workflows(repo, quota_tracker=tracker)
            rule_ids = [f["ruleId"] for f in quota_findings]
            self.assertIn("NSA-GHA-02", rule_ids)
            self.assertIn("NSA-RATE-01", rule_ids)

    def test_direct_module_and_facade_parity_plus_fail_closed_missing_scanner(self) -> None:
        self.assertIs(prescan_guard._scan_workflow_file, prescan_workflow_scanner.scan_workflow_text)
        self.assertIs(prescan_guard._find_pull_request_target_line, prescan_workflow_scanner._find_pull_request_target_line)
        self.assertIs(prescan_guard._UNTRUSTED_CTX_RE, prescan_workflow_scanner._UNTRUSTED_CTX_RE)

        direct = prescan_workflow_scanner.scan_workflow_text(".github/workflows/ci.yml", "name: ci\non: push\n")
        self.assertEqual([(f["ruleId"], f["severity"]) for f in direct], [("NSA-GHA-02", "high")])

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            wf_dir = repo / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text("name: ci\non: push\n", encoding="utf-8")
            with mock.patch.object(prescan_guard, "prescan_workflow_scanner", None):
                with self.assertRaises(ValueError):
                    prescan_guard.scan_github_workflows(repo)

    def test_cli_missing_workflow_scanner_exits_2_and_records_audit_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            tool_dir = tmp_path / "tool"
            tool_dir.mkdir()
            shutil.copy2(ROOT / "prescan_guard.py", tool_dir / "prescan_guard.py")
            shutil.copy2(ROOT / "audit_trail.py", tool_dir / "audit_trail.py")

            repo = tmp_path / "repo"
            wf_dir = repo / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text("name: ci\non: push\n", encoding="utf-8")
            audit_log = tmp_path / "audit.jsonl"

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(tool_dir / "prescan_guard.py"),
                    "--repo",
                    str(repo),
                    "--mode",
                    "full",
                    "--audit-log",
                    str(audit_log),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertIn("cicd-prescan-guard error:", proc.stderr)
            self.assertIn("prescan_workflow_scanner", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)
            entries = [json.loads(line) for line in audit_log.read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["action"], "scan:run")
            self.assertEqual(entries[0]["outcome"], "ERROR")
            self.assertIn("prescan_workflow_scanner", entries[0]["details"]["error"])

    def test_cli_symlinked_workflow_scanner_exits_2_under_isolated_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            tool_dir = tmp_path / "tool"
            tool_dir.mkdir()
            shutil.copy2(ROOT / "prescan_guard.py", tool_dir / "prescan_guard.py")
            os.symlink(ROOT / "prescan_workflow_scanner.py", tool_dir / "prescan_workflow_scanner.py")

            repo = tmp_path / "repo"
            wf_dir = repo / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text("name: ci\non: push\n", encoding="utf-8")

            proc = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    "-B",
                    str(tool_dir / "prescan_guard.py"),
                    "--repo",
                    str(repo),
                    "--mode",
                    "full",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertIn("cicd-prescan-guard error:", proc.stderr)
            self.assertIn("prescan_workflow_scanner", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)

    def test_load_sibling_module_cleans_sys_modules_on_exec_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fake_guard = tmp_path / "prescan_guard.py"
            fake_guard.write_text("# stub\n", encoding="utf-8")
            broken_name = "_broken_sibling_cleanup_test_mod"
            (tmp_path / f"{broken_name}.py").write_text("PARTIAL = 1\nraise RuntimeError('boom')\n", encoding="utf-8")
            sys.modules.pop(broken_name, None)
            try:
                with mock.patch.object(prescan_guard, "__file__", str(fake_guard)):
                    with self.assertRaisesRegex(RuntimeError, "boom"):
                        prescan_guard._load_sibling_module(broken_name)
                self.assertNotIn(broken_name, sys.modules)
            finally:
                sys.modules.pop(broken_name, None)

    def test_isolated_python_invocation_loads_sibling_workflow_scanner(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            wf_dir = repo / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text(
                "name: ci\non: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n",
                encoding="utf-8",
            )
            proc = subprocess.run(
                [sys.executable, "-I", "-S", "-B", str(ROOT / "prescan_guard.py"), "--repo", str(repo), "--mode", "full", "--json", "--strict"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 1, proc.stderr)
            report = json.loads(proc.stdout)
            rule_ids = {f["ruleId"] for f in report["findings"]}
            self.assertEqual(rule_ids, {"NSA-GHA-01", "NSA-GHA-02"})

    def test_cli_workflow_json_and_sarif_surfaces_cover_all_four_gha_rules_and_clean_pass(self) -> None:
        sha40 = "a" * 40
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bad_repo = tmp_path / "bad_repo"
            bad_wf = bad_repo / ".github" / "workflows"
            bad_wf.mkdir(parents=True)
            (bad_wf / "risk.yml").write_text(
                "name: risk\n"
                "on:\n"
                "  pull_request_target:\n"
                "permissions: write-all\n"
                "jobs:\n"
                "  build:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - uses: actions/checkout@v4\n"
                "        with:\n"
                "          ref: ${{ github.event.pull_request.head.sha }}\n"
                "      - run: echo ${{ github.event.issue.title }}\n",
                encoding="utf-8",
            )
            bad_sarif = tmp_path / "bad.sarif"
            bad_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(ROOT / "prescan_guard.py"),
                    "--repo",
                    str(bad_repo),
                    "--mode",
                    "full",
                    "--strict",
                    "--json",
                    "--sarif",
                    str(bad_sarif),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(bad_proc.returncode, 1, bad_proc.stderr)
            bad_report = json.loads(bad_proc.stdout)
            self.assertEqual(bad_report["status"], "FAIL")
            expected_rules = {"NSA-GHA-01", "NSA-GHA-02", "NSA-GHA-03", "NSA-GHA-04"}
            self.assertEqual({f["ruleId"] for f in bad_report["findings"]}, expected_rules)
            sarif_doc = json.loads(bad_sarif.read_text(encoding="utf-8"))
            self.assertEqual(sarif_doc["version"], "2.1.0")
            self.assertEqual({r["ruleId"] for r in sarif_doc["runs"][0]["results"]}, expected_rules)

            clean_repo = tmp_path / "clean_repo"
            clean_wf = clean_repo / ".github" / "workflows"
            clean_wf.mkdir(parents=True)
            (clean_wf / "ci.yml").write_text(
                "name: ci\n"
                "on: push\n"
                "permissions:\n"
                "  contents: read\n"
                "jobs:\n"
                "  test:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                f"      - uses: actions/checkout@{sha40}\n"
                "      - run: echo safe\n",
                encoding="utf-8",
            )
            clean_sarif = tmp_path / "clean.sarif"
            clean_proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(ROOT / "prescan_guard.py"),
                    "--repo",
                    str(clean_repo),
                    "--mode",
                    "full",
                    "--strict",
                    "--json",
                    "--sarif",
                    str(clean_sarif),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(clean_proc.returncode, 0, clean_proc.stderr)
            clean_report = json.loads(clean_proc.stdout)
            self.assertEqual(clean_report["status"], "PASS")
            self.assertEqual(clean_report["findings"], [])
            clean_sarif_doc = json.loads(clean_sarif.read_text(encoding="utf-8"))
            self.assertEqual(clean_sarif_doc["version"], "2.1.0")
            self.assertEqual(clean_sarif_doc["runs"][0]["results"], [])


if __name__ == "__main__":
    unittest.main()
