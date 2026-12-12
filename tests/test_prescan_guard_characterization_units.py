"""Pure-function characterization tests extracted from test_prescan_guard_characterization.py.

These pin `prescan_guard._find_pull_request_target_line` and `prescan_guard.to_sarif`
without building a fixture repository.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import prescan_guard  # noqa: E402


class TestPullRequestTargetLineCharacterization(unittest.TestCase):
    """Pin which workflow lines count as a `pull_request_target` trigger."""

    def test_pull_request_target_line_detection_pins_exact_lines_and_boundaries(self) -> None:
        cases: list[tuple[str, str, int | None]] = [
            ("empty", "", None),
            ("indented-on-space", "  on: pull_request_target\n", None),
            ("indented-on-tab", "\ton: pull_request_target\n", None),
            ("inline-scalar", "# hdr\non: pull_request_target\n", 2),
            ("inline-quoted", '\'on\': "pull_request_target" # c\n', 1),
            ("inline-multiline-flow-list", "name: x\non: [\n  push,\n  pull_request_target,\n]\n", 2),
            ("inline-multiline-flow-map", "on: {\n  push: {},\n  pull_request_target: {},\n}\n", 1),
            ("inline-unclosed-flow-hit", "on: [push, pull_request_target\n", 1),
            ("inline-unclosed-flow-miss", "on: [push, release\n", None),
            ("next-line-flow-list", "on:\n  # comment\n  [\n    pull_request_target\n  ]\n", 3),
            ("next-line-flow-map", "on:\n  { pull_request_target: {} }\n", 2),
            ("next-line-scalar", "on:\n\n  'pull_request_target'\n", 3),
            ("block-seq-indented", "on:\n  - push\n  - pull_request_target\n", 3),
            ("block-seq-zero-indent", "on:\n- push\n- pull_request_target\n", 3),
            ("block-seq-multiline-item", "on:\n  - # comment\n    pull_request_target\n", 3),
            ("block-seq-zero-multiline", "on:\n-\n  pull_request_target\n", 3),
            ("block-map-after-nested", "on:\n  push:\n    branches:\n      - pull_request_target\n  pull_request_target:\n", 5),
            ("block-map-quoted-key", 'on:\n  "pull_request_target":\n    types: [opened]\n', 2),
            ("consecutive-empty-on", "on:\non: pull_request_target\n", 2),
            ("doc-marker-splits-block", "on:\n---\n  pull_request_target\n", None),
            ("second-doc-after-dash", "on:\n  push:\n--- !doc\non: pull_request_target\n", 4),
            ("second-doc-after-dots", "on:\n  push:\n... # end\non: pull_request_target\n", 4),
            ("second-on-after-inline-flow", "on: [push]\non: pull_request_target\n", 2),
            ("second-on-after-next-flow", "on:\n  [\n    push,\n  ]\non: pull_request_target\n", 5),
            ("second-on-after-next-scalar", "on:\n  push\non: pull_request_target\n", 3),
            ("dedent-seq-ends-block", "on:\n  - push\n- pull_request_target\n", None),
            ("seq-scalar-only-first-deeper", "on:\n  -\n    push\n    pull_request_target\n", None),
            ("seq-scalar-rejects-map-key", "on:\n  -\n    pull_request_target:\n", None),
            ("seq-scalar-resets-on-sibling", "on:\n  -\n  - push\n    pull_request_target\n", None),
            ("nested-flow-branch-ignored", "on: { push: { branches: [pull_request_target] } }\n", None),
        ]
        for label, text, expected in cases:
            with self.subTest(case=label):
                self.assertEqual(prescan_guard._find_pull_request_target_line(text.splitlines()), expected)


class TestSarifCharacterization(unittest.TestCase):
    """Pin the SARIF 2.1.0 envelope, rule schema, key order and severity mapping."""

    def test_to_sarif_pins_envelope_rule_schema_key_order_and_empty_inputs(self) -> None:
        for payload in ({}, {"findings": []}):
            sarif = prescan_guard.to_sarif(payload)
            self.assertEqual(list(sarif), ["$schema", "version", "runs"])
            self.assertEqual(sarif["$schema"], "https://json.schemastore.org/sarif-2.1.0.json")
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"]), 1)
            run = sarif["runs"][0]
            self.assertEqual(list(run), ["tool", "results"])
            self.assertEqual(run["results"], [])
            driver = run["tool"]["driver"]
            self.assertEqual(list(driver), ["name", "version", "informationUri", "rules"])
            self.assertEqual(driver["name"], "cicd-prescan-guard")
            self.assertEqual(driver["version"], prescan_guard.__version__)
            self.assertEqual(driver["informationUri"], "https://github.com/DeployStarshipMatt/cicd-prescan-guard")
            rules = driver["rules"]
            self.assertEqual([r["id"] for r in rules], list(prescan_guard.RULES))
            for rule in rules:
                meta = prescan_guard.RULES[rule["id"]]
                self.assertEqual(list(rule), ["id", "name", "shortDescription", "fullDescription", "helpUri", "properties"])
                self.assertEqual(
                    rule,
                    {
                        "id": rule["id"],
                        "name": meta["name"],
                        "shortDescription": {"text": meta["shortDescription"]},
                        "fullDescription": {"text": meta["fullDescription"]},
                        "helpUri": meta["helpUri"],
                        "properties": {"tags": meta["tags"], "security-severity": meta["securitySeverity"]},
                    },
                )

    def test_to_sarif_pins_severity_mapping_and_line_boundary_coercion(self) -> None:
        findings = [
            {"ruleId": "NSA-GHA-03", "severity": "critical", "file": "a.yml", "line": 17, "message": "crit"},
            {"ruleId": "NSA-GHA-01", "severity": "high", "file": "b.yml", "line": "42", "message": "high"},
            {"ruleId": "NSA-SUP-01", "severity": "medium", "file": "package.json", "line": 0, "message": "med"},
            {"ruleId": "NSA-TLS-01", "severity": "low", "file": "c.py", "line": -5, "message": "low"},
            {"ruleId": "NSA-SEC-01", "file": "d.py", "line": None, "message": "missing sev"},
            {"ruleId": "NSA-WS-01", "severity": "info", "file": "e.sh", "line": "", "message": "unknown sev"},
            {"ruleId": "NSA-RIM-01", "severity": None, "file": "f.json", "message": "missing line"},
        ]
        results = prescan_guard.to_sarif({"findings": findings})["runs"][0]["results"]
        expected = [
            ("NSA-GHA-03", "error", "crit", "a.yml", 17),
            ("NSA-GHA-01", "error", "high", "b.yml", 42),
            ("NSA-SUP-01", "warning", "med", "package.json", 1),
            ("NSA-TLS-01", "note", "low", "c.py", 1),
            ("NSA-SEC-01", "warning", "missing sev", "d.py", 1),
            ("NSA-WS-01", "warning", "unknown sev", "e.sh", 1),
            ("NSA-RIM-01", "warning", "missing line", "f.json", 1),
        ]
        self.assertEqual(len(results), len(expected))
        for actual, (rule_id, level, msg, uri, start_line) in zip(results, expected):
            self.assertEqual(list(actual), ["ruleId", "level", "message", "locations"])
            self.assertEqual(
                actual,
                {
                    "ruleId": rule_id,
                    "level": level,
                    "message": {"text": msg},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"},
                                "region": {"startLine": start_line},
                            }
                        }
                    ],
                },
            )


if __name__ == "__main__":
    unittest.main()
