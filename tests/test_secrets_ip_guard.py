"""Unit and integration tests for Secrets & IP Denylist Guard (NSA-SEC-01 & NSA-SEC-02)."""

from __future__ import annotations

import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import prescan_guard
import secrets_ip_guard


class TestSecretsDetectionAndRedaction(unittest.TestCase):
    def test_detects_provider_secrets_built_at_runtime(self) -> None:
        samples = [
            ("aws-access-key", "AWS_KEY=" + "AK" + "IA" + "0123456789ABCDEF"),
            ("aws-access-key", "TEMP_KEY=" + "AS" + "IA" + "ABCDEF0123456789"),
            ("github-token", "TOKEN=" + "gh" + "p_" + "a1B2c3D4e5F6g7H8i9J0k1"),
            ("github-token", "OAUTH=" + "gh" + "o_" + "z9Y8x7W6v5U4t3S2r1Q0p9"),
            ("github-pat", "PAT=" + "github_" + "pat_" + "11ABCDEFG0123456789_abcd"),
            ("gitlab-pat", "GL=" + "gl" + "pat-" + "AbCdEfGhIjKlMnOpQrSt01"),
            ("stripe-live-key", "STRIPE=" + "sk_" + "live_" + "1234567890abcdef1234"),
            ("slack-token", "SLACK=" + "xo" + "xb-" + "1234567890-abcdef1234"),
            ("google-api-key", "GCP=" + "AI" + "za" + "SyA1234567890abcdefghijklmnopqrstuv"),
            ("ai-provider-key", "AI=" + "sk-" + "proj-" + "AbCdEfGhIjKlMnOpQrStUvWx"),
            ("pem-private-key", "-----BEGIN " + "RSA " + "PRIVATE KEY-----"),
        ]
        for expected_category, line in samples:
            with self.subTest(expected_category=expected_category):
                self.assertEqual(secrets_ip_guard.match_secret_line(line), expected_category)

    def test_ignores_placeholder_markers_and_clean_lines(self) -> None:
        fake_key = "AK" + "IA" + "0123456789ABCDEF"
        for marker in ("EXAMPLE", "REDACTED", "PLACEHOLDER", "DUMMY"):
            self.assertIsNone(secrets_ip_guard.match_secret_line(f"key={fake_key} # {marker}"))
        self.assertIsNone(secrets_ip_guard.match_secret_line("normal_var = 'hello world'"))
        self.assertIsNone(secrets_ip_guard.match_secret_line(""))

    def test_redact_secret_value_masks_tokens_without_leaking_raw_value(self) -> None:
        tok = "gh" + "p_" + "a1B2c3D4e5F6g7H8i9J0k1"
        redacted = secrets_ip_guard.redact_secret_value(f"Authorization: token {tok}")
        self.assertNotIn(tok, redacted)
        self.assertIn("[REDACTED_SECRET]", redacted)


class TestDenylistConfigAndScanning(unittest.TestCase):
    def test_load_denylist_valid_and_scans_terms_cidrs_regexes_and_filenames(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / ".prescan-denylist.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "terms": ["Project-Cobalt", "internal.corp.local"],
                        "cidrs": ["10.42.0.0/16", "fd00:abcd::/32"],
                        "regexes": [r"CONFIDENTIAL-[0-9]{4}"],
                        "blockedFilenames": [".env", "*.pem", "id_rsa"],
                    }
                ),
                encoding="utf-8",
            )
            cfg = secrets_ip_guard.load_denylist(cfg_path)
            self.assertFalse(cfg.is_empty)

            # Term match (case-insensitive)
            m_term = secrets_ip_guard.scan_denylist_line("deploying project-cobalt now", 3, cfg)
            self.assertEqual([m.category for m in m_term], ["denylist-term"])
            self.assertEqual(m_term[0].rule_id, "NSA-SEC-02")

            # IPv4 CIDR match and non-match
            m_v4 = secrets_ip_guard.scan_denylist_line("HOST = '10.42.9.17'", 5, cfg)
            self.assertEqual([m.category for m in m_v4], ["denylist-cidr"])
            self.assertEqual(secrets_ip_guard.scan_denylist_line("HOST = '10.43.9.17'", 5, cfg), [])

            # IPv6 CIDR match and non-match
            m_v6 = secrets_ip_guard.scan_denylist_line("addr = 'fd00:abcd::42'", 6, cfg)
            self.assertEqual([m.category for m in m_v6], ["denylist-cidr"])
            self.assertEqual(secrets_ip_guard.scan_denylist_line("addr = '2001:db8::1'", 6, cfg), [])

            # Regex match
            m_rx = secrets_ip_guard.scan_denylist_line("doc id: confidential-9012", 8, cfg)
            self.assertEqual([m.category for m in m_rx], ["denylist-regex"])

            # Blocked filename match
            fn_match = secrets_ip_guard.check_blocked_filename("secrets/prod.pem", cfg)
            self.assertIsNotNone(fn_match)
            assert fn_match is not None
            self.assertEqual(fn_match.category, "blocked-filename")
            self.assertIsNone(secrets_ip_guard.check_blocked_filename("src/app.py", cfg))

    def test_load_denylist_fails_closed_on_invalid_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Missing file
            with self.assertRaises(ValueError):
                secrets_ip_guard.load_denylist(root / "missing.json")
            # Invalid JSON
            bad_json = root / "bad.json"
            bad_json.write_text("{not-json", encoding="utf-8")
            with self.assertRaises(ValueError):
                secrets_ip_guard.load_denylist(bad_json)
            # Non-object JSON
            arr_json = root / "arr.json"
            arr_json.write_text("[]", encoding="utf-8")
            with self.assertRaises(ValueError):
                secrets_ip_guard.load_denylist(arr_json)
            # Invalid CIDR
            bad_cidr = root / "bad_cidr.json"
            bad_cidr.write_text(json.dumps({"cidrs": ["999.999.0.0/16"]}), encoding="utf-8")
            with self.assertRaises(ValueError):
                secrets_ip_guard.load_denylist(bad_cidr)
            # Invalid regex
            bad_rx = root / "bad_rx.json"
            bad_rx.write_text(json.dumps({"regexes": ["[unterminated"]}), encoding="utf-8")
            with self.assertRaises(ValueError):
                secrets_ip_guard.load_denylist(bad_rx)
            # Wrong field type
            bad_type = root / "bad_type.json"
            bad_type.write_text(json.dumps({"terms": "not-a-list"}), encoding="utf-8")
            with self.assertRaises(ValueError):
                secrets_ip_guard.load_denylist(bad_type)

            non_utf8 = root / "non_utf8.json"
            non_utf8.write_bytes(b"\xff\xfe\x00\x01")
            with self.assertRaises(ValueError):
                secrets_ip_guard.load_denylist(non_utf8)

            unknown_key = root / "unknown_key.json"
            unknown_key.write_text(json.dumps({"blocked_filenames": ["*.pem"]}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unknown denylist key"):
                secrets_ip_guard.load_denylist(unknown_key)

    def test_blocked_filenames_matching_is_case_insensitive(self) -> None:
        cfg = secrets_ip_guard.DenylistConfig(blocked_filenames=("*.pem", ".env", "secrets/*.key"))
        for path in ("CERT.PEM", "nested/PROD.Pem", ".ENV", "SECRETS/PRIVATE.KEY"):
            match = secrets_ip_guard.check_blocked_filename(path, cfg)
            self.assertIsNotNone(match, f"Expected case-insensitive match for {path}")
            self.assertEqual(match.rule_id, "NSA-SEC-02")
        self.assertIsNone(secrets_ip_guard.check_blocked_filename("README.md", cfg))


class TestSecretsIpGuardCharacterization(unittest.TestCase):
    def test_placeholder_marker_matching_and_additional_secret_variants(self) -> None:
        self.assertTrue(secrets_ip_guard.has_placeholder_marker("token=example_value"))
        self.assertTrue(secrets_ip_guard.has_placeholder_marker("secret = 'Redacted'"))
        self.assertTrue(secrets_ip_guard.has_placeholder_marker("# placeholder key"))
        self.assertTrue(secrets_ip_guard.has_placeholder_marker("dummy_token"))
        self.assertFalse(secrets_ip_guard.has_placeholder_marker("regular_config = 42"))
        self.assertFalse(secrets_ip_guard.has_placeholder_marker(""))

        variants = [
            ("github-token", "U=" + "gh" + "u_" + "A1b2C3d4E5f6G7h8I9j0K1"),
            ("github-token", "S=" + "gh" + "s_" + "A1b2C3d4E5f6G7h8I9j0K1"),
            ("github-token", "R=" + "gh" + "r_" + "A1b2C3d4E5f6G7h8I9j0K1"),
            ("ai-provider-key", "K=" + "sk-" + "ant-api03-" + "AbCdEfGhIjKlMnOpQrStUvWx"),
            ("pem-private-key", "-----BEGIN " + "EC " + "PRIVATE KEY-----"),
            ("pem-private-key", "-----BEGIN " + "OPENSSH " + "PRIVATE KEY-----"),
            ("pem-private-key", "-----BEGIN " + "ENCRYPTED " + "PRIVATE KEY-----"),
            ("pem-private-key", "-----BEGIN " + "DSA " + "PRIVATE KEY-----"),
            ("pem-private-key", "-----BEGIN " + "PRIVATE KEY-----"),
        ]
        for expected_category, line in variants:
            with self.subTest(expected_category=expected_category, line=line[:18]):
                self.assertEqual(secrets_ip_guard.match_secret_line(line), expected_category)

    def test_redact_secret_value_handles_multiple_tokens_custom_replacement_and_clean_text(self) -> None:
        aws_key = "AK" + "IA" + "0123456789ABCDEF"
        gh_tok = "gh" + "p_" + "a1B2c3D4e5F6g7H8i9J0k1"
        raw = f"aws={aws_key} gh={gh_tok}"
        redacted = secrets_ip_guard.redact_secret_value(raw, replacement="<MASKED>")
        self.assertEqual(redacted, "aws=<MASKED> gh=<MASKED>")
        self.assertEqual(secrets_ip_guard.redact_secret_value("safe text only"), "safe text only")

    def test_denylist_config_is_empty_and_default_path_resolution(self) -> None:
        self.assertTrue(secrets_ip_guard.DenylistConfig().is_empty)
        self.assertFalse(secrets_ip_guard.DenylistConfig(terms=("alpha",)).is_empty)
        self.assertFalse(secrets_ip_guard.DenylistConfig(blocked_filenames=(".env",)).is_empty)

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            self.assertIsNone(secrets_ip_guard.default_denylist_path(repo))

            default_file = repo / secrets_ip_guard.DEFAULT_DENYLIST_FILE
            default_file.write_text("{}", encoding="utf-8")
            self.assertEqual(secrets_ip_guard.default_denylist_path(repo), default_file)

            default_file.unlink()
            default_file.symlink_to(repo / "missing-target.json")
            self.assertEqual(secrets_ip_guard.default_denylist_path(repo), default_file)
            with self.assertRaisesRegex(ValueError, "denylist file does not exist"):
                secrets_ip_guard.load_denylist(default_file)

    def test_load_denylist_normalizes_whitespace_nulls_and_nonstrict_cidrs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / ".prescan-denylist.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "terms": ["  Project-Alpha  ", "   ", ""],
                        "cidrs": [" 10.42.9.17/16 "],
                        "regexes": None,
                        "blockedFilenames": ["  *.key ", ""],
                    }
                ),
                encoding="utf-8",
            )
            cfg = secrets_ip_guard.load_denylist(cfg_path)
            self.assertEqual(cfg.terms, ("Project-Alpha",))
            self.assertEqual([str(net) for net in cfg.cidrs], ["10.42.0.0/16"])
            self.assertEqual(cfg.regexes, ())
            self.assertEqual(cfg.blocked_filenames, ("*.key",))
            self.assertEqual(cfg.source_path, str(cfg_path))

            empty_path = Path(td) / "empty.json"
            empty_path.write_text("{}", encoding="utf-8")
            empty_cfg = secrets_ip_guard.load_denylist(empty_path)
            self.assertTrue(empty_cfg.is_empty)
            self.assertEqual(empty_cfg.source_path, str(empty_path))

    def test_load_denylist_rejects_nul_bytes_directories_and_non_string_list_items(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with self.assertRaisesRegex(ValueError, "denylist path contains a NUL byte"):
                secrets_ip_guard.load_denylist(Path(f"{root}/bad\x00.json"))

            subdir = root / "not-a-file"
            subdir.mkdir()
            with self.assertRaisesRegex(ValueError, "denylist file does not exist"):
                secrets_ip_guard.load_denylist(subdir)

            nul_item = root / "nul_item.json"
            nul_item.write_text(json.dumps({"terms": ["ok", "bad\x00term"]}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "denylist field 'terms' contains a NUL byte"):
                secrets_ip_guard.load_denylist(nul_item)

            bad_elem = root / "bad_elem.json"
            bad_elem.write_text(json.dumps({"cidrs": ["10.0.0.0/8", 42]}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "denylist field 'cidrs' must be a list of strings"):
                secrets_ip_guard.load_denylist(bad_elem)

    def test_scan_denylist_line_ordering_dedup_and_invalid_ips(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / ".prescan-denylist.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "terms": ["Codename-One", "Codename-Two"],
                        "cidrs": ["10.42.0.0/16", "10.42.9.0/24", "fd00:abcd::/32"],
                        "regexes": [r"SECRET-[0-9]{3}", r"INTERNAL-[0-9]{3}"],
                    }
                ),
                encoding="utf-8",
            )
            cfg = secrets_ip_guard.load_denylist(cfg_path)

            self.assertEqual(secrets_ip_guard.scan_denylist_line("", 1, cfg), [])
            self.assertEqual(
                secrets_ip_guard.scan_denylist_line("Codename-One 10.42.9.5 SECRET-123", 1, secrets_ip_guard.DenylistConfig()),
                [],
            )
            self.assertEqual(
                secrets_ip_guard.scan_denylist_line("ver=999.999.999.999 time=12:34 bad6=zzzz::1:2:3", 4, cfg),
                [],
            )

            combined_line = "codename-one codename-two 10.42.9.5 fd00:abcd::1 SECRET-123 INTERNAL-456"
            matches = secrets_ip_guard.scan_denylist_line(combined_line, 7, cfg)
            self.assertEqual([m.category for m in matches], ["denylist-term", "denylist-cidr", "denylist-regex"])
            self.assertTrue(all(m.rule_id == "NSA-SEC-02" and m.severity == "high" and m.line == 7 for m in matches))
            self.assertIn("10.42.0.0/16", matches[1].message)

    def test_scan_text_for_denylist_and_windows_filename_normalization(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / ".prescan-denylist.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "terms": ["Codename-Two"],
                        "cidrs": ["fd00:abcd::/32"],
                        "blockedFilenames": ["secrets/*.env"],
                    }
                ),
                encoding="utf-8",
            )
            cfg = secrets_ip_guard.load_denylist(cfg_path)

            fn_win = secrets_ip_guard.check_blocked_filename(r"secrets\prod.env", cfg)
            self.assertEqual(
                fn_win,
                secrets_ip_guard.GuardMatch(
                    rule_id="NSA-SEC-02",
                    severity="high",
                    category="blocked-filename",
                    line=1,
                    message="Sensitive or denylisted file pattern matched (secrets/*.env).",
                ),
            )

            full_matches = secrets_ip_guard.scan_text_for_denylist(
                r"secrets\prod.env",
                "clean line\nCodename-Two on line 2\nhost=fd00:abcd::9\n",
                cfg,
            )
            self.assertEqual(
                [(m.category, m.line) for m in full_matches],
                [("blocked-filename", 1), ("denylist-term", 2), ("denylist-cidr", 3)],
            )
            self.assertEqual(
                secrets_ip_guard.scan_text_for_denylist("secrets/prod.env", "Codename-Two", secrets_ip_guard.DenylistConfig()),
                [],
            )


class TestPrescanGuardDenylistIntegration(unittest.TestCase):
    def test_default_denylist_enforced_by_cli_and_skippable_with_no_denylist(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / ".prescan-denylist.json").write_text(
                json.dumps(
                    {
                        "terms": ["ACME-SECRET-CODENAME"],
                        "cidrs": ["10.99.0.0/16"],
                        "blockedFilenames": [".env"],
                    }
                ),
                encoding="utf-8",
            )
            (repo / "app.py").write_text(
                "endpoint = 'http://10.99.1.5'\n"
                "banner = 'ACME-SECRET-CODENAME'\n",
                encoding="utf-8",
            )
            (repo / ".env").write_text("PORT=8080\n", encoding="utf-8")

            out = io.StringIO()
            with mock.patch("sys.stdout", out):
                rc = prescan_guard.main(["--repo", str(repo), "--strict", "--json"])
            self.assertEqual(rc, 1)
            report = json.loads(out.getvalue())
            self.assertEqual(report["status"], "FAIL")
            rule_ids = [f["ruleId"] for f in report["findings"]]
            self.assertEqual(rule_ids.count("NSA-SEC-02"), 3)
            # Denylist file itself must not self-trigger
            self.assertFalse(any(f["file"] == ".prescan-denylist.json" for f in report["findings"]))

            # SARIF includes NSA-SEC-02 rule and results
            sarif = prescan_guard.to_sarif(report)
            sarif_rule_ids = [r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]]
            self.assertIn("NSA-SEC-02", sarif_rule_ids)

            # --no-denylist bypasses default .prescan-denylist.json
            out_skip = io.StringIO()
            with mock.patch("sys.stdout", out_skip):
                rc_skip = prescan_guard.main(["--repo", str(repo), "--no-denylist", "--strict", "--json"])
            self.assertEqual(rc_skip, 0)
            self.assertEqual(json.loads(out_skip.getvalue())["findingCount"], 0)

    def test_invalid_explicit_denylist_fails_closed_with_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
            err = io.StringIO()
            with mock.patch("sys.stderr", err):
                rc = prescan_guard.main(["--repo", str(repo), "--denylist", "does-not-exist.json"])
            self.assertEqual(rc, 2)
            self.assertIn("does not exist", err.getvalue())


if __name__ == "__main__":
    unittest.main()
