"""Characterization tests for the fail-closed denylist loader (secrets_ip_guard_loader)."""

from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import tempfile
import unittest

import secrets_ip_guard_loader as loader
from secrets_ip_guard_models import DEFAULT_DENYLIST_FILE, DenylistConfig


class _TmpDirCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def write_json(self, payload: object, name: str = "deny.json") -> Path:
        path = self.root / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path


class LoadDenylistTests(_TmpDirCase):
    def test_full_config_is_normalized_and_compiled(self) -> None:
        path = self.write_json(
            {
                "terms": ["  Acme Corp ", "", "   ", "internal-tool"],
                "blockedFilenames": [" secrets.env "],
                "cidrs": ["10.1.2.3/8", "2001:db8::1/32"],
                "regexes": [r"proj-[0-9]+"],
            }
        )

        cfg = loader.load_denylist(path)

        self.assertIsInstance(cfg, DenylistConfig)
        self.assertEqual(cfg.terms, ("Acme Corp", "internal-tool"))
        self.assertEqual(cfg.blocked_filenames, ("secrets.env",))
        # strict=False: host bits are masked rather than rejected.
        self.assertEqual(
            cfg.cidrs,
            (ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("2001:db8::/32")),
        )
        self.assertEqual(len(cfg.regexes), 1)
        source, pattern = cfg.regexes[0]
        self.assertEqual(source, r"proj-[0-9]+")
        self.assertIsNotNone(pattern.search("see PROJ-42"))  # compiled case-insensitive
        self.assertEqual(cfg.source_path, str(path))

    def test_missing_and_null_fields_default_to_empty(self) -> None:
        cfg = loader.load_denylist(self.write_json({"terms": None}))
        self.assertEqual((cfg.terms, cfg.cidrs, cfg.regexes, cfg.blocked_filenames), ((), (), (), ()))

        cfg = loader.load_denylist(self.write_json({}, name="empty.json"))
        self.assertEqual((cfg.terms, cfg.cidrs, cfg.regexes, cfg.blocked_filenames), ((), (), (), ()))

    def test_field_type_errors_fail_closed(self) -> None:
        cases = {
            "terms-not-list": ({"terms": "acme"}, r"denylist field 'terms' must be a list of strings"),
            "cidrs-mixed": ({"cidrs": ["10.0.0.0/8", 7]}, r"denylist field 'cidrs' must be a list of strings"),
            "nul-entry": ({"regexes": ["ok", "bad\x00"]}, r"denylist field 'regexes' contains a NUL byte"),
        }
        for name, (payload, pattern) in cases.items():
            with self.subTest(name):
                with self.assertRaisesRegex(ValueError, pattern):
                    loader.load_denylist(self.write_json(payload, name=f"{name}.json"))

    def test_document_shape_errors_fail_closed(self) -> None:
        unknown = self.write_json({"terms": [], "allowlist": [], "extra": 1}, name="unknown.json")
        with self.assertRaisesRegex(ValueError, r"unknown denylist key\(s\) in .*: allowlist, extra$"):
            loader.load_denylist(unknown)

        not_object = self.write_json(["acme"], name="array.json")
        with self.assertRaisesRegex(ValueError, r"must contain a JSON object"):
            loader.load_denylist(not_object)

        bad_json = self.root / "bad.json"
        bad_json.write_text("{not json", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, r"^invalid JSON in denylist file "):
            loader.load_denylist(bad_json)

    def test_invalid_cidr_and_regex_name_the_entry(self) -> None:
        bad_cidr = self.write_json({"cidrs": ["10.0.0.0/8", "999.1.1.1/8"]}, name="cidr.json")
        with self.assertRaisesRegex(ValueError, r"^invalid CIDR '999\.1\.1\.1/8' in denylist file .*cidr\.json: "):
            loader.load_denylist(bad_cidr)

        bad_regex = self.write_json({"regexes": ["(unclosed"]}, name="regex.json")
        with self.assertRaisesRegex(ValueError, r"^invalid regex '\(unclosed' in denylist file .*regex\.json: "):
            loader.load_denylist(bad_regex)

    def test_unreadable_paths_fail_closed(self) -> None:
        with self.assertRaisesRegex(ValueError, r"^denylist file does not exist: "):
            loader.load_denylist(self.root / "missing.json")
        with self.assertRaisesRegex(ValueError, r"^denylist file does not exist: "):
            loader.load_denylist(self.root)  # a directory is not a file
        with self.assertRaisesRegex(ValueError, r"^denylist path contains a NUL byte$"):
            loader.load_denylist(Path("deny\x00.json"))

        latin1 = self.root / "latin1.json"
        latin1.write_bytes(b'{"terms": ["caf\xe9"]}')
        with self.assertRaisesRegex(ValueError, r"^unable to read denylist file "):
            loader.load_denylist(latin1)


class DefaultDenylistPathTests(_TmpDirCase):
    def test_absent_returns_none(self) -> None:
        self.assertIsNone(loader.default_denylist_path(self.root))

    def test_present_file_is_returned(self) -> None:
        target = self.root / DEFAULT_DENYLIST_FILE
        target.write_text("{}", encoding="utf-8")
        self.assertEqual(loader.default_denylist_path(self.root), target)

    @unittest.skipIf(os.name == "nt", "symlink creation needs privileges on Windows")
    def test_broken_symlink_is_still_returned_so_load_fails_closed(self) -> None:
        link = self.root / DEFAULT_DENYLIST_FILE
        os.symlink(self.root / "nowhere.json", link)
        self.assertEqual(loader.default_denylist_path(self.root), link)
        with self.assertRaisesRegex(ValueError, r"^denylist file does not exist: "):
            loader.load_denylist(link)


if __name__ == "__main__":
    unittest.main()
