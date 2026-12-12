"""Unit tests for audit_trail.py (Immutable Decision & Action Audit Trail)."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import audit_trail
import prescan_guard


ANCHOR_SECRET = "audit-trail-anchor-secret-at-least-32-bytes"


class TestAuditTrailCore(unittest.TestCase):
    def test_append_verify_and_query_hash_chain(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "audit.jsonl"
            e1 = audit_trail.append_event(
                log_path,
                actor="dev-alice",
                action="scan:run",
                resource="repo:demo",
                outcome="PASS",
                details={"findingCount": 0},
                timestamp_utc="2026-12-08T12:00:00Z",
            )
            e2 = audit_trail.append_event(
                log_path,
                actor="view-bob",
                action="rim:generate",
                resource="repo:demo",
                outcome="DENY",
                details={"reason": "insufficient role"},
                timestamp_utc="2026-12-08T12:01:00Z",
            )
            self.assertEqual(e1["prevHash"], audit_trail.GENESIS_PREV_HASH)
            self.assertEqual(e2["prevHash"], e1["entryHash"])

            res = audit_trail.verify_log(log_path)
            self.assertTrue(res.ok, res.errors)
            self.assertEqual(res.event_count, 2)
            self.assertEqual(res.head_hash, e2["entryHash"])

            denies = audit_trail.query_events(log_path, outcome="DENY")
            self.assertEqual(len(denies), 1)
            self.assertEqual(denies[0]["actor"], "view-bob")

    def test_tamper_deletion_reordering_and_malformed_inputs_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "audit.jsonl"
            audit_trail.append_event(log_path, actor="a", action="scan:run", resource="r", outcome="PASS")
            audit_trail.append_event(log_path, actor="b", action="scan:run", resource="r", outcome="FAIL")
            lines = log_path.read_text(encoding="utf-8").splitlines()

            # Tamper field
            tampered = Path(td) / "tampered.jsonl"
            tampered.write_text("\n".join([lines[0].replace('"PASS"', '"FAIL"'), lines[1]]) + "\n", encoding="utf-8")
            self.assertFalse(audit_trail.verify_log(tampered).ok)
            with self.assertRaises(ValueError):
                audit_trail.query_events(tampered)

            # Reorder lines
            reordered = Path(td) / "reordered.jsonl"
            reordered.write_text("\n".join([lines[1], lines[0]]) + "\n", encoding="utf-8")
            self.assertFalse(audit_trail.verify_log(reordered).ok)

            # Delete first line
            deleted = Path(td) / "deleted.jsonl"
            deleted.write_text(lines[1] + "\n", encoding="utf-8")
            self.assertFalse(audit_trail.verify_log(deleted).ok)

            # Malformed UTF-8
            bad_utf8 = Path(td) / "bad_utf8.jsonl"
            bad_utf8.write_bytes(b"\xff\xfe\x00")
            self.assertFalse(audit_trail.verify_log(bad_utf8).ok)

            # Duplicate JSON key
            dup_key = Path(td) / "dup.jsonl"
            dup_key.write_text('{"seq":1,"seq":2}\n', encoding="utf-8")
            self.assertFalse(audit_trail.verify_log(dup_key).ok)

    def test_external_hmac_anchor_detects_whole_file_replacement_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "audit.jsonl"
            anchor_path = Path(td) / "audit.anchor.json"
            audit_trail.append_event(
                log_path,
                actor="alice",
                action="scan:run",
                resource="repo:app",
                outcome="PASS",
                anchor_path=anchor_path,
                anchor_secret=ANCHOR_SECRET,
            )
            snapshot_1 = log_path.read_text(encoding="utf-8")
            audit_trail.append_event(
                log_path,
                actor="alice",
                action="rim:generate",
                resource="repo:app",
                outcome="PASS",
                anchor_path=anchor_path,
                anchor_secret=ANCHOR_SECRET,
            )
            self.assertTrue(
                audit_trail.verify_log(log_path, anchor_path=anchor_path, anchor_secret=ANCHOR_SECRET).ok
            )

            # Rollback log to snapshot_1 while anchor still expects 2 events
            log_path.write_text(snapshot_1, encoding="utf-8")
            res = audit_trail.verify_log(log_path, anchor_path=anchor_path, anchor_secret=ANCHOR_SECRET)
            self.assertFalse(res.ok)
            self.assertTrue(any("anchor mismatch" in err for err in res.errors))

    def test_invalid_inputs_fail_closed(self) -> None:
        import os

        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "audit.jsonl"
            with self.assertRaises(ValueError):
                audit_trail.append_event(log_path, actor="", action="scan:run", resource="r", outcome="PASS")
            with self.assertRaises(ValueError):
                audit_trail.append_event(
                    log_path, actor="a", action="scan:run", resource="r", outcome="PASS", details={"bad": float("nan")}
                )

            # Invalid anchor secret or missing anchor pair must fail BEFORE mutating log_path
            anchor_path = Path(td) / "anchor.json"
            with self.assertRaisesRegex(ValueError, "at least 16 bytes"):
                audit_trail.append_event(
                    log_path,
                    actor="a",
                    action="scan:run",
                    resource="r",
                    outcome="PASS",
                    anchor_path=anchor_path,
                    anchor_secret="short",
                )
            self.assertFalse(log_path.exists())

            with self.assertRaisesRegex(ValueError, "both anchor_path and anchor_secret"):
                audit_trail.append_event(
                    log_path,
                    actor="a",
                    action="scan:run",
                    resource="r",
                    outcome="PASS",
                    anchor_path=anchor_path,
                )
            self.assertFalse(log_path.exists())

            # Symlinked anchor_path must fail closed
            real_anchor = Path(td) / "real.anchor.json"
            real_anchor.write_text("{}\n", encoding="utf-8")
            sym_anchor = Path(td) / "sym.anchor.json"
            os.symlink(real_anchor, sym_anchor)
            with self.assertRaisesRegex(ValueError, "must not be a symlink"):
                audit_trail.append_event(
                    log_path,
                    actor="a",
                    action="scan:run",
                    resource="r",
                    outcome="PASS",
                    anchor_path=sym_anchor,
                    anchor_secret=ANCHOR_SECRET,
                )
            self.assertFalse(log_path.exists())

    def test_boolean_seq_and_anchor_count_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "bool.jsonl"
            body = {
                "seq": True,
                "timestampUtc": "2026-12-08T00:00:00Z",
                "actor": "a",
                "action": "scan:run",
                "resource": "r",
                "outcome": "PASS",
                "details": {},
                "prevHash": audit_trail.GENESIS_PREV_HASH,
            }
            entry = {**body, "entryHash": audit_trail._compute_entry_hash(body)}
            lp.write_text(audit_trail._canonical_json(entry) + "\n", encoding="utf-8")
            res = audit_trail.verify_log(lp)
            self.assertFalse(res.ok)
            self.assertTrue(any("sequence mismatch" in e for e in res.errors))

            valid_lp = Path(td) / "valid.jsonl"
            e1 = audit_trail.append_event(valid_lp, actor="a", action="scan:run", resource="r", outcome="PASS")
            bad_anchor = Path(td) / "bad.anchor.json"
            mac = audit_trail._compute_anchor_mac(e1["entryHash"], 1, ANCHOR_SECRET)
            bad_anchor.write_text(
                audit_trail._canonical_json({"count": True, "headHash": e1["entryHash"], "mac": mac}) + "\n",
                encoding="utf-8",
            )
            res2 = audit_trail.verify_log(valid_lp, anchor_path=bad_anchor, anchor_secret=ANCHOR_SECRET)
            self.assertFalse(res2.ok)
            self.assertTrue(any("anchor mismatch" in e for e in res2.errors))


def _signed(body: dict) -> dict:
    return {**body, "entryHash": audit_trail._compute_entry_hash(body)}


def _event(seq: object, prev_hash: str, **overrides: object) -> dict:
    body = {
        "seq": seq,
        "timestampUtc": "2026-12-08T00:00:00Z",
        "actor": "a",
        "action": "scan:run",
        "resource": "r",
        "outcome": "PASS",
        "details": {},
        "prevHash": prev_hash,
    }
    body.update(overrides)
    return body


def _line(entry: dict) -> str:
    return audit_trail._canonical_json(entry)


_ANCHOR_MISMATCH = "external HMAC anchor mismatch (possible rollback or replacement)"


@dataclass(frozen=True)
class _AnchoredLog:
    """A one-event log, its head hash, and the anchor MAC that matches that head."""

    root: Path
    log: Path
    anchor: Path
    head: str
    mac: str

    def matching_payload(self) -> dict:
        return {"count": 1, "headHash": self.head, "mac": self.mac}

    def verify_with(
        self, payload: object, *, secret: object = ANCHOR_SECRET, log: Path | None = None
    ) -> audit_trail.AuditVerification:
        """Write `payload` as the anchor file, then verify `log` (default: the one-event log) against it."""
        self.anchor.write_text(json.dumps(payload) + "\n", encoding="utf-8")
        return audit_trail.verify_log(self.log if log is None else log, anchor_path=self.anchor, anchor_secret=secret)


def _one_event_anchored_log(root: Path) -> _AnchoredLog:
    log = root / "audit.jsonl"
    head = audit_trail.append_event(log, actor="a", action="x", resource="r", outcome="PASS")["entryHash"]
    mac = audit_trail._compute_anchor_mac(head, 1, ANCHOR_SECRET)
    return _AnchoredLog(root=root, log=log, anchor=root / "anchor.json", head=head, mac=mac)


class TestVerifyLogCharacterization(unittest.TestCase):
    """Pin verify_log's exact results, error text and error order."""

    def test_line_errors_are_reported_in_order_with_chain_carry_over(self) -> None:
        e1 = _signed(_event(1, audit_trail.GENESIS_PREV_HASH))
        e4 = _signed(_event(4, e1["entryHash"]))
        e5 = {**_event(99, "f" * 64), "entryHash": "e" * 64}
        e6 = {**_event(6, "e" * 64), "entryHash": 5}
        e7 = {**_event(7, "e" * 64), "entryHash": "d" * 64}
        e8 = _event(8, "e" * 64)
        lines = [
            _line(e1),
            "",
            "   ",
            "not json",
            '{"seq":3}',
            _line(e4),
            _line(e5),
            _line(e6),
            _line(e7)[:-1] + "",
            _line(e8)[:-1] + ',"entryHash":"x","details":{}}',
        ]
        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "audit.jsonl"
            lp.write_text("\n".join(lines) + "\n", encoding="utf-8")
            res = audit_trail.verify_log(lp)
        self.assertFalse(res.ok)
        # Lines 1 (valid), 4 (valid), 5, 6 count; invalid JSON / key-set errors do not.
        self.assertEqual(res.event_count, 4)
        # A non-string entryHash on line 6 leaves the head at line 5's hash.
        self.assertEqual(res.head_hash, "e" * 64)
        self.assertEqual(
            res.errors,
            (
                "line 2: invalid JSON (Expecting value: line 1 column 1 (char 0))",
                "line 3: unexpected or missing keys",
                "line 5: sequence mismatch (expected 5, got 99)",
                "line 5: prevHash chain break",
                "line 5: entryHash mismatch",
                "line 6: entryHash mismatch",
                "line 7: invalid JSON (Expecting ',' delimiter: line 1 column "
                + str(len(_line(e7)))
                + " (char "
                + str(len(_line(e7)) - 1)
                + "))",
                "line 8: invalid JSON (duplicate JSON key 'details')",
            ),
        )

    def test_canonicalization_error_skips_the_line_without_counting_it(self) -> None:
        e1 = _signed(_event(1, audit_trail.GENESIS_PREV_HASH))
        bad = _line({**_event(2, e1["entryHash"]), "entryHash": "0" * 64}).replace('"details":{}', '"details":{"x":1e999}')
        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "audit.jsonl"
            lp.write_text(_line(e1) + "\n" + bad + "\n", encoding="utf-8")
            res = audit_trail.verify_log(lp)
        self.assertFalse(res.ok)
        self.assertEqual(res.event_count, 1)
        self.assertEqual(res.head_hash, e1["entryHash"])
        self.assertEqual(len(res.errors), 1)
        self.assertTrue(res.errors[0].startswith("line 2: canonicalization error (Out of range float"), res.errors)

    def test_non_object_and_non_standard_constants_are_invalid_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "audit.jsonl"
            lp.write_text('[1, 2]\n{"seq": NaN}\n', encoding="utf-8")
            res = audit_trail.verify_log(lp)
        self.assertEqual(
            res,
            audit_trail.AuditVerification(
                False,
                0,
                audit_trail.GENESIS_PREV_HASH,
                (
                    "line 1: invalid JSON (audit log entry must be a JSON object)",
                    "line 2: invalid JSON (non-standard JSON constant 'NaN')",
                ),
            ),
        )

    def test_empty_log_verifies_ok_at_genesis(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "audit.jsonl"
            lp.write_text("\n\n", encoding="utf-8")
            res = audit_trail.verify_log(lp)
        self.assertEqual(res, audit_trail.AuditVerification(True, 0, audit_trail.GENESIS_PREV_HASH, ()))

    def test_unreadable_paths_return_single_error_without_raising(self) -> None:
        genesis = audit_trail.GENESIS_PREV_HASH
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "missing.jsonl"
            self.assertEqual(
                audit_trail.verify_log(missing),
                audit_trail.AuditVerification(False, 0, genesis, (f"audit log does not exist: {missing}",)),
            )
            directory = Path(td) / "dir.jsonl"
            directory.mkdir()
            self.assertEqual(
                audit_trail.verify_log(directory),
                audit_trail.AuditVerification(False, 0, genesis, (f"audit log path must be a regular file: {directory}",)),
            )
            real = Path(td) / "real.jsonl"
            real.write_text("", encoding="utf-8")
            link = Path(td) / "link.jsonl"
            os.symlink(real, link)
            self.assertEqual(
                audit_trail.verify_log(link),
                audit_trail.AuditVerification(False, 0, genesis, (f"audit log path must not be a symlink: {link}",)),
            )
            self.assertEqual(
                audit_trail.verify_log(Path(td + "/nul\x00.jsonl")),
                audit_trail.AuditVerification(False, 0, genesis, ("audit log path contains a NUL byte",)),
            )
            bad_utf8 = Path(td) / "bad.jsonl"
            bad_utf8.write_bytes(b"\xff\n")
            res = audit_trail.verify_log(bad_utf8)
            self.assertEqual((res.ok, res.event_count, res.head_hash, len(res.errors)), (False, 0, genesis, 1))
            self.assertTrue(res.errors[0].startswith("unable to read audit log: 'utf-8' codec"), res.errors)

    def _assert_matching_anchor_is_accepted(self, fx: _AnchoredLog) -> None:
        self.assertEqual(fx.verify_with(fx.matching_payload()).errors, ())
        self.assertTrue(fx.verify_with(fx.matching_payload(), secret=ANCHOR_SECRET.encode()).ok)
        # A float count equal to the real count is accepted (== comparison).
        float_count = {"count": 1.0, "headHash": fx.head, "mac": fx.mac}
        self.assertEqual(fx.verify_with(float_count).errors, (), float_count)

    def _assert_mismatched_anchor_keeps_counts(self, fx: _AnchoredLog) -> None:
        for payload in (
            {"count": 2, "headHash": fx.head, "mac": fx.mac},
            {"count": 1, "headHash": "a" * 64, "mac": fx.mac},
            {"count": 1, "headHash": fx.head, "mac": 7},
            {"count": 1, "headHash": fx.head, "mac": "0" * 64},
            {"count": 1, "headHash": fx.head},
            {},
        ):
            expected = audit_trail.AuditVerification(False, 1, fx.head, (_ANCHOR_MISMATCH,))
            self.assertEqual(fx.verify_with(payload), expected, payload)

    def _assert_unreadable_anchor_reports_the_cause(self, fx: _AnchoredLog) -> None:
        res = fx.verify_with([1])
        self.assertEqual(res.errors, ("unable to verify external anchor: audit log entry must be a JSON object",))
        res = fx.verify_with(fx.matching_payload(), secret="short")
        self.assertEqual(
            res.errors, ("unable to verify external anchor: audit anchor secret must be at least 16 bytes",)
        )
        fx.anchor.write_text("{", encoding="utf-8")
        res = audit_trail.verify_log(fx.log, anchor_path=fx.anchor, anchor_secret=ANCHOR_SECRET)
        self.assertTrue(res.errors[0].startswith("unable to verify external anchor: Expecting property name"))
        missing = fx.root / "missing.anchor.json"
        res = audit_trail.verify_log(fx.log, anchor_path=missing, anchor_secret=ANCHOR_SECRET)
        self.assertTrue(res.errors[0].startswith("unable to verify external anchor: [Errno 2]"), res.errors)
        link = fx.root / "link.anchor.json"
        os.symlink(fx.anchor, link)
        res = audit_trail.verify_log(fx.log, anchor_path=link, anchor_secret=ANCHOR_SECRET)
        self.assertEqual(res.errors, (f"unable to verify external anchor: audit log path must not be a symlink: {link}",))

    def _assert_half_anchor_pair_is_rejected(self, fx: _AnchoredLog) -> None:
        pair = "both anchor_path and anchor_secret are required for anchor verification"
        expected = audit_trail.AuditVerification(False, 1, fx.head, (pair,))
        self.assertEqual(audit_trail.verify_log(fx.log, anchor_path=fx.anchor), expected)
        self.assertEqual(audit_trail.verify_log(fx.log, anchor_secret=ANCHOR_SECRET), expected)

    def _assert_line_errors_precede_the_anchor_error(self, fx: _AnchoredLog) -> None:
        # Line errors come first; the anchor is checked against the carried head and count.
        broken = fx.root / "broken.jsonl"
        broken.write_text(fx.log.read_text(encoding="utf-8") + "junk\n", encoding="utf-8")
        junk = "line 2: invalid JSON (Expecting value: line 1 column 1 (char 0))"
        res = fx.verify_with(fx.matching_payload(), log=broken)
        self.assertEqual(res.errors, (junk,))
        res = fx.verify_with({"count": 2, "headHash": fx.head, "mac": fx.mac}, log=broken)
        self.assertEqual(res.errors, (junk, _ANCHOR_MISMATCH))

    def test_anchor_errors_follow_line_errors_and_keep_counts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _one_event_anchored_log(Path(td))
            self._assert_matching_anchor_is_accepted(fx)
            self._assert_mismatched_anchor_keeps_counts(fx)
            self._assert_unreadable_anchor_reports_the_cause(fx)
            self._assert_half_anchor_pair_is_rejected(fx)
            self._assert_line_errors_precede_the_anchor_error(fx)


_UTC_SECOND_TIMESTAMP = r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$"


def _independent_canonical_json(obj: dict) -> str:
    """Sorted-key, compact JSON built here rather than by audit_trail, so the tests pin the format."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def _independent_entry_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "entryHash"}
    return hashlib.sha256(_independent_canonical_json(body).encode("utf-8")).hexdigest()


def _independent_anchor_mac(count: int, head: str) -> str:
    return hmac.new(ANCHOR_SECRET.encode(), f"{count}:{head}".encode(), hashlib.sha256).hexdigest()


class TestAppendEventCharacterization(unittest.TestCase):
    """Pin append_event's entry shape, bytes written, validation order and side effects."""

    def _assert_first_entry_is_trimmed_and_ordered(self, e1: dict) -> None:
        self.assertEqual(
            list(e1),
            ["seq", "timestampUtc", "actor", "action", "resource", "outcome", "details", "prevHash", "entryHash"],
        )
        self.assertEqual(
            {k: v for k, v in e1.items() if k != "entryHash"},
            {
                "seq": 1,
                # The timestamp is validated but stored exactly as given.
                "timestampUtc": " 2026-12-08T12:00:00Z ",
                "actor": "alice",
                "action": "scan:run",
                "resource": "repo:x",
                "outcome": "PASS",
                "details": {"b": 2, "a": [1, "z"]},
                "prevHash": audit_trail.GENESIS_PREV_HASH,
            },
        )

    def _assert_first_entry_hash_and_bytes(self, lp: Path, anchor: Path, e1: dict) -> None:
        expected_hash = _independent_entry_hash(e1)
        self.assertEqual(e1["entryHash"], expected_hash)
        self.assertEqual(lp.read_bytes(), (_independent_canonical_json(e1) + "\n").encode("utf-8"))
        mac1 = _independent_anchor_mac(1, expected_hash)
        self.assertEqual(
            anchor.read_bytes(),
            ('{"count":1,"headHash":"' + expected_hash + '","mac":"' + mac1 + '"}\n').encode("ascii"),
        )

    def _assert_second_entry_chains_under_a_bytes_secret(self, lp: Path, anchor: Path, e1: dict) -> None:
        e2 = audit_trail.append_event(
            lp,
            actor="bob",
            action="rim:generate",
            resource="r",
            outcome="DENY",
            anchor_path=anchor,
            anchor_secret=ANCHOR_SECRET.encode(),
        )
        self.assertEqual((e2["seq"], e2["prevHash"], e2["details"]), (2, e1["entryHash"], {}))
        self.assertRegex(e2["timestampUtc"], _UTC_SECOND_TIMESTAMP)
        self.assertEqual(len(lp.read_text(encoding="utf-8").splitlines()), 2)
        mac2 = _independent_anchor_mac(2, e2["entryHash"])
        self.assertEqual(json.loads(anchor.read_text(encoding="utf-8")), {"count": 2, "headHash": e2["entryHash"], "mac": mac2})

    def _assert_unanchored_blank_timestamp_append_keeps_the_anchor(self, lp: Path, anchor: Path) -> None:
        # An empty timestamp falls back to the current UTC time.
        e3 = audit_trail.append_event(lp, actor="c", action="x", resource="r", outcome="PASS", timestamp_utc="")
        self.assertRegex(e3["timestampUtc"], _UTC_SECOND_TIMESTAMP)
        # Appending without the anchor still works and leaves the old anchor untouched.
        self.assertEqual(json.loads(anchor.read_text(encoding="utf-8"))["count"], 2)

    def test_entry_shape_log_bytes_and_anchor_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "nested" / "dir" / "audit.jsonl"
            anchor = Path(td) / "anchors" / "audit.anchor.json"
            e1 = audit_trail.append_event(
                lp,
                actor="  alice ",
                action=" scan:run",
                resource="repo:x ",
                outcome=" PASS ",
                details={"b": 2, "a": [1, "z"]},
                timestamp_utc=" 2026-12-08T12:00:00Z ",
                anchor_path=anchor,
                anchor_secret=ANCHOR_SECRET,
            )
            self._assert_first_entry_is_trimmed_and_ordered(e1)
            self._assert_first_entry_hash_and_bytes(lp, anchor, e1)
            self._assert_second_entry_chains_under_a_bytes_secret(lp, anchor, e1)
            self._assert_unanchored_blank_timestamp_append_keeps_the_anchor(lp, anchor)

    def test_validation_order_and_messages(self) -> None:
        def field_error(name: str) -> str:
            return f"audit field '{name}' must be a non-empty string without NUL bytes"

        ok = {"actor": "a", "action": "x", "resource": "r", "outcome": "PASS"}
        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "audit.jsonl"
            anchor = Path(td) / "anchor.json"
            real = Path(td) / "real.jsonl"
            real.write_text("", encoding="utf-8")
            link = Path(td) / "link.jsonl"
            os.symlink(real, link)
            cases = [
                (dict(ok, actor="", log=link), f"audit log path must not be a symlink: {link}"),
                (
                    dict(ok, actor="", anchor_path=anchor),
                    "both anchor_path and anchor_secret are required when anchoring",
                ),
                (
                    dict(ok, actor="", anchor_secret=ANCHOR_SECRET),
                    "both anchor_path and anchor_secret are required when anchoring",
                ),
                (
                    dict(ok, actor="", anchor_path=link, anchor_secret=ANCHOR_SECRET),
                    f"audit log path must not be a symlink: {link}",
                ),
                (dict(ok, actor=" ", action=""), field_error("actor")),
                (dict(ok, action=None, resource=""), field_error("action")),
                (dict(ok, resource="a\x00b", outcome=""), field_error("resource")),
                (dict(ok, outcome=3, details=[1]), field_error("outcome")),
                (dict(ok, details=[1]), "audit field 'details' must be a JSON object"),
                (dict(ok, timestamp_utc="  "), field_error("timestampUtc")),
                (dict(ok, timestamp_utc="t\x00"), field_error("timestampUtc")),
            ]
            for kwargs, message in cases:
                log = kwargs.pop("log", lp)
                with self.subTest(message=message, kwargs=kwargs):
                    with self.assertRaises(ValueError) as ctx:
                        audit_trail.append_event(log, **kwargs)
                    self.assertEqual(str(ctx.exception), message)
                    self.assertFalse(lp.exists())
                    self.assertFalse(anchor.exists())
                    self.assertEqual(real.read_text(encoding="utf-8"), "")

            # Unserializable details raise before anything is written.
            with self.assertRaises(ValueError):
                audit_trail.append_event(lp, details={"x": float("inf")}, **ok)
            self.assertFalse(lp.exists())

    def test_existing_log_is_verified_before_timestamp_and_never_modified_on_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "audit.jsonl"
            anchor = Path(td) / "anchor.json"
            audit_trail.append_event(
                lp, actor="a", action="x", resource="r", outcome="PASS", anchor_path=anchor, anchor_secret=ANCHOR_SECRET
            )
            good_log = lp.read_bytes()
            good_anchor = anchor.read_bytes()

            # Valid log + blank timestamp: timestamp error, nothing written.
            with self.assertRaisesRegex(ValueError, "^audit field 'timestampUtc'"):
                audit_trail.append_event(lp, actor="a", action="x", resource="r", outcome="PASS", timestamp_utc=" ")
            self.assertEqual(lp.read_bytes(), good_log)

            # Wrong secret: the anchor check fails and the refusal lists the verify errors.
            with self.assertRaises(ValueError) as ctx:
                audit_trail.append_event(
                    lp,
                    actor="a",
                    action="x",
                    resource="r",
                    outcome="PASS",
                    anchor_path=anchor,
                    anchor_secret="another-secret-of-enough-length",
                )
            self.assertEqual(
                str(ctx.exception),
                "cannot append to corrupted audit log: external HMAC anchor mismatch (possible rollback or replacement)",
            )
            with self.assertRaises(ValueError) as ctx:
                audit_trail.append_event(
                    lp, actor="a", action="x", resource="r", outcome="PASS", anchor_path=anchor, anchor_secret="short"
                )
            self.assertEqual(
                str(ctx.exception),
                "cannot append to corrupted audit log: unable to verify external anchor: "
                "audit anchor secret must be at least 16 bytes",
            )
            self.assertEqual((lp.read_bytes(), anchor.read_bytes()), (good_log, good_anchor))

            # Corrupted log is refused before the timestamp is checked; errors are joined with "; ".
            lp.write_bytes(good_log + b"junk\n[]\n")
            with self.assertRaises(ValueError) as ctx:
                audit_trail.append_event(lp, actor="a", action="x", resource="r", outcome="PASS", timestamp_utc=" ")
            self.assertEqual(
                str(ctx.exception),
                "cannot append to corrupted audit log: "
                "line 2: invalid JSON (Expecting value: line 1 column 1 (char 0)); "
                "line 3: invalid JSON (audit log entry must be a JSON object)",
            )
            self.assertEqual(lp.read_bytes(), good_log + b"junk\n[]\n")
            self.assertEqual(anchor.read_bytes(), good_anchor)

    def test_log_line_is_written_before_the_anchor_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "audit.jsonl"
            blocker = Path(td) / "blocker"
            blocker.write_text("", encoding="utf-8")
            anchor = blocker / "anchor.json"
            with self.assertRaises(OSError):
                audit_trail.append_event(
                    lp, actor="a", action="x", resource="r", outcome="PASS", anchor_path=anchor, anchor_secret=ANCHOR_SECRET
                )
            # The log line has already been appended when the anchor write fails.
            self.assertEqual(audit_trail.verify_log(lp).event_count, 1)
            self.assertTrue(audit_trail.verify_log(lp).ok)


class TestPrescanGuardAuditLogIntegration(unittest.TestCase):
    def test_cli_audit_log_records_scan_and_rbac_deny_in_verified_chain(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
            (repo / ".prescan-rbac.json").write_text(
                json.dumps(
                    {
                        "bindings": [
                            {"actor": "dev-alice", "roles": ["developer"], "resources": ["repo:*"]},
                            {"actor": "view-bob", "roles": ["viewer"], "resources": ["repo:*"]},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            audit_path = Path(td) / "audit.jsonl"

            with mock.patch("sys.stdout", io.StringIO()):
                rc1 = prescan_guard.main(
                    ["--repo", str(repo), "--actor", "dev-alice", "--audit-log", str(audit_path), "--strict", "--json"]
                )
            self.assertEqual(rc1, 0)

            with mock.patch("sys.stderr", io.StringIO()):
                rc2 = prescan_guard.main(
                    ["--repo", str(repo), "--actor", "view-bob", "--audit-log", str(audit_path), "--strict", "--json"]
                )
            self.assertEqual(rc2, 2)

            ver = audit_trail.verify_log(audit_path)
            self.assertTrue(ver.ok, ver.errors)
            self.assertEqual(ver.event_count, 2)
            events = audit_trail.query_events(audit_path)
            self.assertEqual([e["outcome"] for e in events], ["PASS", "DENY"])

    def test_cli_relative_symlink_audit_log_fails_closed(self) -> None:
        import os

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
            target = Path(td) / "outside.jsonl"
            target.write_text("", encoding="utf-8")
            os.symlink(target, repo / "link_audit.jsonl")

            err = io.StringIO()
            with mock.patch("sys.stderr", err):
                rc = prescan_guard.main(["--repo", str(repo), "--audit-log", "link_audit.jsonl", "--strict", "--json"])
            self.assertEqual(rc, 2)
            self.assertIn("must not be a symlink", err.getvalue())
            self.assertEqual(target.read_text(encoding="utf-8"), "")


if __name__ == "__main__":
    unittest.main()
