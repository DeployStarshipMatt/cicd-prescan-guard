#!/usr/bin/env python3
"""Characterization of auth_rbac_tokens base64url helpers and mint_signed_token.

Principal and verify_signed_token characterization lives in test_auth_rbac_tokens.py.
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
ROOT = TESTS_DIR.parent
for _p in (str(ROOT), str(TESTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import auth_rbac_tokens as tokens  # noqa: E402
from auth_rbac_tokens_test_helpers import HEADER, SECRET, _forge  # noqa: E402


class Base64UrlHelpersCharacterization(unittest.TestCase):
    def test_encode_strips_padding_and_uses_urlsafe_alphabet(self) -> None:
        self.assertEqual(tokens._b64url_encode(b""), "")
        self.assertEqual(tokens._b64url_encode(b"\x00"), "AA")
        self.assertEqual(tokens._b64url_encode(b"\xfb\xff"), "-_8")

    def test_roundtrip_for_every_padding_length(self) -> None:
        for raw in (b"\x00", b"\x00\x10", b"\x00\x10\x83", bytes(range(256))):
            with self.subTest(length=len(raw)):
                self.assertEqual(tokens._b64url_decode(tokens._b64url_encode(raw)), raw)

    def test_decode_rejects_empty_and_non_alphabet_segments(self) -> None:
        for bad in ("", "AA==", "a+b/", "a.b", "a b", "١٢", "AA\n"):
            with self.subTest(segment=bad):
                with self.assertRaisesRegex(ValueError, "malformed base64url token segment"):
                    tokens._b64url_decode(bad)

    def test_decode_impossible_length_raises_value_error(self) -> None:
        # A single leftover character can never be valid base64; binascii.Error is a ValueError.
        for bad in ("A", "ABCDE"):
            with self.subTest(segment=bad):
                with self.assertRaises(ValueError):
                    tokens._b64url_decode(bad)

    def test_decode_rejects_none_and_non_string_types(self) -> None:
        with self.assertRaisesRegex(ValueError, "malformed base64url token segment"):
            tokens._b64url_decode(None)  # type: ignore[arg-type]
        for bad in (123, b"AA"):
            with self.subTest(segment=bad):
                with self.assertRaises(TypeError):
                    tokens._b64url_decode(bad)  # type: ignore[arg-type]

    def test_encode_buffer_types_and_decode_control_or_padding_edges(self) -> None:
        self.assertEqual(tokens._b64url_encode(bytearray(b"\xfb\xff")), "-_8")
        self.assertEqual(tokens._b64url_encode(memoryview(b"\xfb\xff")), "-_8")
        for bad_raw in ("AA", None):
            with self.subTest(raw=bad_raw):
                with self.assertRaises(TypeError):
                    tokens._b64url_encode(bad_raw)  # type: ignore[arg-type]
        for bad_seg in ("AA\x00", " AA", "AA ", "AA\r", "\u00e9", "=", "=="):
            with self.subTest(segment=bad_seg):
                with self.assertRaisesRegex(ValueError, "malformed base64url token segment"):
                    tokens._b64url_decode(bad_seg)


class MintSignedTokenCharacterization(unittest.TestCase):
    def _parts(self, tok: str) -> tuple[dict, dict, bytes]:
        h, p, s = tok.split(".")
        return (
            json.loads(tokens._b64url_decode(h)),
            json.loads(tokens._b64url_decode(p)),
            tokens._b64url_decode(s),
        )

    def test_exact_layout_is_deterministic(self) -> None:
        tok = tokens.mint_signed_token("alice", ["viewer"], SECRET, now=1000)
        self.assertEqual(tok, tokens.mint_signed_token("alice", ["viewer"], SECRET, now=1000))
        self.assertEqual(tok, _forge({"sub": "alice", "roles": ["viewer"], "res": ["*"], "iat": 1000, "exp": 4600}))
        header, payload, sig = self._parts(tok)
        self.assertEqual(header, HEADER)
        self.assertEqual(list(payload), ["exp", "iat", "res", "roles", "sub"])
        self.assertEqual(len(sig), 32)
        self.assertNotIn("=", tok)

    def test_strips_actor_roles_and_resources_and_drops_blank_entries(self) -> None:
        tok = tokens.mint_signed_token(
            "  alice ", [" dev ", "", "   ", 7, None], SECRET, resources=[" repo:a/* ", "", 3], now=0
        )
        _, payload, _ = self._parts(tok)
        self.assertEqual(payload["sub"], "alice")
        self.assertEqual(payload["roles"], ["dev"])
        self.assertEqual(payload["res"], ["repo:a/*"])

    def test_role_string_is_iterated_per_character(self) -> None:
        # Pinned quirk: roles is any iterable, so a bare string yields one role per character.
        _, payload, _ = self._parts(tokens.mint_signed_token("alice", "ab", SECRET, now=0))
        self.assertEqual(payload["roles"], ["a", "b"])

    def test_ttl_sets_exp_and_now_is_truncated(self) -> None:
        _, payload, _ = self._parts(tokens.mint_signed_token("a", ["r"], SECRET, ttl_seconds=1, now=99.9))
        self.assertEqual((payload["iat"], payload["exp"]), (99, 100))

    def test_default_now_reads_and_truncates_wall_clock(self) -> None:
        with mock.patch.object(tokens.time, "time", return_value=1700000123.89) as clock:
            tok = tokens.mint_signed_token("alice", ["viewer"], SECRET, ttl_seconds=120)
        clock.assert_called_once()
        _, payload, _ = self._parts(tok)
        self.assertEqual((payload["iat"], payload["exp"]), (1700000123, 1700000243))

    def test_zero_and_negative_now_do_not_consult_wall_clock(self) -> None:
        with mock.patch.object(tokens.time, "time", side_effect=AssertionError("clock should not be called")):
            _, p_zero, _ = self._parts(tokens.mint_signed_token("a", ["r"], SECRET, ttl_seconds=5, now=0))
            _, p_neg, _ = self._parts(tokens.mint_signed_token("a", ["r"], SECRET, ttl_seconds=50, now=-100))
        self.assertEqual((p_zero["iat"], p_zero["exp"]), (0, 5))
        self.assertEqual((p_neg["iat"], p_neg["exp"]), (-100, -50))

    def test_single_pass_generators_and_duplicates_preserve_order(self) -> None:
        roles_gen = (r for r in [" dev ", "ops", "dev"])
        res_gen = (r for r in [" repo:a/* ", "repo:b/*", "repo:a/*"])
        _, payload, _ = self._parts(
            tokens.mint_signed_token("álice", roles_gen, SECRET, resources=res_gen, ttl_seconds=10**12, now=1)
        )
        self.assertEqual(payload["sub"], "álice")
        self.assertEqual(payload["roles"], ["dev", "ops", "dev"])
        self.assertEqual(payload["res"], ["repo:a/*", "repo:b/*", "repo:a/*"])
        self.assertEqual(payload["exp"], 1 + 10**12)

    def test_token_id_included_only_when_truthy(self) -> None:
        _, with_id, _ = self._parts(tokens.mint_signed_token("a", ["r"], SECRET, now=0, token_id="t-1"))
        _, spaces_id, _ = self._parts(tokens.mint_signed_token("a", ["r"], SECRET, now=0, token_id="   "))
        _, empty_id, _ = self._parts(tokens.mint_signed_token("a", ["r"], SECRET, now=0, token_id=""))
        self.assertEqual(with_id["jti"], "t-1")
        self.assertEqual(spaces_id["jti"], "   ")
        self.assertNotIn("jti", empty_id)

    def test_secret_length_boundary_is_16_bytes_measured_in_utf8(self) -> None:
        tokens.mint_signed_token("a", ["r"], "x" * 16, now=0)
        tokens.mint_signed_token("a", ["r"], b"x" * 16, now=0)
        tokens.mint_signed_token("a", ["r"], bytearray(b"x" * 16), now=0)
        tokens.mint_signed_token("a", ["r"], memoryview(b"x" * 16), now=0)
        tokens.mint_signed_token("a", ["r"], "é" * 8, now=0)  # 8 chars, 16 UTF-8 bytes
        for short in ("x" * 15, b"x" * 15, bytearray(b"x" * 15), memoryview(b"x" * 15), "é" * 7 + "a", "", b""):
            with self.subTest(secret=short):
                with self.assertRaisesRegex(ValueError, "at least 16 bytes"):
                    tokens.mint_signed_token("a", ["r"], short, now=0)

    def test_str_bytes_bytearray_and_memoryview_secrets_sign_identically(self) -> None:
        expected = tokens.mint_signed_token("a", ["r"], SECRET, now=0)
        raw = SECRET.encode("utf-8")
        for candidate in (raw, bytearray(raw), memoryview(raw)):
            with self.subTest(secret_type=type(candidate).__name__):
                self.assertEqual(tokens.mint_signed_token("a", ["r"], candidate, now=0), expected)

    def test_non_iterable_roles_resources_and_none_secret_raise_type_error(self) -> None:
        with self.assertRaises(TypeError):
            tokens.mint_signed_token("a", None, SECRET)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            tokens.mint_signed_token("a", ["r"], SECRET, resources=None)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            tokens.mint_signed_token("a", ["r"], None)  # type: ignore[arg-type]

    def test_invalid_actor(self) -> None:
        for actor in ("", "   ", "\t\n\r", "\u00a0", "al\x00ice", "\x00alice", "alice\x00", None, 5, b"alice"):
            with self.subTest(actor=actor):
                with self.assertRaisesRegex(ValueError, "actor must be a non-empty string"):
                    tokens.mint_signed_token(actor, ["r"], SECRET)  # type: ignore[arg-type]

    def test_invalid_roles(self) -> None:
        for roles in ([], ["", "  "], [None, 1], ()):
            with self.subTest(roles=roles):
                with self.assertRaisesRegex(ValueError, "at least one non-empty role"):
                    tokens.mint_signed_token("a", roles, SECRET)  # type: ignore[arg-type]

    def test_invalid_resources(self) -> None:
        for res in ([], [" "], [None]):
            with self.subTest(resources=res):
                with self.assertRaisesRegex(ValueError, "at least one non-empty resource pattern"):
                    tokens.mint_signed_token("a", ["r"], SECRET, resources=res)  # type: ignore[arg-type]

    def test_invalid_ttl(self) -> None:
        for ttl in (0, -1, True, False, 1.5, "60", None):
            with self.subTest(ttl=ttl):
                with self.assertRaisesRegex(ValueError, "ttl_seconds must be a positive integer"):
                    tokens.mint_signed_token("a", ["r"], SECRET, ttl_seconds=ttl)  # type: ignore[arg-type]

    def test_validation_order_actor_roles_resources_ttl_secret(self) -> None:
        cases = [
            (("", [], "s"), {"resources": [], "ttl_seconds": 0}, "actor"),
            (("a", [], "s"), {"resources": [], "ttl_seconds": 0}, "role"),
            (("a", ["r"], "s"), {"resources": [], "ttl_seconds": 0}, "resource"),
            (("a", ["r"], "s"), {"ttl_seconds": 0}, "ttl_seconds"),
            (("a", ["r"], "s"), {}, "16 bytes"),
        ]
        for args, kwargs, expected in cases:
            with self.subTest(expected=expected):
                with self.assertRaisesRegex(ValueError, expected):
                    tokens.mint_signed_token(*args, **kwargs)

    def test_resource_string_token_id_whitespace_and_degenerate_now_secret(self) -> None:
        _, payload, _ = self._parts(tokens.mint_signed_token("a", ["r"], SECRET, resources="ab", now=-0.9, token_id="  j-1  "))
        self.assertEqual(payload["res"], ["a", "b"])
        self.assertEqual((payload["iat"], payload["exp"]), (0, 3600))
        self.assertEqual(payload["jti"], "  j-1  ")
        with self.assertRaisesRegex(ValueError, "at least 16 bytes"):
            tokens.mint_signed_token("a", ["r"], "short", now="bad")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            tokens.mint_signed_token("a", ["r"], SECRET, now=float("nan"))  # type: ignore[arg-type]
        for bad_inf in (float("inf"), float("-inf")):
            with self.assertRaises(OverflowError):
                tokens.mint_signed_token("a", ["r"], SECRET, now=bad_inf)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            tokens.mint_signed_token("a", ["r"], SECRET, now=[])  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            tokens.mint_signed_token("a", ["r"], -1)  # type: ignore[arg-type]
        with self.assertRaises(UnicodeEncodeError):
            tokens.mint_signed_token("a", ["r"], "\ud800" * 16)
        with self.assertRaises(TypeError):
            tokens.mint_signed_token("a", ["r"], SECRET, now=0, token_id=object())  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
