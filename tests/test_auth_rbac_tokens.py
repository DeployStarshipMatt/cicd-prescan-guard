#!/usr/bin/env python3
"""Characterization of auth_rbac_tokens (signed principal tokens).

Pins the base64url helpers, the exact token layout produced by
mint_signed_token, its input validation, and the fail-closed checks in
verify_signed_token together with the order they run in. Payload-shape
checks are reached with tokens signed by an independent HMAC helper here,
so a bad payload is rejected for its shape and not for its signature.
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import hmac
import json
import unittest
from unittest import mock

import auth_rbac_tokens as tokens

SECRET = "test-signing-secret-at-least-32-bytes-long"
OTHER_SECRET = "different-secret-at-least-32-bytes-long"
HEADER = {"alg": "HS256", "typ": "PRESCAN-RBAC"}


def _seg(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _json_seg(value: object) -> str:
    return _seg(json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8"))


def _sign(h_seg: str, p_seg: str, secret: str = SECRET) -> str:
    sig = hmac.new(secret.encode("utf-8"), f"{h_seg}.{p_seg}".encode("ascii"), hashlib.sha256).digest()
    return f"{h_seg}.{p_seg}.{_seg(sig)}"


def _forge(payload: object, header: object = None, secret: str = SECRET) -> str:
    """Build a correctly signed token around an arbitrary header/payload."""
    return _sign(_json_seg(HEADER if header is None else header), _json_seg(payload), secret)


def _payload(**overrides: object) -> dict:
    base = {"sub": "alice", "roles": ["viewer"], "res": ["*"], "iat": 1000, "exp": 2000}
    base.update(overrides)
    return {k: v for k, v in base.items() if v is not _DROP}


_DROP = object()


class PrincipalCharacterization(unittest.TestCase):
    def test_defaults(self) -> None:
        p = tokens.Principal(actor="alice", roles=("viewer",))
        self.assertEqual(p.resources, ("*",))
        self.assertIsNone(p.token_id)

    def test_is_frozen(self) -> None:
        p = tokens.Principal(actor="alice", roles=("viewer",))
        with self.assertRaises(dataclasses.FrozenInstanceError):
            p.actor = "mallory"  # type: ignore[misc]

    def test_equality_is_by_value(self) -> None:
        self.assertEqual(
            tokens.Principal("a", ("r",), ("x",), "t"),
            tokens.Principal("a", ("r",), ("x",), "t"),
        )
        self.assertNotEqual(
            tokens.Principal("a", ("r",), ("x",), "t"),
            tokens.Principal("a", ("r",), ("x",), "t2"),
        )
        self.assertNotEqual(
            tokens.Principal("a", ("r",), ("x",), "t"),
            tokens.Principal("a", ("r",), ("y",), "t"),
        )

    def test_is_hashable_for_sets_and_dicts(self) -> None:
        p1 = tokens.Principal("alice", ("viewer",), ("repo:*",), "j-1")
        p2 = tokens.Principal("alice", ("viewer",), ("repo:*",), "j-1")
        self.assertEqual(hash(p1), hash(p2))
        self.assertEqual(len({p1, p2}), 1)
        self.assertEqual({p1: "ok"}[p2], "ok")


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


class VerifySignedTokenCharacterization(unittest.TestCase):
    def test_roundtrip_returns_principal(self) -> None:
        tok = tokens.mint_signed_token("alice", ["dev", "ops"], SECRET, resources=["r:1", "r:2"], now=10, token_id="j")
        self.assertEqual(
            tokens.verify_signed_token(tok, SECRET, now=11),
            tokens.Principal("alice", ("dev", "ops"), ("r:1", "r:2"), "j"),
        )

    def test_bytes_bytearray_and_memoryview_secrets_verify_str_signed_token(self) -> None:
        tok = tokens.mint_signed_token("a", ["r"], SECRET, now=0)
        raw = SECRET.encode("utf-8")
        for candidate in (raw, bytearray(raw), memoryview(raw)):
            with self.subTest(secret_type=type(candidate).__name__):
                self.assertEqual(tokens.verify_signed_token(tok, candidate, now=0).actor, "a")

    def test_verify_secret_utf8_boundary_and_none_type_error(self) -> None:
        tok = tokens.mint_signed_token("a", ["r"], "é" * 8, now=0)
        self.assertEqual(tokens.verify_signed_token(tok, "é" * 8, now=0).actor, "a")
        for short in ("x" * 15, b"x" * 15, bytearray(b"x" * 15), memoryview(b"x" * 15), "é" * 7 + "a", "", b""):
            with self.subTest(secret=short):
                with self.assertRaisesRegex(ValueError, "at least 16 bytes"):
                    tokens.verify_signed_token(tok, short, now=0)
        with self.assertRaises(TypeError):
            tokens.verify_signed_token(tok, None, now=0)  # type: ignore[arg-type]

    def test_expiry_boundary_is_exclusive(self) -> None:
        tok = tokens.mint_signed_token("a", ["r"], SECRET, ttl_seconds=60, now=1000)
        self.assertEqual(tokens.verify_signed_token(tok, SECRET, now=1059).actor, "a")
        self.assertEqual(tokens.verify_signed_token(tok, SECRET, now=1059.9).actor, "a")
        for now in (1060, 1061, 10**12):
            with self.subTest(now=now):
                with self.assertRaisesRegex(ValueError, "token expired"):
                    tokens.verify_signed_token(tok, SECRET, now=now)

    def test_default_now_uses_wall_clock_and_zero_now_skips_clock(self) -> None:
        tok = tokens.mint_signed_token("a", ["r"], SECRET, ttl_seconds=60, now=1000)
        with mock.patch.object(tokens.time, "time", return_value=1059.9) as clock:
            self.assertEqual(tokens.verify_signed_token(tok, SECRET).actor, "a")
        clock.assert_called_once()
        with mock.patch.object(tokens.time, "time", return_value=1060.0):
            with self.assertRaisesRegex(ValueError, "token expired"):
                tokens.verify_signed_token(tok, SECRET)
        with mock.patch.object(tokens.time, "time", side_effect=AssertionError("clock should not be called")):
            self.assertEqual(tokens.verify_signed_token(tok, SECRET, now=0).actor, "a")

    def test_zero_and_negative_exp_boundaries(self) -> None:
        tok_zero = _forge(_payload(exp=0))
        self.assertEqual(tokens.verify_signed_token(tok_zero, SECRET, now=-1).actor, "alice")
        with self.assertRaisesRegex(ValueError, "token expired"):
            tokens.verify_signed_token(tok_zero, SECRET, now=0)

        tok_neg = _forge(_payload(exp=-10))
        self.assertEqual(tokens.verify_signed_token(tok_neg, SECRET, now=-11).actor, "alice")
        with self.assertRaisesRegex(ValueError, "token expired"):
            tokens.verify_signed_token(tok_neg, SECRET, now=-10)

    def test_iat_is_not_checked_so_future_missing_or_non_int_iat_verifies(self) -> None:
        tok = tokens.mint_signed_token("a", ["r"], SECRET, now=5000)
        self.assertEqual(tokens.verify_signed_token(tok, SECRET, now=0).actor, "a")
        self.assertEqual(tokens.verify_signed_token(_forge(_payload(iat=_DROP)), SECRET, now=1000).actor, "alice")
        self.assertEqual(tokens.verify_signed_token(_forge(_payload(iat="later")), SECRET, now=1000).actor, "alice")

    def test_non_string_or_wrong_segment_count(self) -> None:
        for bad in (None, 123, b"a.b.c", "", "a.b", "a.b.c.d", "...", "abc"):
            with self.subTest(token=bad):
                with self.assertRaisesRegex(ValueError, "invalid token format"):
                    tokens.verify_signed_token(bad, SECRET)  # type: ignore[arg-type]

    def test_short_secret_is_rejected_before_decoding(self) -> None:
        with self.assertRaisesRegex(ValueError, "at least 16 bytes"):
            tokens.verify_signed_token("!.!.!", "x" * 15)

    def test_malformed_segments(self) -> None:
        good = tokens.mint_signed_token("a", ["r"], SECRET, now=0)
        h, p, s = good.split(".")
        bad_utf8 = _seg(b"\xff\xfe")  # hoisted: backslashes in f-string expressions need 3.12+
        for bad in (
            f".{p}.{s}",
            f"{h}..{s}",
            f"{h}.{p}.",
            f" {good}",
            f"{good} ",
            f"{good}\n",
            f"{h}=.{p}.{s}",
            f"{bad_utf8}.{p}.{s}",
            f"{_seg(b'not json')}.{p}.{s}",
            f"{h}.{_seg(b'{')}.{s}",
            f"{h}.{bad_utf8}.{s}",
            f"{h}.{p}.A",
            f"{h}.{p}.!",
        ):
            with self.subTest(token=bad):
                with self.assertRaisesRegex(ValueError, "^malformed token payload: "):
                    tokens.verify_signed_token(bad, SECRET, now=0)

    def test_header_extra_fields_allowed_when_signed_and_tampered_header_fails_signature(self) -> None:
        extra_header = {"alg": "HS256", "typ": "PRESCAN-RBAC", "kid": "k1"}
        signed = _forge(_payload(), header=extra_header)
        self.assertEqual(tokens.verify_signed_token(signed, SECRET, now=1000).actor, "alice")

        good = tokens.mint_signed_token("a", ["r"], SECRET, now=0)
        _, p, s = good.split(".")
        rewritten_h = _seg(b'{"alg": "HS256", "typ": "PRESCAN-RBAC"}')
        with self.assertRaisesRegex(ValueError, "invalid token signature"):
            tokens.verify_signed_token(f"{rewritten_h}.{p}.{s}", SECRET, now=0)

    def test_unsupported_header(self) -> None:
        p = _payload()
        for header in (
            {"alg": "none", "typ": "PRESCAN-RBAC"},
            {"alg": "HS512", "typ": "PRESCAN-RBAC"},
            {"alg": "HS256", "typ": "JWT"},
            {"alg": "HS256"},
            {},
            ["HS256"],
            "HS256",
        ):
            with self.subTest(header=header):
                with self.assertRaisesRegex(ValueError, "unsupported token header"):
                    tokens.verify_signed_token(_forge(p, header=header), SECRET, now=1000)

    def test_header_is_checked_before_signature(self) -> None:
        tok = _forge(_payload(), header={"alg": "none", "typ": "PRESCAN-RBAC"}, secret=OTHER_SECRET)
        with self.assertRaisesRegex(ValueError, "unsupported token header"):
            tokens.verify_signed_token(tok, SECRET, now=1000)

    def test_signature_mismatch(self) -> None:
        good = tokens.mint_signed_token("a", ["r"], SECRET, now=0)
        h, p, s = good.split(".")
        tampered_payload = _json_seg(_payload(sub="mallory", exp=10**10))
        zero_sig = _seg(bytes(32))
        for bad in (
            tokens.mint_signed_token("a", ["r"], OTHER_SECRET, now=0),
            f"{h}.{tampered_payload}.{s}",
            f"{h}.{p}.{s[:-3]}",  # truncated to 30 bytes: valid base64, wrong length
            f"{h}.{p}.{zero_sig}",
        ):
            with self.subTest(token=bad):
                with self.assertRaisesRegex(ValueError, "invalid token signature"):
                    tokens.verify_signed_token(bad, SECRET, now=0)

    def test_signature_is_checked_before_payload_shape(self) -> None:
        with self.assertRaisesRegex(ValueError, "invalid token signature"):
            tokens.verify_signed_token(_forge([1, 2], secret=OTHER_SECRET), SECRET, now=0)

    def test_signed_non_object_payload(self) -> None:
        for payload in ([], [1], "alice", 1, None):
            with self.subTest(payload=payload):
                with self.assertRaisesRegex(ValueError, "token payload must be a JSON object"):
                    tokens.verify_signed_token(_forge(payload), SECRET, now=0)

    def test_signed_payload_with_bad_sub(self) -> None:
        for sub in (_DROP, "", "  ", None, 7, ["alice"]):
            with self.subTest(sub=sub):
                with self.assertRaisesRegex(ValueError, "token missing valid 'sub'"):
                    tokens.verify_signed_token(_forge(_payload(sub=sub)), SECRET, now=1000)

    def test_signed_payload_with_bad_roles(self) -> None:
        for roles in (_DROP, [], "viewer", ["viewer", ""], ["viewer", " "], ["viewer", 1], None, {"viewer": 1}):
            with self.subTest(roles=roles):
                with self.assertRaisesRegex(ValueError, "token missing valid 'roles'"):
                    tokens.verify_signed_token(_forge(_payload(roles=roles)), SECRET, now=1000)

    def test_signed_payload_with_bad_res(self) -> None:
        for res in ([], "*", ["*", ""], [None], None):
            with self.subTest(res=res):
                with self.assertRaisesRegex(ValueError, "token missing valid 'res'"):
                    tokens.verify_signed_token(_forge(_payload(res=res)), SECRET, now=1000)

    def test_missing_res_defaults_to_wildcard(self) -> None:
        principal = tokens.verify_signed_token(_forge(_payload(res=_DROP)), SECRET, now=1000)
        self.assertEqual(principal.resources, ("*",))

    def test_signed_payload_with_bad_exp(self) -> None:
        for exp in (_DROP, None, True, False, 2000.0, "2000", [2000]):
            with self.subTest(exp=exp):
                with self.assertRaisesRegex(ValueError, "token missing integer 'exp'"):
                    tokens.verify_signed_token(_forge(_payload(exp=exp)), SECRET, now=1000)

    def test_payload_checks_run_sub_roles_res_exp_expiry_then_jti(self) -> None:
        cases = [
            (_payload(sub="", roles=[], res=[], exp=None, jti=1), "'sub'"),
            (_payload(roles=[], res=[], exp=None, jti=1), "'roles'"),
            (_payload(res=[], exp=None, jti=1), "'res'"),
            (_payload(exp=None, jti=1), "'exp'"),
            (_payload(exp=1000, jti=1), "expired"),
            (_payload(jti=1), "'jti' must be a string"),
        ]
        for payload, expected in cases:
            with self.subTest(expected=expected):
                with self.assertRaisesRegex(ValueError, expected):
                    tokens.verify_signed_token(_forge(payload), SECRET, now=1000)

    def test_jti_handling(self) -> None:
        self.assertIsNone(tokens.verify_signed_token(_forge(_payload()), SECRET, now=1000).token_id)
        self.assertIsNone(tokens.verify_signed_token(_forge(_payload(jti=None)), SECRET, now=1000).token_id)
        self.assertEqual(tokens.verify_signed_token(_forge(_payload(jti="")), SECRET, now=1000).token_id, "")
        for jti in (1, True, ["j"], {"j": 1}):
            with self.subTest(jti=jti):
                with self.assertRaisesRegex(ValueError, "token 'jti' must be a string"):
                    tokens.verify_signed_token(_forge(_payload(jti=jti)), SECRET, now=1000)

    def test_verified_fields_are_stripped_and_extra_claims_ignored(self) -> None:
        tok = _forge(_payload(sub=" alice ", roles=[" dev "], res=[" r:1 "], extra={"admin": True}))
        self.assertEqual(
            tokens.verify_signed_token(tok, SECRET, now=1000),
            tokens.Principal("alice", ("dev",), ("r:1",), None),
        )

    def test_reexported_from_auth_rbac_guard(self) -> None:
        import auth_rbac_guard

        self.assertIs(auth_rbac_guard.Principal, tokens.Principal)
        self.assertIs(auth_rbac_guard.mint_signed_token, tokens.mint_signed_token)
        self.assertIs(auth_rbac_guard.verify_signed_token, tokens.verify_signed_token)

    def test_unicode_fields_roundtrip_intact(self) -> None:
        tok = tokens.mint_signed_token(
            "  ren\u00e9e  ",
            [" \u00e9diteur ", "auditor"],
            SECRET,
            resources=[" repo:org/\u03b1-* "],
            now=1000,
            token_id="jti-\u2713",
        )
        principal = tokens.verify_signed_token(tok, SECRET, now=1001)
        self.assertEqual(
            principal,
            tokens.Principal("ren\u00e9e", ("\u00e9diteur", "auditor"), ("repo:org/\u03b1-*",), "jti-\u2713"),
        )

    def test_non_numeric_now_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            tokens.mint_signed_token("alice", ["viewer"], SECRET, now="not-a-timestamp")  # type: ignore[arg-type]
        tok = tokens.mint_signed_token("alice", ["viewer"], SECRET, now=1000)
        with self.assertRaises(ValueError):
            tokens.verify_signed_token(tok, SECRET, now="not-a-timestamp")  # type: ignore[arg-type]

    def test_additional_header_payload_res_and_jti_edge_types_fail_closed(self) -> None:
        base_payload = _payload()
        for header in (None, 123, {"typ": "PRESCAN-RBAC"}):
            with self.subTest(header=header):
                tok = _sign(_json_seg(header), _json_seg(base_payload))
                with self.assertRaisesRegex(ValueError, "unsupported token header"):
                    tokens.verify_signed_token(tok, SECRET, now=1000)

        for non_obj_payload in (True, False):
            with self.subTest(payload=non_obj_payload):
                with self.assertRaisesRegex(ValueError, "token payload must be a JSON object"):
                    tokens.verify_signed_token(_forge(non_obj_payload), SECRET, now=1000)

        for bad_res in (["*", "   "], {"*": 1}):
            with self.subTest(res=bad_res):
                with self.assertRaisesRegex(ValueError, "token missing valid 'res'"):
                    tokens.verify_signed_token(_forge(_payload(res=bad_res)), SECRET, now=1000)

        with self.assertRaisesRegex(ValueError, "token 'jti' must be a string"):
            tokens.verify_signed_token(_forge(_payload(jti=False)), SECRET, now=1000)

    def test_format_precedes_secret_and_segment_decoding_precedes_header(self) -> None:
        for bad_tok, bad_sec in (("bad", "x" * 5), (None, None)):
            with self.subTest(token=bad_tok, secret=bad_sec):
                with self.assertRaisesRegex(ValueError, "invalid token format"):
                    tokens.verify_signed_token(bad_tok, bad_sec)  # type: ignore[arg-type]
        bad_hdr = _json_seg({"alg": "none", "typ": "PRESCAN-RBAC"})
        for malformed in (f"{bad_hdr}.{_seg(b'{')}.{_seg(bytes(32))}", f"{bad_hdr}.{_json_seg(_payload())}.!"):
            with self.subTest(token=malformed):
                with self.assertRaisesRegex(ValueError, "^malformed token payload: "):
                    tokens.verify_signed_token(malformed, SECRET, now=1000)

    def test_header_case_whitespace_and_signature_tamper_invariants(self) -> None:
        for hdr in (
            {"alg": "hs256", "typ": "PRESCAN-RBAC"},
            {"alg": "HS256", "typ": "prescan-rbac"},
            {"alg": " HS256 ", "typ": "PRESCAN-RBAC"},
            {"alg": "HS256", "typ": " PRESCAN-RBAC "},
        ):
            with self.subTest(header=hdr):
                with self.assertRaisesRegex(ValueError, "unsupported token header"):
                    tokens.verify_signed_token(_forge(_payload(), header=hdr), SECRET, now=1000)

        tok = tokens.mint_signed_token("alice", ["viewer"], SECRET, now=1000)
        h, p, s = tok.split(".")
        raw_sig = bytearray(tokens._b64url_decode(s))
        flip_first = bytes([raw_sig[0] ^ 1, *raw_sig[1:]])
        flip_last = bytes([*raw_sig[:-1], raw_sig[-1] ^ 1])
        for bad_sig in (flip_first, flip_last, bytes(31), bytes(33), bytes(64)):
            with self.subTest(sig_len=len(bad_sig)):
                with self.assertRaisesRegex(ValueError, "invalid token signature"):
                    tokens.verify_signed_token(f"{h}.{p}.{_seg(bad_sig)}", SECRET, now=1000)
        with self.assertRaisesRegex(ValueError, "unsupported token header"):
            tokens.verify_signed_token(f"{p}.{h}.{s}", SECRET, now=1000)
        with mock.patch.object(tokens.hmac, "compare_digest", wraps=hmac.compare_digest) as cmp_mock:
            self.assertEqual(tokens.verify_signed_token(tok, SECRET, now=1000).actor, "alice")
            with self.assertRaisesRegex(ValueError, "invalid token signature"):
                tokens.verify_signed_token(f"{h}.{p}.{_seg(flip_last)}", SECRET, now=1000)
        self.assertEqual(cmp_mock.call_count, 2)

    def test_same_second_negative_float_degenerate_now_and_check_order(self) -> None:
        tok = tokens.mint_signed_token("alice", ["viewer"], SECRET, ttl_seconds=1, now=1000)
        self.assertEqual(tokens.verify_signed_token(tok, SECRET, now=1000).actor, "alice")
        self.assertEqual(tokens.verify_signed_token(tok, SECRET, now=1000.999).actor, "alice")
        with self.assertRaisesRegex(ValueError, "token expired"):
            tokens.verify_signed_token(tok, SECRET, now=1001)

        tok_zero = _forge(_payload(exp=0))
        self.assertEqual(tokens.verify_signed_token(tok_zero, SECRET, now=-1.0).actor, "alice")
        with self.assertRaisesRegex(ValueError, "token expired"):
            tokens.verify_signed_token(tok_zero, SECRET, now=-0.9)

        with self.assertRaises(ValueError):
            tokens.verify_signed_token(tok, SECRET, now=float("nan"))  # type: ignore[arg-type]
        for bad_inf in (float("inf"), float("-inf")):
            with self.assertRaises(OverflowError):
                tokens.verify_signed_token(tok, SECRET, now=bad_inf)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            tokens.verify_signed_token(tok, SECRET, now=[])  # type: ignore[arg-type]

        with self.assertRaisesRegex(ValueError, "token missing integer 'exp'"):
            tokens.verify_signed_token(_forge(_payload(exp="bad")), SECRET, now="bad")  # type: ignore[arg-type]
        with self.assertRaisesRegex(ValueError, "invalid literal for int"):
            tokens.verify_signed_token(_forge(_payload(jti=1)), SECRET, now="bad")  # type: ignore[arg-type]

    def test_nonstandard_json_exp_empty_object_jti_verbatim_and_authorize_roundtrip(self) -> None:
        import auth_rbac_guard

        for raw_exp in (b"Infinity", b"NaN"):
            raw_payload = b'{"sub":"alice","roles":["viewer"],"res":["*"],"exp":' + raw_exp + b"}"
            with self.subTest(raw_exp=raw_exp):
                with self.assertRaisesRegex(ValueError, "token missing integer 'exp'"):
                    tokens.verify_signed_token(_sign(_json_seg(HEADER), _seg(raw_payload)), SECRET, now=1000)
        with self.assertRaisesRegex(ValueError, "token missing valid 'sub'"):
            tokens.verify_signed_token(_forge({}), SECRET, now=1000)

        tok = tokens.mint_signed_token(
            " alice ", ["developer", "viewer", "developer"], SECRET, resources=["repo:app/*"], now=1000, token_id="  jti-1  "
        )
        principal = tokens.verify_signed_token(tok, SECRET, now=1000)
        self.assertIsInstance(principal.roles, tuple)
        self.assertIsInstance(principal.resources, tuple)
        self.assertEqual(principal.roles, ("developer", "viewer", "developer"))
        self.assertEqual(principal.token_id, "  jti-1  ")
        self.assertTrue(auth_rbac_guard.authorize(principal, "scan:run", resource="repo:app/api").allowed)
        self.assertFalse(auth_rbac_guard.authorize(principal, "policy:override", resource="repo:app/api").allowed)
        self.assertFalse(auth_rbac_guard.authorize(principal, "scan:run", resource="repo:other/api").allowed)


if __name__ == "__main__":
    unittest.main()
