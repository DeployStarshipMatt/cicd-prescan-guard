"""Signed principal tokens for auth_rbac_guard (NSA-RBAC-01).

Mints and verifies compact HMAC-SHA256 tokens (header.payload.signature, base64url) that carry
an actor, its roles and resource scopes. Verification fails closed: any malformed, tampered,
expired or wrongly-signed token raises ValueError. auth_rbac_guard re-exports everything here.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import hmac
import json
import re
import time
from typing import Iterable


@dataclass(frozen=True)
class Principal:
    """Authenticated actor with assigned RBAC roles and optional resource scopes."""

    actor: str
    roles: tuple[str, ...]
    resources: tuple[str, ...] = ("*",)
    token_id: str | None = None


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    if not segment or not re.fullmatch(r"[A-Za-z0-9_-]+", segment):
        raise ValueError("malformed base64url token segment")
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode((segment + padding).encode("ascii"))


def mint_signed_token(
    actor: str,
    roles: Iterable[str],
    secret: str | bytes,
    *,
    ttl_seconds: int = 3600,
    resources: Iterable[str] = ("*",),
    now: int | None = None,
    token_id: str | None = None,
) -> str:
    """Mint a compact HMAC-SHA256 signed principal token (header.payload.sig)."""
    if not isinstance(actor, str) or not actor.strip() or "\x00" in actor:
        raise ValueError("actor must be a non-empty string without NUL bytes")
    role_tuple = tuple(r.strip() for r in roles if isinstance(r, str) and r.strip())
    if not role_tuple:
        raise ValueError("at least one non-empty role is required")
    res_tuple = tuple(r.strip() for r in resources if isinstance(r, str) and r.strip())
    if not res_tuple:
        raise ValueError("at least one non-empty resource pattern is required")
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be a positive integer")
    secret_bytes = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
    if len(secret_bytes) < 16:
        raise ValueError("signing secret must be at least 16 bytes")

    issued_at = int(time.time()) if now is None else int(now)
    header = {"alg": "HS256", "typ": "PRESCAN-RBAC"}
    payload = {
        "sub": actor.strip(),
        "roles": list(role_tuple),
        "res": list(res_tuple),
        "iat": issued_at,
        "exp": issued_at + ttl_seconds,
    }
    if token_id:
        payload["jti"] = token_id

    h_seg = _b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    p_seg = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{h_seg}.{p_seg}".encode("ascii")
    sig = hmac.new(secret_bytes, signing_input, hashlib.sha256).digest()
    return f"{h_seg}.{p_seg}.{_b64url_encode(sig)}"


def verify_signed_token(
    token: str,
    secret: str | bytes,
    *,
    now: int | None = None,
) -> Principal:
    """Verify an HMAC-SHA256 signed principal token (fail-closed on any error)."""
    if not isinstance(token, str) or token.count(".") != 2:
        raise ValueError("invalid token format")
    secret_bytes = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
    if len(secret_bytes) < 16:
        raise ValueError("signing secret must be at least 16 bytes")

    h_seg, p_seg, s_seg = token.split(".")
    try:
        header = json.loads(_b64url_decode(h_seg).decode("utf-8"))
        payload = json.loads(_b64url_decode(p_seg).decode("utf-8"))
        provided_sig = _b64url_decode(s_seg)
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"malformed token payload: {exc}") from exc

    if not isinstance(header, dict) or header.get("alg") != "HS256" or header.get("typ") != "PRESCAN-RBAC":
        raise ValueError("unsupported token header")

    expected_sig = hmac.new(secret_bytes, f"{h_seg}.{p_seg}".encode("ascii"), hashlib.sha256).digest()
    if not hmac.compare_digest(provided_sig, expected_sig):
        raise ValueError("invalid token signature")

    if not isinstance(payload, dict):
        raise ValueError("token payload must be a JSON object")
    actor = payload.get("sub")
    roles = payload.get("roles")
    resources = payload.get("res", ["*"])
    exp = payload.get("exp")
    if not isinstance(actor, str) or not actor.strip():
        raise ValueError("token missing valid 'sub'")
    if not isinstance(roles, list) or not roles or not all(isinstance(r, str) and r.strip() for r in roles):
        raise ValueError("token missing valid 'roles'")
    if not isinstance(resources, list) or not resources or not all(isinstance(r, str) and r.strip() for r in resources):
        raise ValueError("token missing valid 'res'")
    if isinstance(exp, bool) or not isinstance(exp, int):
        raise ValueError("token missing integer 'exp'")

    current = int(time.time()) if now is None else int(now)
    if current >= exp:
        raise ValueError("token expired")

    jti = payload.get("jti")
    if jti is not None and not isinstance(jti, str):
        raise ValueError("token 'jti' must be a string")

    return Principal(
        actor=actor.strip(),
        roles=tuple(r.strip() for r in roles),
        resources=tuple(r.strip() for r in resources),
        token_id=jti,
    )
