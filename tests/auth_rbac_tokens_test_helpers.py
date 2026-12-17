"""Shared token signing and payload-forging fixtures for auth_rbac_tokens tests."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

SECRET = "test-signing-secret-at-least-32-bytes-long"
OTHER_SECRET = "different-secret-at-least-32-bytes-long"
HEADER = {"alg": "HS256", "typ": "PRESCAN-RBAC"}

_DROP = object()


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
