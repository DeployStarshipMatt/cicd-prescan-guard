"""Immutable Decision & Action Audit Trail for cicd-prescan-guard.

Pure-stdlib, zero-dependency, fail-closed SHA-256 hash-chained JSONL audit log
with optional external HMAC-SHA256 head-hash anchoring to detect tampering,
deletion, reordering, and whole-file replacement/rollback.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Any

GENESIS_PREV_HASH = "0" * 64
_REQUIRED_EVENT_KEYS = frozenset(
    {"seq", "timestampUtc", "actor", "action", "resource", "outcome", "details", "prevHash", "entryHash"}
)


@dataclass(frozen=True)
class AuditVerification:
    """Result of verifying a hash-chained audit trail log."""

    ok: bool
    event_count: int
    head_hash: str
    errors: tuple[str, ...]


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _compute_entry_hash(body: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()


def _compute_anchor_mac(head_hash: str, count: int, secret: str | bytes) -> str:
    secret_bytes = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
    if len(secret_bytes) < 16:
        raise ValueError("audit anchor secret must be at least 16 bytes")
    msg = f"{count}:{head_hash}".encode("ascii")
    return hmac.new(secret_bytes, msg, hashlib.sha256).hexdigest()


def _strict_json_loads(line: str) -> dict[str, Any]:
    def _no_dupes(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key '{k}'")
            out[k] = v
        return out

    def _reject_const(tok: str) -> Any:
        raise ValueError(f"non-standard JSON constant '{tok}'")

    parsed = json.loads(line, object_pairs_hook=_no_dupes, parse_constant=_reject_const)
    if not isinstance(parsed, dict):
        raise ValueError("audit log entry must be a JSON object")
    return parsed


def _validate_nonempty(value: object, field: str) -> str:
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise ValueError(f"audit field '{field}' must be a non-empty string without NUL bytes")
    return value.strip()


def _validate_log_path(log_path: Path) -> None:
    if "\x00" in str(log_path):
        raise ValueError("audit log path contains a NUL byte")
    if os.path.islink(log_path):
        raise ValueError(f"audit log path must not be a symlink: {log_path}")
    if log_path.exists() and not log_path.is_file():
        raise ValueError(f"audit log path must be a regular file: {log_path}")


def _read_log_lines(log_path: Path) -> list[str] | str:
    """Return the non-blank lines of `log_path`, or the single error that stops verification."""
    try:
        _validate_log_path(log_path)
    except ValueError as exc:
        return str(exc)
    if not log_path.exists():
        return f"audit log does not exist: {log_path}"
    try:
        raw_text = log_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return f"unable to read audit log: {exc}"
    return [ln for ln in raw_text.splitlines() if ln.strip()]


def _check_entry(idx: int, line: str, prev_hash: str, errors: list[str]) -> str | None:
    """Check one log line against the chain.

    Records problems in `errors`. Returns the head hash to carry forward when the
    line counts as an event, or None when it is skipped (unparseable, wrong key
    set, or not canonicalizable).
    """
    try:
        entry = _strict_json_loads(line)
    except (ValueError, json.JSONDecodeError) as exc:
        errors.append(f"line {idx}: invalid JSON ({exc})")
        return None

    if set(entry.keys()) != _REQUIRED_EVENT_KEYS:
        errors.append(f"line {idx}: unexpected or missing keys")
        return None
    if isinstance(entry["seq"], bool) or entry["seq"] != idx:
        errors.append(f"line {idx}: sequence mismatch (expected {idx}, got {entry['seq']})")
    if entry["prevHash"] != prev_hash:
        errors.append(f"line {idx}: prevHash chain break")

    body = {k: v for k, v in entry.items() if k != "entryHash"}
    try:
        expected_hash = _compute_entry_hash(body)
    except (TypeError, ValueError) as exc:
        errors.append(f"line {idx}: canonicalization error ({exc})")
        return None

    entry_hash = entry["entryHash"]
    if not isinstance(entry_hash, str) or not hmac.compare_digest(entry_hash, expected_hash):
        errors.append(f"line {idx}: entryHash mismatch")
    # A non-string entryHash still counts as an event but cannot move the head.
    return entry_hash if isinstance(entry_hash, str) else prev_hash


def _check_anchor(anchor_path: Path, anchor_secret: str | bytes, head_hash: str, count: int) -> str | None:
    """Return an error if the external HMAC anchor does not match `head_hash` and `count`."""
    try:
        _validate_log_path(anchor_path)
        anchor_data = _strict_json_loads(anchor_path.read_text(encoding="utf-8"))
        expected_mac = _compute_anchor_mac(head_hash, count, anchor_secret)
        anchor_count = anchor_data.get("count")
        if (
            isinstance(anchor_count, bool)
            or anchor_count != count
            or anchor_data.get("headHash") != head_hash
            or not isinstance(anchor_data.get("mac"), str)
            or not hmac.compare_digest(anchor_data["mac"], expected_mac)
        ):
            return "external HMAC anchor mismatch (possible rollback or replacement)"
    except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
        return f"unable to verify external anchor: {exc}"
    return None


def verify_log(
    log_path: Path,
    *,
    anchor_path: Path | None = None,
    anchor_secret: str | bytes | None = None,
) -> AuditVerification:
    """Verify hash-chain integrity of `log_path` (and optional external HMAC anchor)."""
    lines = _read_log_lines(log_path)
    if isinstance(lines, str):
        return AuditVerification(False, 0, GENESIS_PREV_HASH, (lines,))

    errors: list[str] = []
    prev_hash = GENESIS_PREV_HASH
    count = 0
    for idx, line in enumerate(lines, 1):
        next_hash = _check_entry(idx, line, prev_hash, errors)
        if next_hash is not None:
            prev_hash = next_hash
            count += 1

    if anchor_path is not None or anchor_secret is not None:
        if anchor_path is None or anchor_secret is None:
            errors.append("both anchor_path and anchor_secret are required for anchor verification")
        else:
            anchor_error = _check_anchor(anchor_path, anchor_secret, prev_hash, count)
            if anchor_error is not None:
                errors.append(anchor_error)

    return AuditVerification(ok=not errors, event_count=count, head_hash=prev_hash, errors=tuple(errors))


def _validate_append_args(
    log_path: Path,
    anchor_path: Path | None,
    anchor_secret: str | bytes | None,
    fields: dict[str, object],
    details: dict[str, Any] | None,
) -> tuple[dict[str, str], dict[str, Any]]:
    """Validate paths and event fields in a fixed order; return cleaned fields and details."""
    _validate_log_path(log_path)
    if anchor_path is not None or anchor_secret is not None:
        if anchor_path is None or anchor_secret is None:
            raise ValueError("both anchor_path and anchor_secret are required when anchoring")
        _validate_log_path(anchor_path)

    cleaned = {name: _validate_nonempty(value, name) for name, value in fields.items()}
    details_obj = {} if details is None else details
    if not isinstance(details_obj, dict):
        raise ValueError("audit field 'details' must be a JSON object")
    return cleaned, details_obj


def _chain_tail(
    log_path: Path, anchor_path: Path | None, anchor_secret: str | bytes | None
) -> tuple[int, str]:
    """Return (next seq, prevHash) for a new event, refusing to extend a log that fails verification."""
    if not log_path.exists():
        return 1, GENESIS_PREV_HASH
    check = verify_log(log_path, anchor_path=anchor_path, anchor_secret=anchor_secret)
    if not check.ok:
        raise ValueError(f"cannot append to corrupted audit log: {'; '.join(check.errors)}")
    return check.event_count + 1, check.head_hash


def _write_event(log_path: Path, serialized: str, anchor_path: Path | None, anchor_serialized: str | None) -> None:
    """Append the event line, then (if anchoring) replace the anchor file."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(serialized + "\n")

    if anchor_path is not None and anchor_serialized is not None:
        anchor_path.parent.mkdir(parents=True, exist_ok=True)
        anchor_path.write_text(anchor_serialized, encoding="utf-8", newline="\n")


def append_event(
    log_path: Path,
    *,
    actor: str,
    action: str,
    resource: str,
    outcome: str,
    details: dict[str, Any] | None = None,
    timestamp_utc: str | None = None,
    anchor_path: Path | None = None,
    anchor_secret: str | bytes | None = None,
) -> dict[str, Any]:
    """Append a hash-chained audit event to `log_path` (verifying existing chain first)."""
    fields = {"actor": actor, "action": action, "resource": resource, "outcome": outcome}
    cleaned, details_obj = _validate_append_args(log_path, anchor_path, anchor_secret, fields, details)
    seq, prev_hash = _chain_tail(log_path, anchor_path, anchor_secret)

    ts = timestamp_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    _validate_nonempty(ts, "timestampUtc")

    body: dict[str, Any] = {
        "seq": seq,
        "timestampUtc": ts,
        **cleaned,
        "details": details_obj,
        "prevHash": prev_hash,
    }
    entry_hash = _compute_entry_hash(body)
    entry = {**body, "entryHash": entry_hash}
    serialized = _canonical_json(entry)

    # Build the anchor (which checks the secret length) before anything is written.
    anchor_serialized: str | None = None
    if anchor_path is not None and anchor_secret is not None:
        mac = _compute_anchor_mac(entry_hash, seq, anchor_secret)
        anchor_payload = {"count": seq, "headHash": entry_hash, "mac": mac}
        anchor_serialized = _canonical_json(anchor_payload) + "\n"

    _write_event(log_path, serialized, anchor_path, anchor_serialized)
    return entry


def query_events(
    log_path: Path,
    *,
    actor: str | None = None,
    action: str | None = None,
    outcome: str | None = None,
    anchor_path: Path | None = None,
    anchor_secret: str | bytes | None = None,
) -> list[dict[str, Any]]:
    """Verify `log_path` (fail-closed) and return matching audit events."""
    check = verify_log(log_path, anchor_path=anchor_path, anchor_secret=anchor_secret)
    if not check.ok:
        raise ValueError(f"audit log verification failed: {'; '.join(check.errors)}")
    results: list[dict[str, Any]] = []
    for line in log_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        entry = _strict_json_loads(line)
        if actor is not None and entry["actor"] != actor:
            continue
        if action is not None and entry["action"] != action:
            continue
        if outcome is not None and entry["outcome"] != outcome:
            continue
        results.append(entry)
    return results
