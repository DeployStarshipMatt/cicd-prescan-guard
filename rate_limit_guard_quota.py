"""Fail-closed scan resource quota config, loading and findings for cicd-prescan-guard.

Extracted from ``rate_limit_guard.py`` so sliding-window rate limiting and
scan resource-quota enforcement remain small, cohesive, and independently testable.
Enforcement during a scan (ScanQuotaTracker, check_invocation_rate) lives in
rate_limit_guard_quota_tracker.py.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import json
import os
from pathlib import Path
from typing import Protocol, TypeVar

DEFAULT_QUOTA_FILE = ".prescan-quotas.json"

# Top-level integer limits as (ScanQuotaConfig field, JSON key), in validation order.
_LIMIT_FIELDS = (
    ("max_files", "maxFiles"),
    ("max_file_bytes", "maxFileBytes"),
    ("max_total_bytes", "maxTotalBytes"),
    ("max_line_bytes", "maxLineBytes"),
    ("max_findings", "maxFindings"),
)
_ALLOWED_TOP_KEYS = frozenset({key for _field, key in _LIMIT_FIELDS} | {"rateLimit"})
_ALLOWED_RATE_LIMIT_KEYS = frozenset(
    {
        "maxRequests",
        "windowSeconds",
        "maxTrackedKeys",
        "backoffBaseSeconds",
        "backoffMaxSeconds",
    }
)
_REQUIRED_RATE_LIMIT_KEYS = ("maxRequests", "windowSeconds")
_DEFAULT_MAX_TRACKED_KEYS = 1024
_DEFAULT_BACKOFF_BASE_SECONDS = 1.0
_DEFAULT_BACKOFF_MAX_SECONDS = 60.0

_T = TypeVar("_T")


class _RateLimitPolicyLike(Protocol):
    max_requests: int
    window_seconds: float
    max_tracked_keys: int
    backoff_base_seconds: float
    backoff_max_seconds: float


_PolicyT = TypeVar("_PolicyT", bound=_RateLimitPolicyLike)


@dataclass(frozen=True)
class ScanQuotaConfig:
    """Validated scan resource quota and rate-limit configuration."""

    max_files: int | None = None
    max_file_bytes: int | None = None
    max_total_bytes: int | None = None
    max_line_bytes: int | None = None
    max_findings: int | None = None
    rate_limit: _RateLimitPolicyLike | None = None
    source_path: str | None = None

    @property
    def is_empty(self) -> bool:
        limits = (getattr(self, field) for field, _key in _LIMIT_FIELDS)
        return self.rate_limit is None and all(value is None for value in limits)


@dataclass(frozen=True)
class QuotaMatch:
    """Single deterministic rate-limit or resource-quota breach finding."""

    rule_id: str
    severity: str
    category: str
    file: str
    line: int
    message: str


def _quota_match(category: str, rel_path: str, message: str, *, line: int = 1) -> QuotaMatch:
    return QuotaMatch(
        rule_id="NSA-RATE-01",
        severity="high",
        category=category,
        file=rel_path,
        line=line,
        message=message,
    )


def _deny(category: str, rel_path: str, message: str, *, line: int = 1) -> tuple[bool, QuotaMatch]:
    return False, _quota_match(category, rel_path, message, line=line)


def _skipped(what: str) -> str:
    return f"{what} skipped to prevent resource exhaustion (NSA-RATE-01)."


def _optional_field(raw: dict, key: str, parse: Callable[[object], _T], default: _T) -> _T:
    """Return `parse(raw[key])`, or `default` when `key` is absent or JSON null."""
    value = raw.get(key)
    return default if value is None else parse(value)


def _optional_positive_int(
    raw: dict,
    key: str,
    source: Path,
    *,
    require_positive_int: Callable[[object, str], int],
) -> int | None:
    try:
        return _optional_field(raw, key, lambda value: require_positive_int(value, key), None)
    except ValueError as exc:
        raise ValueError(f"invalid quota field '{key}' in {source}: {exc}") from exc


def _reject_unknown_keys(
    data: dict[str, object],
    allowed: frozenset[str],
    *,
    label: str,
    source: Path,
) -> None:
    """Raise ValueError listing any keys in `data` outside `allowed` in sorted order."""
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise ValueError(f"unknown {label} field(s) in {source}: {', '.join(unknown)}")


def _read_quota_json_object(path: Path) -> dict[str, object]:
    """Read and decode a JSON object quota config file, failing closed on any I/O or schema error."""
    if "\x00" in str(path):
        raise ValueError("quota config path contains a NUL byte")
    if not path.is_file():
        raise ValueError(f"quota config file does not exist: {path}")
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"unable to read quota config file {path}: {exc}") from exc
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in quota config file {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"quota config file {path} must contain a JSON object")
    return data


def _parse_top_level_limits(
    data: dict[str, object],
    source: Path,
    *,
    require_positive_int: Callable[[object, str], int],
) -> dict[str, int | None]:
    """Validate optional top-level integer quota fields in documented order."""
    return {
        field: _optional_positive_int(data, key, source, require_positive_int=require_positive_int)
        for field, key in _LIMIT_FIELDS
    }


def _parse_rate_limit_section(
    raw: object,
    source: Path,
    *,
    policy_cls: Callable[..., _PolicyT],
    require_positive_int: Callable[[object, str], int],
    require_finite_number: Callable[..., float],
) -> _PolicyT:
    if not isinstance(raw, dict):
        raise ValueError(f"quota field 'rateLimit' in {source} must be a JSON object")
    _reject_unknown_keys(raw, _ALLOWED_RATE_LIMIT_KEYS, label="rateLimit", source=source)
    if any(key not in raw for key in _REQUIRED_RATE_LIMIT_KEYS):
        raise ValueError(f"quota field 'rateLimit' in {source} requires 'maxRequests' and 'windowSeconds'")

    def seconds(key: str, default: float) -> float:
        return _optional_field(
            raw, key, lambda value: require_finite_number(value, f"rateLimit.{key}", allow_zero=True), default
        )

    try:
        max_requests = require_positive_int(raw["maxRequests"], "rateLimit.maxRequests")
        window_seconds = require_finite_number(raw["windowSeconds"], "rateLimit.windowSeconds", allow_zero=False)
        max_tracked_keys = _optional_field(
            raw,
            "maxTrackedKeys",
            lambda value: require_positive_int(value, "rateLimit.maxTrackedKeys"),
            _DEFAULT_MAX_TRACKED_KEYS,
        )
        backoff_base = seconds("backoffBaseSeconds", _DEFAULT_BACKOFF_BASE_SECONDS)
        # The backoff ceiling defaults to at least 60s and never below the configured base.
        backoff_max = seconds("backoffMaxSeconds", max(_DEFAULT_BACKOFF_MAX_SECONDS, backoff_base))
        return policy_cls(
            max_requests=max_requests,
            window_seconds=window_seconds,
            max_tracked_keys=max_tracked_keys,
            backoff_base_seconds=backoff_base,
            backoff_max_seconds=backoff_max,
        )
    except ValueError as exc:
        raise ValueError(f"invalid rateLimit policy in {source}: {exc}") from exc


def load_quota_config_with_validators(
    path: Path,
    *,
    policy_cls: Callable[..., _PolicyT],
    require_positive_int: Callable[[object, str], int],
    require_finite_number: Callable[..., float],
) -> ScanQuotaConfig:
    """Load and strictly validate a JSON scan-quota/rate-limit file (fail-closed)."""
    data = _read_quota_json_object(path)
    _reject_unknown_keys(data, _ALLOWED_TOP_KEYS, label="quota config", source=path)

    rate_limit = None
    if data.get("rateLimit") is not None:
        rate_limit = _parse_rate_limit_section(
            data["rateLimit"],
            path,
            policy_cls=policy_cls,
            require_positive_int=require_positive_int,
            require_finite_number=require_finite_number,
        )

    limits = _parse_top_level_limits(data, path, require_positive_int=require_positive_int)
    return ScanQuotaConfig(**limits, rate_limit=rate_limit, source_path=str(path))


def default_quota_config_path(repo: Path) -> Path | None:
    """Return `repo/.prescan-quotas.json` if present (even if broken symlink), else None."""
    candidate = repo / DEFAULT_QUOTA_FILE
    return candidate if os.path.lexists(candidate) else None
