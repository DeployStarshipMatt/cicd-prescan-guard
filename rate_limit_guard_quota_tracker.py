"""Per-scan quota enforcement and invocation rate checks for cicd-prescan-guard (NSA-RATE-01).

ScanQuotaTracker applies a validated ScanQuotaConfig while a scan runs (file count, per-file and
total bytes, line length, findings cap); check_invocation_rate turns a sliding-window rate-limiter
denial into a finding. The config itself, its loader and the finding type live in
rate_limit_guard_quota.py.
"""

from __future__ import annotations

import math
from typing import Protocol, TypeVar

from rate_limit_guard_quota import (
    DEFAULT_QUOTA_FILE,
    QuotaMatch,
    ScanQuotaConfig,
    _deny,
    _quota_match,
    _skipped,
)

_ALLOW: tuple[bool, QuotaMatch | None] = (True, None)


class _RateLimitPolicyLike(Protocol):
    window_seconds: float


class _RateLimitDecisionLike(Protocol):
    allowed: bool
    key: str
    limit: int
    retry_after_seconds: float
    strikes: int
    reason: str


_DecisionT = TypeVar("_DecisionT", bound=_RateLimitDecisionLike)


class _RateLimiterLike(Protocol[_DecisionT]):
    @property
    def policy(self) -> _RateLimitPolicyLike: ...

    def check(self, key: str, *, cost: int = 1, now: float | None = None) -> _DecisionT: ...


def _validate_size_bytes(size_bytes: object) -> int:
    """Return `size_bytes` if it is a non-bool integer >= 0, else raise ValueError."""
    if isinstance(size_bytes, bool) or not isinstance(size_bytes, int) or size_bytes < 0:
        raise ValueError("size_bytes must be an integer >= 0")
    return size_bytes


def _utf8_byte_length(line: str) -> int:
    """Return UTF-8 byte length of `line`, ignoring lone surrogates."""
    return len(line.encode("utf-8", errors="ignore"))


def _finding_dict(match: QuotaMatch) -> dict[str, object]:
    """Serialize a QuotaMatch into the scanner report finding dictionary."""
    return {
        "ruleId": match.rule_id,
        "severity": match.severity,
        "file": match.file,
        "line": match.line,
        "message": match.message,
    }


def _rate_limit_denial_match(decision: _RateLimitDecisionLike, window_seconds: float) -> QuotaMatch:
    """Build an NSA-RATE-01 QuotaMatch describing a denied rate-limit decision."""
    # Round fractional delays up and clamp to >= 1s to align with Retry-After headers.
    retry_sec = max(1, int(math.ceil(decision.retry_after_seconds)))
    return _quota_match(
        decision.reason,
        DEFAULT_QUOTA_FILE,
        (
            f"API/scan rate limit exceeded for '{decision.key}' "
            f"(limit={decision.limit}/{window_seconds:g}s, "
            f"retryAfter={retry_sec}s, strikes={decision.strikes}) (NSA-RATE-01)."
        ),
    )


class ScanQuotaTracker:
    """Stateful per-scan resource quota enforcer preventing file/byte/line/finding abuse."""

    def __init__(self, config: ScanQuotaConfig) -> None:
        self.config = config
        self.files_scanned = 0
        self.total_bytes_scanned = 0
        self.file_limit_exceeded = False
        self.total_bytes_exceeded = False

    def _breach_once(self, latch: str, category: str, rel_path: str, message: str) -> tuple[bool, QuotaMatch | None]:
        """Deny and report a scan-wide cap on its first breach; later breaches deny silently."""
        if getattr(self, latch):
            return False, None
        setattr(self, latch, True)
        return _deny(category, rel_path, message)

    def _check_file_count_quota(self, rel_path: str) -> tuple[bool, QuotaMatch | None]:
        limit = self.config.max_files
        if limit is None or self.files_scanned < limit:
            return _ALLOW
        return self._breach_once(
            "file_limit_exceeded",
            "quota-max-files",
            rel_path,
            f"Scan file quota exceeded (maxFiles={limit}); {_skipped('remaining files')}",
        )

    def _check_file_size_quota(self, rel_path: str, size_bytes: int) -> tuple[bool, QuotaMatch | None]:
        limit = self.config.max_file_bytes
        if limit is None or size_bytes <= limit:
            return _ALLOW
        return _deny(
            "quota-max-file-bytes",
            rel_path,
            f"File size ({size_bytes} bytes) exceeds maxFileBytes={limit}; {_skipped('file')}",
        )

    def _check_total_bytes_quota(self, rel_path: str, size_bytes: int) -> tuple[bool, QuotaMatch | None]:
        limit = self.config.max_total_bytes
        if limit is None or (not self.total_bytes_exceeded and self.total_bytes_scanned + size_bytes <= limit):
            return _ALLOW
        return self._breach_once(
            "total_bytes_exceeded",
            "quota-max-total-bytes",
            rel_path,
            f"Cumulative scan byte quota exceeded (maxTotalBytes={limit}); {_skipped('remaining files')}",
        )

    def _check_byte_quotas(self, rel_path: str, size_bytes: int) -> tuple[bool, QuotaMatch | None]:
        """Evaluate per-file and cumulative byte limits in order, stopping at the first denial."""
        for check in (self._check_file_size_quota, self._check_total_bytes_quota):
            allowed, match = check(rel_path, size_bytes)
            if not allowed:
                return False, match
        return _ALLOW

    def check_file(self, rel_path: str, size_bytes: int) -> tuple[bool, QuotaMatch | None]:
        """Check file-count, per-file byte, and cumulative byte quotas before reading a file.

        Returns `(allow_read, optional_match)`. When `allow_read` is False, the caller must
        skip reading the file even if `optional_match` is None (for repeated breaches of
        a scan-wide cap).
        """
        validated_size = _validate_size_bytes(size_bytes)

        allowed, match = self._check_file_count_quota(rel_path)
        if not allowed:
            return False, match

        self.files_scanned += 1

        allowed, match = self._check_byte_quotas(rel_path, validated_size)
        if not allowed:
            return False, match

        self.total_bytes_scanned += validated_size
        return _ALLOW

    def check_line_length(self, rel_path: str, line_no: int, line: str) -> QuotaMatch | None:
        """Check per-line UTF-8 byte length before running line regexes."""
        limit = self.config.max_line_bytes
        if limit is None:
            return None
        byte_len = _utf8_byte_length(line)
        if byte_len <= limit:
            return None
        return _quota_match(
            "quota-max-line-bytes",
            rel_path,
            (
                f"Line length ({byte_len} bytes) exceeds maxLineBytes={limit}; "
                "line skipped to prevent regex CPU abuse (NSA-RATE-01)."
            ),
            line=line_no,
        )

    def apply_findings_cap(self, findings: list[dict], *, report_file: str = DEFAULT_QUOTA_FILE) -> list[dict]:
        """Truncate findings above `max_findings` and append one NSA-RATE-01 truncation notice."""
        cap = self.config.max_findings
        if cap is None or len(findings) <= cap:
            return findings
        omitted = len(findings) - cap
        notice = _quota_match(
            "quota-max-findings",
            report_file,
            (
                f"Findings cap exceeded (maxFindings={cap}, omitted={omitted}); "
                "output truncated to prevent report abuse (NSA-RATE-01)."
            ),
        )
        return [*findings[:cap], _finding_dict(notice)]


def check_invocation_rate(
    key: str,
    limiter: _RateLimiterLike[_DecisionT],
    *,
    cost: int = 1,
    now: float | None = None,
) -> tuple[_DecisionT, QuotaMatch | None]:
    """Evaluate `limiter` for `key` and convert denials into an NSA-RATE-01 QuotaMatch."""
    decision = limiter.check(key, cost=cost, now=now)
    if decision.allowed:
        return decision, None
    return decision, _rate_limit_denial_match(decision, limiter.policy.window_seconds)
