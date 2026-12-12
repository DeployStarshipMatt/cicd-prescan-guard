"""Core dataclasses, secret patterns, and redaction helpers for secrets_ip_guard."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import re

DEFAULT_DENYLIST_FILE = ".prescan-denylist.json"
_DENYLIST_RULE_ID = "NSA-SEC-02"
_DENYLIST_SEVERITY = "high"

_PLACEHOLDER_MARKERS = ("EXAMPLE", "REDACTED", "PLACEHOLDER", "DUMMY")

# High-confidence provider secret patterns. Keep regexes linear-time (no nested quantifiers).
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github-pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("gitlab-pat", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("stripe-live-key", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("ai-provider-key", re.compile(r"\bsk-(?:ant-api03|proj)-[A-Za-z0-9_-]{20,}\b")),
    (
        "pem-private-key",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED |DSA )?PRIVATE KEY-----"),
    ),
)


@dataclass(frozen=True)
class DenylistConfig:
    """Validated denylist rules for proprietary terms, IP CIDRs, regexes, and filenames."""

    terms: tuple[str, ...] = ()
    cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    regexes: tuple[tuple[str, re.Pattern[str]], ...] = ()
    blocked_filenames: tuple[str, ...] = ()
    source_path: str | None = None

    @property
    def is_empty(self) -> bool:
        return not (self.terms or self.cidrs or self.regexes or self.blocked_filenames)


@dataclass(frozen=True)
class GuardMatch:
    """Single deterministic secret or denylist match (never includes raw secret text)."""

    rule_id: str
    severity: str
    category: str
    line: int
    message: str


def _denylist_match(category: str, line: int, message: str) -> GuardMatch:
    """Build a standard NSA-SEC-02 GuardMatch without raw secret values."""
    return GuardMatch(
        rule_id=_DENYLIST_RULE_ID,
        severity=_DENYLIST_SEVERITY,
        category=category,
        line=line,
        message=message,
    )


def has_placeholder_marker(line: str) -> bool:
    """Return True if the line contains an explicit safe placeholder marker."""
    upper = line.upper()
    return any(marker in upper for marker in _PLACEHOLDER_MARKERS)


def match_secret_line(line: str) -> str | None:
    """Return the matched secret category for `line`, or None if clean/placeholder."""
    if not line or has_placeholder_marker(line):
        return None
    for category, pattern in _SECRET_PATTERNS:
        if pattern.search(line):
            return category
    return None


def redact_secret_value(text: str, replacement: str = "[REDACTED_SECRET]") -> str:
    """Replace any high-confidence secret literal in `text` with `replacement`."""
    redacted = text
    for _, pattern in _SECRET_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted
