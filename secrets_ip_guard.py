"""Secrets & IP Denylist Guard for cicd-prescan-guard.

Pure-stdlib, zero-dependency detector for:
1. High-confidence credential literals and private keys (NSA-SEC-01).
2. Configurable proprietary/IP term, CIDR IP-range, regex, and sensitive filename
   denylists (NSA-SEC-02).
"""

from __future__ import annotations

import fnmatch
import ipaddress
import re
from typing import Iterable

from secrets_ip_guard_loader import (
    _ALLOWED_DENYLIST_KEYS,
    _compile_cidrs,
    _compile_regexes,
    _parse_denylist_object,
    _read_denylist_text,
    _require_str_list,
    default_denylist_path,
    load_denylist,
)
from secrets_ip_guard_models import (
    DEFAULT_DENYLIST_FILE,
    _DENYLIST_RULE_ID,
    _DENYLIST_SEVERITY,
    _PLACEHOLDER_MARKERS,
    _SECRET_PATTERNS,
    DenylistConfig,
    GuardMatch,
    _denylist_match,
    has_placeholder_marker,
    match_secret_line,
    redact_secret_value,
)

_IPV4_CANDIDATE_RE = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])")
_IPV6_CANDIDATE_RE = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")


def check_blocked_filename(rel_path: str, config: DenylistConfig) -> GuardMatch | None:
    """Return an NSA-SEC-02 match if `rel_path` or its basename matches `blocked_filenames` (case-insensitive)."""
    if not config.blocked_filenames:
        return None
    norm = rel_path.replace("\\", "/")
    base = norm.rsplit("/", 1)[-1]
    norm_lower = norm.lower()
    base_lower = base.lower()
    for pattern in config.blocked_filenames:
        pat_lower = pattern.lower()
        if fnmatch.fnmatchcase(base_lower, pat_lower) or fnmatch.fnmatchcase(norm_lower, pat_lower):
            return _denylist_match(
                "blocked-filename",
                1,
                f"Sensitive or denylisted file pattern matched ({pattern}).",
            )
    return None


def _iter_line_ips(line: str) -> Iterable[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    for match in _IPV4_CANDIDATE_RE.finditer(line):
        try:
            yield ipaddress.ip_address(match.group(0))
        except ValueError:
            continue
    if ":" in line:
        for match in _IPV6_CANDIDATE_RE.finditer(line):
            cand = match.group(0)
            if cand.count(":") < 2:
                continue
            try:
                yield ipaddress.ip_address(cand)
            except ValueError:
                continue


def _match_denylist_term(line: str, line_no: int, terms: tuple[str, ...]) -> GuardMatch | None:
    """Return a denylist-term match if any configured term appears in `line` (case-insensitive)."""
    if not terms:
        return None
    lowered = line.lower()
    for term in terms:
        if term.lower() in lowered:
            return _denylist_match(
                "denylist-term",
                line_no,
                "Proprietary or denylisted IP/term detected (NSA-SEC-02).",
            )
    return None


def _match_denylist_cidr(
    line: str,
    line_no: int,
    cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...],
) -> GuardMatch | None:
    """Return a denylist-cidr match if any IPv4/IPv6 address in `line` falls within `cidrs`."""
    if not cidrs:
        return None
    for addr in _iter_line_ips(line):
        for net in cidrs:
            if addr.version == net.version and addr in net:
                return _denylist_match(
                    "denylist-cidr",
                    line_no,
                    f"Denylisted IP address in restricted CIDR {net} detected (NSA-SEC-02).",
                )
    return None


def _match_denylist_regex(
    line: str,
    line_no: int,
    regexes: tuple[tuple[str, re.Pattern[str]], ...],
) -> GuardMatch | None:
    """Return a denylist-regex match if any configured regex matches `line`."""
    for _, pattern in regexes:
        if pattern.search(line):
            return _denylist_match(
                "denylist-regex",
                line_no,
                "Denylisted pattern match detected (NSA-SEC-02).",
            )
    return None


def scan_denylist_line(line: str, line_no: int, config: DenylistConfig) -> list[GuardMatch]:
    """Scan a single source line against configured proprietary terms, IP CIDRs, and regexes."""
    if not line or config.is_empty:
        return []
    matches: list[GuardMatch] = []
    for match in (
        _match_denylist_term(line, line_no, config.terms),
        _match_denylist_cidr(line, line_no, config.cidrs),
        _match_denylist_regex(line, line_no, config.regexes),
    ):
        if match is not None:
            matches.append(match)
    return matches


def scan_text_for_denylist(rel_path: str, text: str, config: DenylistConfig) -> list[GuardMatch]:
    """Scan an entire file's path and text against `config`."""
    if config.is_empty:
        return []
    matches: list[GuardMatch] = []
    fn_match = check_blocked_filename(rel_path, config)
    if fn_match is not None:
        matches.append(fn_match)
    for idx, line in enumerate(text.splitlines(), 1):
        matches.extend(scan_denylist_line(line, idx, config))
    return matches


__all__ = [
    "DEFAULT_DENYLIST_FILE",
    "DenylistConfig",
    "GuardMatch",
    "check_blocked_filename",
    "default_denylist_path",
    "has_placeholder_marker",
    "load_denylist",
    "match_secret_line",
    "redact_secret_value",
    "scan_denylist_line",
    "scan_text_for_denylist",
]
