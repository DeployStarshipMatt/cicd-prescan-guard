"""Fail-closed JSON denylist configuration loader for secrets_ip_guard."""

from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import re
from typing import Callable, Iterable, TypeVar

from secrets_ip_guard_models import DEFAULT_DENYLIST_FILE, DenylistConfig

_ALLOWED_DENYLIST_KEYS = frozenset({"terms", "cidrs", "regexes", "blockedFilenames"})
_T = TypeVar("_T")


def _require_str_list(raw: dict, key: str) -> list[str]:
    val = raw.get(key, [])
    if val is None:
        return []
    if not isinstance(val, list) or not all(isinstance(item, str) for item in val):
        raise ValueError(f"denylist field '{key}' must be a list of strings")
    cleaned: list[str] = []
    for item in val:
        stripped = item.strip()
        if "\x00" in stripped:
            raise ValueError(f"denylist field '{key}' contains a NUL byte")
        if stripped:
            cleaned.append(stripped)
    return cleaned


def _read_denylist_text(path: Path) -> str:
    """Validate `path` and read UTF-8 text from an existing denylist file."""
    path_str = str(path)
    if "\x00" in path_str:
        raise ValueError("denylist path contains a NUL byte")
    if not path.is_file():
        raise ValueError(f"denylist file does not exist: {path}")
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"unable to read denylist file {path}: {exc}") from exc


def _parse_denylist_object(raw_text: str, path: Path) -> dict[str, object]:
    """Parse JSON text and verify it is an object containing only allowed denylist keys."""
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in denylist file {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"denylist file {path} must contain a JSON object")
    unknown_keys = sorted(set(data.keys()) - _ALLOWED_DENYLIST_KEYS)
    if unknown_keys:
        raise ValueError(
            f"unknown denylist key(s) in {path}: {', '.join(unknown_keys)}"
        )
    return data


def _compile_entries(
    entries: Iterable[str],
    *,
    path: Path,
    kind: str,
    parse: Callable[[str], _T],
    caught: type[Exception],
) -> tuple[_T, ...]:
    """Compile denylist entries via `parse`, raising contextual ValueError on `caught`."""
    compiled: list[_T] = []
    for entry in entries:
        try:
            compiled.append(parse(entry))
        except caught as exc:
            raise ValueError(f"invalid {kind} '{entry}' in denylist file {path}: {exc}") from exc
    return tuple(compiled)


def _compile_cidrs(
    entries: Iterable[str],
    path: Path,
) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """Compile and validate IPv4/IPv6 CIDR strings for a denylist."""
    return _compile_entries(
        entries,
        path=path,
        kind="CIDR",
        parse=lambda cidr_str: ipaddress.ip_network(cidr_str, strict=False),
        caught=ValueError,
    )


def _compile_regexes(
    entries: Iterable[str],
    path: Path,
) -> tuple[tuple[str, re.Pattern[str]], ...]:
    """Compile and validate case-insensitive regular expressions for a denylist."""
    return _compile_entries(
        entries,
        path=path,
        kind="regex",
        parse=lambda expr: (expr, re.compile(expr, re.IGNORECASE)),
        caught=re.error,
    )


def load_denylist(path: Path) -> DenylistConfig:
    """Load and strictly validate a JSON denylist file (fail-closed on any schema error)."""
    raw_text = _read_denylist_text(path)
    data = _parse_denylist_object(raw_text, path)
    terms = tuple(_require_str_list(data, "terms"))
    blocked_filenames = tuple(_require_str_list(data, "blockedFilenames"))
    cidrs = _compile_cidrs(_require_str_list(data, "cidrs"), path)
    regexes = _compile_regexes(_require_str_list(data, "regexes"), path)
    return DenylistConfig(
        terms=terms,
        cidrs=cidrs,
        regexes=regexes,
        blocked_filenames=blocked_filenames,
        source_path=str(path),
    )


def default_denylist_path(repo: Path) -> Path | None:
    """Return `repo/.prescan-denylist.json` if present (even if broken symlink), else None."""
    candidate = repo / DEFAULT_DENYLIST_FILE
    return candidate if os.path.lexists(candidate) else None
