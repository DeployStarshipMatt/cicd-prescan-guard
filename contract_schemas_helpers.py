"""Reusable field-level validation helpers for cicd-prescan-guard data contracts."""

from __future__ import annotations

import pathlib
import re
from typing import Any

_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")


def is_strict_int(value: Any) -> bool:
    """Return True iff value is an int (excluding bool)."""
    return isinstance(value, int) and not isinstance(value, bool)


def is_non_empty_str(value: Any) -> bool:
    """Return True iff value is a string with non-whitespace characters."""
    return isinstance(value, str) and bool(value.strip())


def require_non_empty_strings(payload: dict[str, Any], fields: tuple[str, ...], errors: list[str]) -> None:
    """Append an error for each required field that is not a non-empty string."""
    for field in fields:
        if not is_non_empty_str(payload.get(field)):
            errors.append(f"{field} must be a non-empty string")


def check_hex64(value: Any, label: str, errors: list[str]) -> None:
    """Append an error if value is not a 64-char lowercase hex string."""
    if not isinstance(value, str) or not _HEX64_RE.match(value):
        errors.append(f"{label} must be a 64-char lowercase hex string")


def check_non_negative_int(value: Any, label: str, errors: list[str]) -> bool:
    """Validate non-negative strict integer; return True if valid."""
    if not is_strict_int(value) or value < 0:
        errors.append(f"{label} must be a non-negative integer")
        return False
    return True


def check_count_parity(
    items: Any,
    count: Any,
    list_name: str,
    count_name: str,
    errors: list[str],
    *,
    require_non_empty: bool = False,
) -> bool:
    """Validate a list field and its companion integer count field; return True if items is a list."""
    is_list = isinstance(items, list)
    if require_non_empty:
        if not is_list or not items:
            errors.append(f"{list_name} must be a non-empty list")
        if not is_strict_int(count) or count < 1:
            errors.append(f"{count_name} must be a positive integer")
        elif is_list and count != len(items):
            errors.append(f"{count_name} must equal len({list_name})")
    else:
        if not is_list:
            errors.append(f"{list_name} must be a list")
        if check_non_negative_int(count, count_name, errors) and is_list and count != len(items):
            errors.append(f"{count_name} must equal len({list_name})")
    return is_list


def is_safe_single_filename(value: Any) -> bool:
    """Return True if value is a non-empty filename without path separators or dot-segments."""
    return (
        is_non_empty_str(value)
        and "/" not in value
        and "\\" not in value
        and value not in (".", "..")
    )


def has_valid_original_path(value: Any) -> bool:
    """Return True if value is a non-empty string whose basename is not empty or dot-segment."""
    orig_name = pathlib.Path(value).name if isinstance(value, str) and value.strip() else ""
    return bool(orig_name) and orig_name not in (".", "..")
