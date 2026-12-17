"""Shared fixture helpers for rate_limit_guard and scan quota tests."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import rate_limit_guard  # noqa: E402


def write_quota_config(
    directory: Path,
    payload: dict[str, object] | str,
    filename: str = rate_limit_guard.DEFAULT_QUOTA_FILE,
) -> Path:
    """Write a JSON quota configuration file (dict or raw text) and return its path."""
    cfg_path = directory / filename
    cfg_path.write_text(payload if isinstance(payload, str) else json.dumps(payload), encoding="utf-8")
    return cfg_path
