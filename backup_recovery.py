#!/usr/bin/env python3
"""Automated backups, SHA-256 verification, and disaster recovery for cicd-prescan-guard state."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import stat
import sys
import tempfile
from datetime import datetime, timezone
from typing import Any

MANIFEST_SCHEMA_VERSION = "1.0"
DEFAULT_MAX_SNAPSHOTS = 10
MIN_SNAPSHOTS = 1
MAX_SNAPSHOTS = 100
_SAFE_LABEL_RE = re.compile(r"[^a-zA-Z0-9._-]+")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def clamp_max_snapshots(value: int | None) -> int:
    if value is None or isinstance(value, bool):
        return DEFAULT_MAX_SNAPSHOTS
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return DEFAULT_MAX_SNAPSHOTS
    return max(MIN_SNAPSHOTS, min(MAX_SNAPSHOTS, parsed))


def _reject_symlink(path: pathlib.Path, role: str) -> None:
    if path.is_symlink():
        raise ValueError(f"SYMLINK_REJECTED: {role} must not be a symlink: {path}")


def _reject_non_regular_file(path: pathlib.Path, role: str) -> None:
    _reject_symlink(path, role)
    try:
        st = path.lstat()
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"BACKUP_SOURCE_MISSING: {path}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"SYMLINK_REJECTED: {role} must not be a symlink: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"NON_REGULAR_FILE_REJECTED: {role} must be a regular file: {path}")


def _safe_restore_name(original_path: Any) -> str | None:
    if not isinstance(original_path, str) or not original_path.strip():
        return None
    name = pathlib.Path(original_path).name
    if not name or name in (".", "..") or "/" in name or "\\" in name:
        return None
    return name


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: pathlib.Path) -> tuple[str, int]:
    _reject_non_regular_file(path, "file")
    data = path.read_bytes()
    return _sha256_bytes(data), len(data)


def _atomic_write_bytes(target: pathlib.Path, data: bytes) -> None:
    _reject_symlink(target, "target")
    if target.is_dir():
        raise ValueError(f"TARGET_IS_DIRECTORY: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=f".{target.name}.", suffix=".tmp")
    tmp_path = pathlib.Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _sanitize_label(label: str | None) -> str:
    if not label:
        return "snapshot"
    cleaned = _SAFE_LABEL_RE.sub("-", label.strip()).strip("-.")
    return cleaned[:48] or "snapshot"


def prune_snapshots(
    backup_dir: pathlib.Path,
    max_snapshots: int | None = None,
    protected_name: str | None = None,
) -> list[str]:
    """Prune oldest snapshot directories beyond max_snapshots while protecting protected_name."""
    limit = clamp_max_snapshots(max_snapshots)
    if not backup_dir.exists():
        return []
    entries: list[tuple[str, float, pathlib.Path]] = []
    for child in backup_dir.iterdir():
        if child.is_symlink() or not child.is_dir():
            continue
        manifest_path = child / "manifest.json"
        if not manifest_path.is_file() or manifest_path.is_symlink():
            continue
        entries.append((child.name, child.stat().st_mtime, child))

    entries.sort(
        key=lambda item: (
            0 if (protected_name and item[0] == protected_name) else 1,
            -item[1],
            item[0],
        )
    )
    pruned: list[str] = []
    for name, _, folder in entries[limit:]:
        shutil.rmtree(folder, ignore_errors=False)
        pruned.append(name)
    return pruned


def _new_snapshot_dir(backup_dir: pathlib.Path, label: str | None, now: datetime | None) -> tuple[str, pathlib.Path, datetime]:
    """Create the timestamped snapshot directory; it must not already exist."""
    ts = (now or _utc_now()).astimezone(timezone.utc)
    snap_name = f"{ts.strftime('%Y%m%dT%H%M%S%fZ')}-{_sanitize_label(label)}"
    snap_dir = backup_dir / snap_name
    snap_dir.mkdir(parents=True, exist_ok=False)
    return snap_name, snap_dir, ts


def _unique_stored_name(idx: int, base_name: str, seen_names: set[str]) -> str:
    stored_name = f"{idx:02d}-{base_name}"
    while stored_name in seen_names:
        stored_name = f"{idx:02d}-{len(seen_names)}-{base_name}"
    seen_names.add(stored_name)
    return stored_name


def _snapshot_file(idx: int, raw_src: Any, snap_dir: pathlib.Path, seen_names: set[str]) -> dict[str, Any]:
    """Copy one regular source file into the snapshot and return its manifest entry."""
    src = pathlib.Path(raw_src)
    _reject_non_regular_file(src, "source")
    resolved = src.resolve()
    stored_name = _unique_stored_name(idx, resolved.name, seen_names)
    data = resolved.read_bytes()
    digest = _sha256_bytes(data)
    _atomic_write_bytes(snap_dir / stored_name, data)
    return {
        "storedName": stored_name,
        "originalPath": str(resolved),
        "sha256": digest,
        "byteLength": len(data),
    }


def _write_manifest(snap_dir: pathlib.Path, snap_name: str, ts: datetime, manifest_files: list[dict[str, Any]]) -> dict[str, Any]:
    manifest = {
        "schemaVersion": MANIFEST_SCHEMA_VERSION,
        "snapshotName": snap_name,
        "createdAtUtc": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "fileCount": len(manifest_files),
        "files": manifest_files,
    }
    _atomic_write_bytes(
        snap_dir / "manifest.json",
        (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    )
    return manifest


def create_backup(
    sources: list[pathlib.Path],
    backup_dir: pathlib.Path,
    *,
    label: str | None = None,
    max_snapshots: int | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Snapshot one or more regular files into a timestamped directory with SHA-256 manifest."""
    if not sources:
        raise ValueError("BACKUP_SOURCES_EMPTY: at least one source file is required")
    _reject_symlink(backup_dir, "backup_dir")
    backup_dir.mkdir(parents=True, exist_ok=True)
    snap_name, snap_dir, ts = _new_snapshot_dir(backup_dir, label, now)

    seen_names: set[str] = set()
    try:
        manifest_files = [_snapshot_file(idx, raw_src, snap_dir, seen_names) for idx, raw_src in enumerate(sources)]
        manifest = _write_manifest(snap_dir, snap_name, ts, manifest_files)
    except Exception:
        shutil.rmtree(snap_dir, ignore_errors=True)
        raise

    pruned = prune_snapshots(backup_dir, max_snapshots=max_snapshots, protected_name=snap_name)
    return {
        "snapshotDir": str(snap_dir),
        "manifestPath": str(snap_dir / "manifest.json"),
        "manifest": manifest,
        "prunedSnapshots": pruned,
    }


def _verify_failure(snap: pathlib.Path, error: str) -> dict[str, Any]:
    """A verification that stopped before any stored file was checked."""
    return {"ok": False, "snapshotDir": str(snap), "verifiedFiles": 0, "errors": [error]}


def _load_manifest_files(snap: pathlib.Path) -> tuple[dict[str, Any], list[Any]] | str:
    """Read the manifest and its files list, or return the error that stops verification."""
    manifest_path = snap / "manifest.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        return "Manifest missing or symlink"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return f"Manifest unreadable: {exc}"
    if not isinstance(manifest, dict):
        return "Manifest root must be a JSON object"
    files = manifest.get("files")
    if not isinstance(files, list) or not files:
        return "Manifest files list is empty or invalid"
    return manifest, files


def _is_plain_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_valid_stored_name(stored_name: Any) -> bool:
    return (
        isinstance(stored_name, str) and bool(stored_name)
        and "/" not in stored_name and "\\" not in stored_name and stored_name not in (".", "..")
    )


def _verify_manifest_entry(entry: Any, snap: pathlib.Path, snap_resolved: pathlib.Path, seen_stored: set[str]) -> str | None:
    """Check one manifest entry against its stored file; return the first error, or None when it verifies."""
    if not isinstance(entry, dict):
        return "Manifest contains non-object file entry"
    stored_name = entry.get("storedName")
    expected_sha = entry.get("sha256")
    expected_len = entry.get("byteLength")
    if not _is_valid_stored_name(stored_name):
        return f"Invalid storedName: {stored_name!r}"
    if stored_name in seen_stored:
        return f"Duplicate storedName: {stored_name}"
    seen_stored.add(stored_name)
    if _safe_restore_name(entry.get("originalPath")) is None:
        return f"Invalid originalPath for {stored_name}"
    if not isinstance(expected_sha, str) or not _HEX64_RE.match(expected_sha):
        return f"Invalid sha256 for {stored_name}"
    file_path = snap / stored_name
    try:
        _reject_non_regular_file(file_path, "stored file")
    except (FileNotFoundError, ValueError):
        return f"Stored file missing, symlink, or non-regular: {stored_name}"
    if file_path.resolve().parent != snap_resolved:
        return f"Path traversal detected for {stored_name}"
    actual_sha, actual_len = _sha256_file(file_path)
    if actual_sha != expected_sha:
        return f"SHA-256 mismatch for {stored_name}"
    if not _is_plain_int(expected_len) or actual_len != expected_len:
        return f"Byte length mismatch for {stored_name}"
    return None


def verify_backup(snapshot_dir: pathlib.Path) -> dict[str, Any]:
    """Verify snapshot manifest schema, path confinement, byte lengths, and SHA-256 digests."""
    snap = pathlib.Path(snapshot_dir)
    if snap.is_symlink() or not snap.is_dir():
        return _verify_failure(snap, "Snapshot directory missing or symlink")
    loaded = _load_manifest_files(snap)
    if isinstance(loaded, str):
        return _verify_failure(snap, loaded)
    manifest, files = loaded

    errors: list[str] = []
    file_count = manifest.get("fileCount")
    if not _is_plain_int(file_count) or file_count != len(files):
        errors.append("Manifest fileCount mismatch")

    snap_resolved = snap.resolve()
    seen_stored: set[str] = set()
    verified = 0
    for entry in files:
        error = _verify_manifest_entry(entry, snap, snap_resolved, seen_stored)
        if error is None:
            verified += 1
        else:
            errors.append(error)

    return {
        "ok": len(errors) == 0 and verified == len(files),
        "snapshotDir": str(snap),
        "verifiedFiles": verified,
        "errors": errors,
    }


def restore_backup(
    snapshot_dir: pathlib.Path,
    target_dir: pathlib.Path,
    *,
    pre_restore_backup_dir: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Verify snapshot integrity and atomically restore all files into target_dir."""
    check = verify_backup(snapshot_dir)
    if not check["ok"]:
        raise ValueError(f"RESTORE_VERIFICATION_FAILED: {'; '.join(check['errors'])}")

    snap = pathlib.Path(snapshot_dir)
    manifest = json.loads((snap / "manifest.json").read_text(encoding="utf-8"))
    target = pathlib.Path(target_dir)
    _reject_symlink(target, "target_dir")

    # Pre-flight validation: detect basename collisions and unsafe targets before mutating anything.
    restore_plan: list[tuple[pathlib.Path, pathlib.Path]] = []
    seen_dest_names: set[str] = set()
    for entry in manifest["files"]:
        orig_name = _safe_restore_name(entry.get("originalPath"))
        if orig_name is None:
            raise ValueError(f"RESTORE_VERIFICATION_FAILED: invalid originalPath for {entry.get('storedName')!r}")
        if orig_name in seen_dest_names:
            raise ValueError(f"RESTORE_FILENAME_COLLISION: multiple entries restore to {orig_name!r}")
        seen_dest_names.add(orig_name)
        dest = target / orig_name
        _reject_symlink(dest, "restore target")
        if dest.is_dir():
            raise ValueError(f"TARGET_IS_DIRECTORY: {dest}")
        restore_plan.append((snap / entry["storedName"], dest))

    target.mkdir(parents=True, exist_ok=True)

    pre_restore_snapshot: str | None = None
    existing_targets = [dest for _, dest in restore_plan if dest.exists() and not dest.is_symlink() and dest.is_file()]
    if existing_targets and pre_restore_backup_dir is not None:
        safety = create_backup(existing_targets, pre_restore_backup_dir, label="pre-restore")
        pre_restore_snapshot = safety["snapshotDir"]

    restored_paths: list[str] = []
    for stored_path, dest in restore_plan:
        _atomic_write_bytes(dest, stored_path.read_bytes())
        restored_paths.append(str(dest))

    return {
        "restored": True,
        "snapshotDir": str(snap),
        "targetDir": str(target),
        "restoredFiles": restored_paths,
        "preRestoreSnapshot": pre_restore_snapshot,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Backup, verify, and restore cicd-prescan-guard state files.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_create = sub.add_parser("backup", help="Create a verified snapshot of state files")
    p_create.add_argument("--backup-dir", required=True, type=pathlib.Path)
    p_create.add_argument("--label", default="manual")
    p_create.add_argument("--max-snapshots", type=int, default=DEFAULT_MAX_SNAPSHOTS)
    p_create.add_argument("sources", nargs="+", type=pathlib.Path)

    p_verify = sub.add_parser("verify", help="Verify a snapshot directory")
    p_verify.add_argument("snapshot_dir", type=pathlib.Path)

    p_restore = sub.add_parser("restore", help="Restore a verified snapshot into target_dir")
    p_restore.add_argument("snapshot_dir", type=pathlib.Path)
    p_restore.add_argument("--target-dir", required=True, type=pathlib.Path)
    p_restore.add_argument("--pre-restore-backup-dir", type=pathlib.Path, default=None)

    args = parser.parse_args(argv)
    if args.command == "backup":
        res = create_backup(args.sources, args.backup_dir, label=args.label, max_snapshots=args.max_snapshots)
        print(json.dumps(res, indent=2))
        return 0
    if args.command == "verify":
        res = verify_backup(args.snapshot_dir)
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1
    if args.command == "restore":
        res = restore_backup(args.snapshot_dir, args.target_dir, pre_restore_backup_dir=args.pre_restore_backup_dir)
        print(json.dumps(res, indent=2))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
