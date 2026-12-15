#!/usr/bin/env python3
"""Safe version backup, rollback, atomic file helpers, and non-destructive archiving.

Zero third-party dependencies (Python 3.9+ standard library only).
Zero network calls. Never uses destructive rm -rf or recursive rmtree.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import List


MAX_SLUG_LENGTH = 40
SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
SNAPSHOT_RE = re.compile(r"^[A-Za-z0-9._-]+$")
SNAPSHOT_STAMP_RE = re.compile(r"_(\d{8}T\d{6}(?:_\d{6})?Z)$")

# Reserved Windows device names that must never be used as file or directory names
WINDOWS_RESERVED_NAMES = {
    "con", "prn", "aux", "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
}

TRACKED_FILES = (
    "memory.md",
    "persona.md",
    "SKILL.md",
    "memory_skill.md",
    "persona_skill.md",
    "meta.json",
    "manifest.json",
)


def validate_slug(slug: str) -> str:
    s = (slug or "").strip()
    if (
        not s
        or len(s) > MAX_SLUG_LENGTH
        or not SLUG_RE.fullmatch(s)
        or s in WINDOWS_RESERVED_NAMES
    ):
        raise ValueError(
            f"invalid slug '{slug}': must be 1-{MAX_SLUG_LENGTH} lowercase kebab-case characters "
            "and not a reserved OS device name"
        )
    return s


def assert_no_symlink_chain(root: Path, target: Path) -> None:
    """Reject any symlink on target or intermediate segments under root."""
    root_abs = root.expanduser().resolve()
    # Walk from target up to root_abs without following symlinks
    cur = target
    checked = 0
    while checked < 64:
        if cur.is_symlink():
            raise ValueError(f"refusing to traverse or overwrite symlink: {cur}")
        if cur == root_abs or cur == cur.parent:
            break
        cur = cur.parent
        checked += 1


def resolve_safe_child(root: Path, child_name: str) -> Path:
    """Resolve child_name inside root and reject path traversal or symlink escapes."""
    if not child_name or "/" in child_name or "\\" in child_name or child_name in {".", ".."}:
        raise ValueError(f"unsafe path segment: {child_name!r}")
    root_resolved = root.expanduser().resolve()
    raw_candidate = root_resolved / child_name
    if raw_candidate.is_symlink():
        raise ValueError(f"refusing to operate on symlink: {raw_candidate}")
    candidate = raw_candidate.resolve()
    try:
        candidate.relative_to(root_resolved)
    except ValueError as exc:
        raise ValueError(f"path escapes root directory: {candidate}") from exc
    if candidate == root_resolved:
        raise ValueError("child path cannot equal root directory")
    return candidate


def atomic_write_text(root: Path, target: Path, content: str) -> None:
    """Atomically write UTF-8 text via sibling temp file + os.replace, rejecting symlinks."""
    assert_no_symlink_chain(root, target)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.is_symlink():
        raise ValueError(f"refusing to overwrite symlink file: {target}")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
        os.replace(tmp_path, target)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _safe_copy_file(root: Path, src: Path, dst: Path) -> None:
    assert_no_symlink_chain(root, src)
    assert_no_symlink_chain(root, dst)
    if not src.is_file() or src.is_symlink():
        raise ValueError(f"refusing to copy non-regular file: {src}")
    data = src.read_text(encoding="utf-8")
    atomic_write_text(root, dst, data)


def _utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")


def backup_profile(base_dir: Path, slug: str) -> Path:
    safe_slug = validate_slug(slug)
    profile_dir = resolve_safe_child(base_dir, safe_slug)
    meta_file = profile_dir / "meta.json"
    if not meta_file.is_file() or meta_file.is_symlink():
        raise FileNotFoundError(f"meta.json not found in {profile_dir}")

    meta = json.loads(meta_file.read_text(encoding="utf-8"))
    ver = str(meta.get("version") or "v0")
    if not SNAPSHOT_RE.fullmatch(ver):
        ver = "v0"

    versions_dir = resolve_safe_child(profile_dir, "versions")
    versions_dir.mkdir(parents=True, exist_ok=True)

    snap_name = f"{ver}_{_utc_stamp()}"
    snap_dir = resolve_safe_child(versions_dir, snap_name)
    snap_dir.mkdir(parents=True, exist_ok=False)

    for fname in TRACKED_FILES:
        src = profile_dir / fname
        if src.is_file() and not src.is_symlink():
            _safe_copy_file(profile_dir, src, snap_dir / fname)
    return snap_dir


def _snapshot_sort_key(name: str) -> tuple[str, str]:
    m = SNAPSHOT_STAMP_RE.search(name)
    return (m.group(1) if m else "", name)


def list_backups(base_dir: Path, slug: str) -> List[str]:
    safe_slug = validate_slug(slug)
    profile_dir = resolve_safe_child(base_dir, safe_slug)
    versions_dir = profile_dir / "versions"
    if not versions_dir.is_dir() or versions_dir.is_symlink():
        return []
    snaps = [p.name for p in versions_dir.iterdir() if p.is_dir() and not p.is_symlink()]
    return sorted(snaps, key=_snapshot_sort_key, reverse=True)


def rollback_profile(base_dir: Path, slug: str, version_query: str) -> Path:
    safe_slug = validate_slug(slug)
    if not version_query or not SNAPSHOT_RE.fullmatch(version_query):
        raise ValueError(f"invalid version identifier: {version_query!r}")

    profile_dir = resolve_safe_child(base_dir, safe_slug)
    versions_dir = resolve_safe_child(profile_dir, "versions")
    if not versions_dir.is_dir():
        raise FileNotFoundError(f"no versions directory found for {safe_slug}")

    candidates = list_backups(base_dir, safe_slug)
    matched: str = ""
    # Strict exact match or "<version>_" boundary match (never match v1 -> v11)
    for snap in candidates:
        if snap == version_query or snap.startswith(version_query + "_"):
            matched = snap
            break
    if not matched:
        raise FileNotFoundError(f"version snapshot '{version_query}' not found (available: {candidates})")

    target_snap = resolve_safe_child(versions_dir, matched)
    # Always snapshot the live state before rolling back
    backup_profile(base_dir, safe_slug)

    for fname in TRACKED_FILES:
        src = target_snap / fname
        if src.is_file() and not src.is_symlink():
            _safe_copy_file(profile_dir, src, profile_dir / fname)
    return target_snap


def archive_profile(base_dir: Path, slug: str) -> Path:
    """Safely move a profile out of active skills into a timestamped local archive."""
    safe_slug = validate_slug(slug)
    profile_dir = resolve_safe_child(base_dir, safe_slug)
    if not profile_dir.is_dir():
        raise FileNotFoundError(f"profile not found: {profile_dir}")

    base_resolved = base_dir.expanduser().resolve()
    archive_root = resolve_safe_child(base_resolved, ".archived_profiles")
    archive_root.mkdir(parents=True, exist_ok=True)
    dest = resolve_safe_child(archive_root, f"{safe_slug}_{_utc_stamp()}")
    shutil.move(str(profile_dir), str(dest))
    return dest


def main() -> None:
    parser = argparse.ArgumentParser(description="Safe version manager for relationship profiles")
    parser.add_argument(
        "--action",
        required=True,
        choices=["backup", "list", "rollback", "archive"],
        help="Version management action",
    )
    parser.add_argument("--base-dir", default="./profiles", help="Profiles root directory")
    parser.add_argument("--slug", required=True, help="Profile slug (kebab-case)")
    parser.add_argument("--version", help="Snapshot exact name or version tag (e.g. v1) for rollback")
    args = parser.parse_args()
    base = Path(args.base_dir).expanduser()

    try:
        if args.action == "backup":
            snap = backup_profile(base, args.slug)
            print(json.dumps({"backed_up": str(snap)}, ensure_ascii=False))
        elif args.action == "list":
            print(json.dumps({"slug": args.slug, "versions": list_backups(base, args.slug)}, ensure_ascii=False, indent=2))
        elif args.action == "rollback":
            if not args.version:
                parser.error("--version is required for rollback")
            restored = rollback_profile(base, args.slug, args.version)
            print(json.dumps({"rolled_back_to": str(restored)}, ensure_ascii=False))
        elif args.action == "archive":
            archived = archive_profile(base, args.slug)
            print(json.dumps({"archived_to": str(archived)}, ensure_ascii=False))
    except (ValueError, FileNotFoundError, OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
