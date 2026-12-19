#!/usr/bin/env python3
"""Safe version backup, rollback, atomic file helpers, and non-destructive archiving.

Zero third-party dependencies (Python 3.9+ standard library only).
Zero network calls. Never uses destructive rm -rf or recursive rmtree.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional


MAX_SLUG_LENGTH = 24
MAX_EXPORT_NAME_LENGTH = 56
SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
SNAPSHOT_RE = re.compile(r"^[A-Za-z0-9._-]+$")
SNAPSHOT_STAMP_RE = re.compile(r"_(\d{8}T\d{6}(?:_\d{6})?(?:_\d+)?Z)$")
SNAPSHOT_VER_RE = re.compile(r"^v(\d+)(?:_|$)", re.IGNORECASE)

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


def validate_slug(slug: str, *, max_length: int = MAX_SLUG_LENGTH) -> str:
    s = (slug or "").strip()
    if (
        not s
        or len(s) > max_length
        or not SLUG_RE.fullmatch(s)
        or s in WINDOWS_RESERVED_NAMES
    ):
        raise ValueError(
            f"invalid slug '{slug}': must be 1-{max_length} lowercase kebab-case characters "
            "and not a reserved OS device name"
        )
    return s


def ensure_private_dir(path: Path) -> None:
    """Create directory and restrict permissions to 0700 on POSIX."""
    path.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass


def read_text_auto(path: Path, *, reject_symlink: bool = True) -> str:
    """Read text file cleanly supporting UTF-16 BOM, UTF-8 (with/without BOM), and GB18030."""
    if reject_symlink and path.is_symlink():
        raise ValueError(f"refusing to read symlink file: {path}")
    raw = path.read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return raw.decode("utf-16")
        except UnicodeDecodeError as exc:
            raise ValueError(f"failed to decode UTF-16 file {path}: {exc}") from exc
    if raw.startswith(b"\xef\xbb\xbf"):
        try:
            return raw.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise ValueError(f"failed to decode UTF-8-BOM file {path}: {exc}") from exc
    for enc in ("utf-8", "gb18030"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    raise ValueError(f"unable to decode file with utf-8/utf-16/gb18030: {path}")


def assert_no_symlink_chain(root: Path, target: Path) -> None:
    """Reject symlinks strictly within segments relative to root (never ascends to system /var)."""
    root_abs = root.expanduser().resolve()
    try:
        rel = target.relative_to(root_abs)
    except ValueError:
        root_raw = root.expanduser()
        try:
            rel = target.relative_to(root_raw)
        except ValueError:
            if target.is_symlink():
                raise ValueError(f"refusing to traverse or overwrite symlink: {target}")
            return
    cur = root_abs
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"refusing to traverse or overwrite symlink: {cur}")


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


def atomic_write_text(
    root: Path,
    target: Path,
    content: str,
    *,
    private_mode: bool = True,
) -> None:
    """Atomically write UTF-8 text via sibling temp file + flush + fsync + os.replace."""
    assert_no_symlink_chain(root, target)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.is_symlink():
        raise ValueError(f"refusing to overwrite symlink file: {target}")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
            handle.flush()
            try:
                os.fsync(handle.fileno())
            except OSError:
                pass
        if private_mode and os.name == "posix":
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
        os.replace(tmp_path, target)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _sha256_text(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


@contextlib.contextmanager
def profile_lock(lock_dir: Path, timeout_sec: float = 5.0) -> Iterator[None]:
    """Lightweight cross-process advisory lock using atomic O_CREAT|O_EXCL."""
    ensure_private_dir(lock_dir)
    lock_file = lock_dir / ".write.lock"
    deadline = time.monotonic() + timeout_sec
    fd: Optional[int] = None
    while True:
        try:
            fd = os.open(str(lock_file), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.write(fd, str(os.getpid()).encode("ascii"))
            break
        except FileExistsError:
            if time.monotonic() >= deadline:
                raise TimeoutError(f"could not acquire profile lock: {lock_file}")
            time.sleep(0.05)
    try:
        yield
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            lock_file.unlink(missing_ok=True)
        except OSError:
            pass


def _safe_copy_file(root: Path, src: Path, dst: Path) -> str:
    assert_no_symlink_chain(root, src)
    assert_no_symlink_chain(root, dst)
    if not src.is_file() or src.is_symlink():
        raise ValueError(f"refusing to copy non-regular file: {src}")
    data = src.read_text(encoding="utf-8")
    atomic_write_text(root, dst, data, private_mode=True)
    return _sha256_text(data)


def _utc_stamp(suffix: str = "") -> str:
    base = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%f")
    return f"{base}{suffix}Z"


def max_version_number(profile_dir: Path, current_version: Optional[str]) -> int:
    """Return max numeric version across current meta and versions/ snapshots to prevent collisions."""
    max_num = 0
    if current_version:
        m = re.fullmatch(r"v(\d+)", str(current_version).strip().lower())
        if m:
            max_num = max(max_num, int(m.group(1)))
    versions_dir = profile_dir / "versions"
    if versions_dir.is_dir() and not versions_dir.is_symlink():
        for p in versions_dir.iterdir():
            if not p.is_dir() or p.is_symlink():
                continue
            m = SNAPSHOT_VER_RE.match(p.name)
            if m:
                max_num = max(max_num, int(m.group(1)))
    return max_num


def backup_profile(base_dir: Path, slug: str) -> Path:
    safe_slug = validate_slug(slug)
    profile_dir = resolve_safe_child(base_dir, safe_slug)
    meta_file = profile_dir / "meta.json"
    if not meta_file.is_file() or meta_file.is_symlink():
        raise FileNotFoundError(f"meta.json not found in {profile_dir}")

    meta = json.loads(meta_file.read_text(encoding="utf-8"))
    if not isinstance(meta, dict):
        raise ValueError(f"meta.json must contain a JSON object: {meta_file}")
    ver = str(meta.get("version") or "v0")
    if not SNAPSHOT_RE.fullmatch(ver):
        ver = "v0"

    versions_dir = resolve_safe_child(profile_dir, "versions")
    ensure_private_dir(versions_dir)

    snap_dir: Optional[Path] = None
    for attempt in range(32):
        extra = "" if attempt == 0 else f"_{attempt:02d}"
        snap_name = f"{ver}_{_utc_stamp(extra)}"
        cand = resolve_safe_child(versions_dir, snap_name)
        try:
            cand.mkdir(parents=True, exist_ok=False)
            if os.name == "posix":
                try:
                    os.chmod(cand, 0o700)
                except OSError:
                    pass
            snap_dir = cand
            break
        except FileExistsError:
            continue
    if snap_dir is None:
        raise RuntimeError("failed to allocate unique snapshot directory name")

    file_hashes: Dict[str, str] = {}
    for fname in TRACKED_FILES:
        src = profile_dir / fname
        if src.is_file() and not src.is_symlink():
            file_hashes[fname] = _safe_copy_file(profile_dir, src, snap_dir / fname)

    snap_manifest = {
        "schema_version": "1.0",
        "version": ver,
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files": file_hashes,
    }
    atomic_write_text(
        profile_dir,
        snap_dir / "snapshot_manifest.json",
        json.dumps(snap_manifest, ensure_ascii=False, indent=2) + "\n",
        private_mode=True,
    )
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


def list_backup_details(base_dir: Path, slug: str) -> List[Dict[str, Any]]:
    safe_slug = validate_slug(slug)
    profile_dir = resolve_safe_child(base_dir, safe_slug)
    versions_dir = profile_dir / "versions"
    details: List[Dict[str, Any]] = []
    for name in list_backups(base_dir, safe_slug):
        sdir = versions_dir / name
        mf = sdir / "snapshot_manifest.json"
        created_at = "?"
        file_count = 0
        if mf.is_file() and not mf.is_symlink():
            try:
                data = json.loads(mf.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    created_at = str(data.get("created_at") or "?")
                    files_obj = data.get("files")
                    if isinstance(files_obj, dict):
                        file_count = len(files_obj)
            except (OSError, json.JSONDecodeError):
                pass
        else:
            file_count = sum(1 for fn in TRACKED_FILES if (sdir / fn).is_file())
        details.append({"snapshot": name, "created_at": created_at, "file_count": file_count})
    return details


def _verify_snapshot_integrity(target_snap: Path) -> List[str]:
    """Validate snapshot manifest & SHA-256 hashes (or require core files for legacy snapshots)."""
    mf = target_snap / "snapshot_manifest.json"
    if mf.is_file() and not mf.is_symlink():
        manifest = json.loads(mf.read_text(encoding="utf-8"))
        if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), dict):
            raise ValueError(f"corrupt snapshot_manifest.json in {target_snap}")
        files_map: Dict[str, Any] = manifest["files"]
        if not files_map:
            raise ValueError(f"snapshot contains no files: {target_snap}")
        restorable: List[str] = []
        for fname, expected_hash in files_map.items():
            if fname not in TRACKED_FILES:
                continue
            fpath = target_snap / fname
            if not fpath.is_file() or fpath.is_symlink():
                raise ValueError(f"snapshot is incomplete, missing {fname}: {target_snap}")
            actual = _sha256_text(fpath.read_text(encoding="utf-8"))
            if actual != expected_hash:
                raise ValueError(f"snapshot checksum mismatch for {fname}: {target_snap}")
            restorable.append(fname)
        return restorable

    # Legacy snapshot without manifest: require at least meta.json, memory.md, and persona.md.
    required = ("meta.json", "memory.md", "persona.md")
    missing = [fn for fn in required if not (target_snap / fn).is_file() or (target_snap / fn).is_symlink()]
    if missing:
        raise ValueError(f"incomplete legacy snapshot (missing {', '.join(missing)}): {target_snap}")
    return [fn for fn in TRACKED_FILES if (target_snap / fn).is_file() and not (target_snap / fn).is_symlink()]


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
    for snap in candidates:
        if snap == version_query or snap.startswith(version_query + "_"):
            matched = snap
            break
    if not matched:
        raise FileNotFoundError(f"version snapshot '{version_query}' not found (available: {candidates})")

    target_snap = resolve_safe_child(versions_dir, matched)
    restorable_files = _verify_snapshot_integrity(target_snap)

    with profile_lock(profile_dir):
        backup_profile(base_dir, safe_slug)
        for fname in restorable_files:
            _safe_copy_file(profile_dir, target_snap / fname, profile_dir / fname)
    return target_snap


def archive_profile(base_dir: Path, slug: str) -> Path:
    """Safely move a profile out of active skills into a timestamped local archive."""
    safe_slug = validate_slug(slug)
    profile_dir = resolve_safe_child(base_dir, safe_slug)
    if not profile_dir.is_dir():
        raise FileNotFoundError(f"profile not found: {profile_dir}")

    base_resolved = base_dir.expanduser().resolve()
    archive_root = resolve_safe_child(base_resolved, ".archived_profiles")
    ensure_private_dir(archive_root)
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
    parser.add_argument("--table", action="store_true", help="Print human-readable table for --action list")
    args = parser.parse_args()
    base = Path(args.base_dir).expanduser()

    try:
        if args.action == "backup":
            snap = backup_profile(base, args.slug)
            print(json.dumps({"backed_up": str(snap)}, ensure_ascii=False))
        elif args.action == "list":
            if args.table:
                rows = list_backup_details(base, args.slug)
                if not rows:
                    print(f"No snapshots for '{args.slug}'.")
                else:
                    print(f"{'SNAPSHOT':<34} {'CREATED_AT':<22} FILES")
                    for r in rows:
                        print(f"{r['snapshot']:<34} {r['created_at']:<22} {r['file_count']}")
            else:
                print(json.dumps({"slug": args.slug, "versions": list_backups(base, args.slug)}, ensure_ascii=False, indent=2))
        elif args.action == "rollback":
            if not args.version:
                parser.error("--version is required for rollback")
            restored = rollback_profile(base, args.slug, args.version)
            print(json.dumps({"rolled_back_to": str(restored)}, ensure_ascii=False))
        elif args.action == "archive":
            archived = archive_profile(base, args.slug)
            print(json.dumps({"archived_to": str(archived)}, ensure_ascii=False))
    except (ValueError, FileNotFoundError, OSError, TimeoutError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
