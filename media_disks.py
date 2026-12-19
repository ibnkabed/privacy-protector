"""Drives the app never touches: no program scan, no file check, no Defender scan.

Useful for large external media drives that should stay asleep. A drive is named by its
Windows volume ID (`Volume{GUID}`), not by its letter, which can change. The list lives in
``<data dir>/excluded-drives.json`` as ``{"volumes": {"<guid>": "<label>"}}`` and is empty
by default, so every fixed drive is scanned.

The volume ID comes from the mount manager (`GetVolumeNameForVolumeMountPointW`), the drive
list from `GetLogicalDrives` and the type from `GetDriveTypeW`: all three answer from Windows'
memory without reading the disk, so an excluded drive is not woken up. Every code path that
scans drives or checks one file goes through here.
"""

from __future__ import annotations

import json
import os
import string

import paths

EXCLUDED_FILE = paths.DATA_ROOT / "excluded-drives.json"
DRIVE_FIXED = 3
_cache: dict = {"mtime": None, "volumes": {}}


def excluded_volumes() -> dict[str, str]:
    """Volume ID → label of every excluded drive, re-read when the file changes."""
    try:
        mtime = EXCLUDED_FILE.stat().st_mtime
    except OSError:
        return {}
    if _cache["mtime"] != mtime:
        try:
            raw = json.loads(EXCLUDED_FILE.read_text(encoding="utf-8")).get("volumes") or {}
        except (OSError, ValueError, AttributeError):
            raw = {}
        volumes = {str(k).strip("{}").lower(): str(v) for k, v in raw.items()} if isinstance(raw, dict) else {}
        _cache.update(mtime=mtime, volumes=volumes)
    return _cache["volumes"]


def _kernel32():
    import ctypes
    return ctypes.windll.kernel32


def _letters() -> list[str]:
    """Drive letters present, from Windows' drive map, without touching any drive."""
    try:
        mask = int(_kernel32().GetLogicalDrives())
    except (AttributeError, OSError):
        return []
    return [letter for i, letter in enumerate(string.ascii_uppercase) if mask & (1 << i)]


def _drive_type(root: str) -> int:
    try:
        return int(_kernel32().GetDriveTypeW(root))
    except (AttributeError, OSError):
        return 0


def volume_guid(root: str) -> str:
    """The volume ID of a drive root such as `D:\\`, from the mount manager, or an empty string."""
    try:
        import ctypes
        buffer = ctypes.create_unicode_buffer(64)
        if _kernel32().GetVolumeNameForVolumeMountPointW(root, buffer, 64):
            value = buffer.value.lower()
            if "{" in value and "}" in value:
                return value[value.index("{") + 1:value.index("}")]
    except (AttributeError, OSError, ValueError):
        pass
    return ""


def is_media_root(root: str, guid=volume_guid, volumes=None) -> bool:
    """Is this drive root one you excluded?"""
    excluded = excluded_volumes() if volumes is None else volumes
    if not excluded:
        return False
    found = guid(root)
    return bool(found) and found in excluded


def is_media(path: str | os.PathLike, guid=volume_guid, volumes=None) -> bool:
    """Is the path on an excluded drive? A path without a drive letter (relative or network) is not."""
    excluded = excluded_volumes() if volumes is None else volumes
    if not excluded:
        return False
    text = os.fspath(path)
    lowered = text.lower()
    if lowered.startswith("\\\\?\\volume{"):
        return lowered[11:47] in excluded
    if lowered.startswith("\\\\?\\") or lowered.startswith("\\\\.\\"):
        text = text[4:]
    drive, _ = os.path.splitdrive(text)
    if len(drive) != 2 or drive[1] != ":":
        return False
    return is_media_root(drive.upper() + "\\", guid, excluded)


def safe_roots(letters=_letters, drive_type=_drive_type, guid=volume_guid, volumes=None) -> list[str]:
    """Roots of the fixed drives that may be scanned: every fixed drive except the excluded ones."""
    excluded = excluded_volumes() if volumes is None else volumes
    roots = []
    for letter in letters():
        root = f"{letter}:\\"
        if drive_type(root) != DRIVE_FIXED or is_media_root(root, guid, excluded):
            continue
        roots.append(root)
    return roots


def letters_now(letters=_letters, guid=volume_guid, volumes=None) -> dict[str, str]:
    """The current letter of each excluded drive, such as {"Films": "D"}."""
    excluded = excluded_volumes() if volumes is None else volumes
    out = {}
    for letter in letters():
        name = excluded.get(guid(f"{letter}:\\"))
        if name:
            out[name] = letter
    return out
