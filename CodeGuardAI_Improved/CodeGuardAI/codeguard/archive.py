"""Safe handling of uploaded files and ZIP archives.

Nothing from an archive is extracted to disk by this module. Entries are read
into memory with hard size caps, so path traversal ("Zip Slip"), symlinks and
decompression bombs cannot touch the filesystem. Uploaded code is only ever
*read as text*; it is never imported or executed.
"""
from __future__ import annotations

import io
import re
import stat
import zipfile
from dataclasses import dataclass
from typing import Dict, List, Tuple

MAX_FILE_CHARS = 100_000          # per Python file (same limit as the original app)
MAX_ARCHIVE_BYTES = 5 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 20 * 1024 * 1024
MAX_ENTRIES = 2000
MAX_PY_FILES = 200
MAX_RATIO = 100                   # uncompressed / compressed, for entries above 1 MB
IGNORED_DIRS = {".git", ".hg", ".svn", "__pycache__", "node_modules", "venv", ".venv", "site-packages", ".tox", ".mypy_cache", ".ruff_cache", ".pytest_cache"}
_WINDOWS_DRIVE = re.compile(r"^[A-Za-z]:")


class ArchiveError(ValueError):
    """The upload is unsafe or unsupported and was rejected as a whole."""


@dataclass
class ArchiveContents:
    sources: Dict[str, str]
    skipped: List[Dict[str, str]]
    ignored: int  # non-Python files and ignored folders


def safe_member_name(raw: str) -> str:
    """Validate an archive entry name and return it normalised, or raise ArchiveError."""
    if "\x00" in raw:
        raise ArchiveError("Archive rejected: an entry name contains a NUL byte.")
    name = raw.replace("\\", "/")
    if name.startswith("/") or _WINDOWS_DRIVE.match(name):
        raise ArchiveError(f"Archive rejected: absolute path entry ({_show(raw)}).")
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise ArchiveError(f"Archive rejected: path traversal entry ({_show(raw)}).")
    if not parts or len(name) > 400:
        raise ArchiveError("Archive rejected: an entry has an invalid or overly long name.")
    return "/".join(parts)


def _show(text: str) -> str:
    return re.sub(r"[^\x20-\x7e]", "?", text)[:80]


def safe_upload_name(raw: str) -> str:
    """Reduce an uploaded file name to a harmless base name."""
    base = raw.replace("\\", "/").split("/")[-1].strip()
    base = re.sub(r"[^\w.\- ]", "_", base)[:120] or "upload.py"
    return base if base.lower().endswith(".py") else base + ".py"


def decode_source(data: bytes) -> Tuple[str, bool]:
    """Decode bytes to text. Returns (text, had_replacements)."""
    if b"\x00" in data:
        raise ArchiveError("The file looks binary (contains NUL bytes), not Python source.")
    try:
        return data.decode("utf-8-sig"), False
    except UnicodeDecodeError:
        return data.decode("utf-8", errors="replace"), True


def read_py_upload(name: str, data: bytes) -> Tuple[str, str]:
    """Validate a single uploaded .py file and return (safe_name, text)."""
    if not name.lower().endswith(".py"):
        raise ArchiveError("Only .py files can be uploaded here.")
    text, _ = decode_source(data)
    if len(text) > MAX_FILE_CHARS:
        raise ArchiveError(f"{safe_upload_name(name)} is too large ({len(text):,} characters; limit {MAX_FILE_CHARS:,}).")
    return safe_upload_name(name), text


def read_zip(data: bytes) -> ArchiveContents:
    """Read the .py files from a ZIP archive, rejecting anything unsafe."""
    if len(data) > MAX_ARCHIVE_BYTES:
        raise ArchiveError(f"Archive is too large ({len(data) / 1e6:.1f} MB; limit {MAX_ARCHIVE_BYTES // (1024 * 1024)} MB).")
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ArchiveError("The upload is not a valid ZIP archive.") from exc
    with archive:
        infos = archive.infolist()
        if len(infos) > MAX_ENTRIES:
            raise ArchiveError(f"Archive has too many entries ({len(infos)}; limit {MAX_ENTRIES}).")
        if sum(i.file_size for i in infos) > MAX_UNCOMPRESSED_BYTES:
            raise ArchiveError("Archive rejected: declared uncompressed size is too large (possible ZIP bomb).")

        sources: Dict[str, str] = {}
        skipped: List[Dict[str, str]] = []
        ignored = 0
        seen = set()
        total_read = 0
        for info in infos:
            name = safe_member_name(info.filename)
            mode = info.external_attr >> 16
            if stat.S_ISLNK(mode):
                raise ArchiveError(f"Archive rejected: symbolic link entry ({_show(info.filename)}).")
            if info.flag_bits & 0x1:
                raise ArchiveError("Archive rejected: encrypted entries are not supported.")
            lowered = name.lower()
            if lowered in seen:
                raise ArchiveError(f"Archive rejected: duplicate entry ({_show(name)}).")
            seen.add(lowered)
            if info.is_dir():
                continue
            if info.file_size > 1_000_000 and info.compress_size and info.file_size / info.compress_size > MAX_RATIO:
                raise ArchiveError("Archive rejected: suspicious compression ratio (possible ZIP bomb).")
            if not lowered.endswith(".py") or any(part in IGNORED_DIRS for part in name.split("/")[:-1]):
                ignored += 1
                continue
            if len(sources) >= MAX_PY_FILES:
                skipped.append({"file": name, "reason": f"more than {MAX_PY_FILES} Python files; remaining files skipped"})
                continue
            with archive.open(info) as handle:
                raw = handle.read(MAX_FILE_CHARS * 4 + 1)  # hard cap independent of declared size
            total_read += len(raw)
            if total_read > MAX_UNCOMPRESSED_BYTES:
                raise ArchiveError("Archive rejected: extracted content exceeds the size limit.")
            try:
                text, replaced = decode_source(raw)
            except ArchiveError as exc:
                skipped.append({"file": name, "reason": str(exc)})
                continue
            if len(raw) > MAX_FILE_CHARS * 4 or len(text) > MAX_FILE_CHARS:
                skipped.append({"file": name, "reason": f"larger than {MAX_FILE_CHARS:,} characters"})
                continue
            sources[name] = text
            if replaced:
                skipped.append({"file": name, "reason": "scanned, but contains bytes that are not valid UTF-8 (replaced)"})
        return ArchiveContents(sources=sources, skipped=skipped, ignored=ignored)
