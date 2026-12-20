#!/usr/bin/env python3
"""
private_io.py: safe private output for the assessment scripts (standard library only).

  - ensure_private_dir(): the output folder must be a real directory (no symlink), owned by
    the current user, with no group/other permissions (700). It is created 700 if missing;
    an existing folder that breaks the rule is refused, not silently "fixed".
  - write_private(): writes into an exclusive mode-600 temp file in the same folder
    (O_CREAT|O_EXCL|O_NOFOLLOW), flushes it, then os.replace()s it into place, so no reader
    ever sees a half-written or briefly world-readable file, and a symlink at the target
    name is replaced rather than followed.
  - unique_path(): a file name that does not exist yet (not even as a dangling symlink),
    so evidence files are never overwritten.
Every failure raises PrivateIOError with a plain message.
"""

# --- Imports (standard library only) ---
import os
import secrets
import stat
import time
from pathlib import Path


class PrivateIOError(Exception):
    """An output folder or file is not safe to write."""


def ensure_private_dir(path) -> Path:
    """Create (700) or verify a private output folder."""
    path = Path(path)
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    except OSError as e:
        raise PrivateIOError(f"cannot create {path}: {e.strerror}") from None
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode):
        raise PrivateIOError(f"{path} is not a real directory (symlinks are refused)")
    if st.st_uid != os.getuid():
        raise PrivateIOError(f"{path} is not owned by the current user")
    if st.st_mode & 0o077:
        raise PrivateIOError(f"{path} must be mode 700 (it is {oct(st.st_mode & 0o777)})")
    return path


def read_regular(path, limit: int = 4 * 1024 * 1024, private: bool = False) -> bytes:
    """Read a file safely: neither it nor its folder may be a symlink, it must be a regular file
    (a FIFO cannot block the run) no larger than limit. private=True also requires that the
    current user owns it and that group/other have no access.
    FileNotFoundError is passed through so callers can treat "missing" themselves."""
    path = Path(path)
    try:
        dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
        finally:
            os.close(dfd)
    except FileNotFoundError:
        raise
    except OSError as e:
        raise PrivateIOError(f"cannot open {path.name}: {e.strerror}") from None
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise PrivateIOError(f"{path.name} is not a regular file")
        if private and (st.st_uid != os.getuid() or st.st_mode & 0o077):
            raise PrivateIOError(f"{path.name} must be a regular mode-600 file owned by you")
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise PrivateIOError(f"{path.name} is too large")
    return data


def write_private(path, text: str) -> None:
    """Atomically write text to path as a mode-600 file inside a private folder."""
    path = Path(path)
    folder = ensure_private_dir(path.parent)
    tmp = folder / f".{path.name}.tmp-{secrets.token_hex(6)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(tmp, flags, 0o600)
    except OSError as e:
        raise PrivateIOError(f"cannot create temp file in {folder}: {e.strerror}") from None
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)            # atomic; replaces a symlink, never follows it
    except BaseException:
        try:
            os.unlink(tmp)               # our own temp file only
        except OSError:
            pass
        raise


def unique_path(folder, stem: str, suffix: str) -> Path:
    """Return folder/<stem><suffix>, or with -HHMMSS[-n] added, that does not exist yet."""
    folder = ensure_private_dir(folder)
    candidate = folder / f"{stem}{suffix}"
    if not os.path.lexists(candidate):
        return candidate
    stamp = time.strftime("%H%M%S")
    for n in range(0, 1000):
        candidate = folder / (f"{stem}-{stamp}{suffix}" if n == 0 else f"{stem}-{stamp}-{n}{suffix}")
        if not os.path.lexists(candidate):
            return candidate
    raise PrivateIOError(f"no free file name for {stem}{suffix} in {folder}")
