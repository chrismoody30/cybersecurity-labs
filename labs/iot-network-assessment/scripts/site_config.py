#!/usr/bin/env python3
"""
site_config.py: loads the private site settings (scan scope, gateway, real names).

The settings are read from ONE fixed path only: /etc/iot-assessment/site.json.
The owner keeps it there so this agent can read it but never change it:
  - the folder must be a real directory owned by root and not writable by group or others,
  - the file must be a regular file (no symlink) owned by root, not writable by group or
    others, and not readable by others (0640 or tighter).
Anything else is refused (SiteError) and callers stop instead of guessing a default.
No home-network address or owner name has to appear in any shared script, test or document.

CLI (used by scan.sh):  site_config.py --scope   -> prints the validated scope
"""

# --- Imports (standard library only) ---
import ipaddress
import json
import os
import stat
import sys
from pathlib import Path

# --- The only place the settings are read from (no argument, no fallback) ---
SITE_DIR = Path("/etc/iot-assessment")
SITE_FILE = SITE_DIR / "site.json"
NAME_KEYS = ("router", "vpn", "camera_line", "vpn_line")  # real names used in the private report
MAX_BYTES = 64 * 1024                                     # a settings file is tiny
FILE_MODES = (0o640, 0o600, 0o440, 0o400)                 # the only accepted file modes
# The three RFC 1918 private ranges, built from integers so no address is written in shared files.
PRIVATE_NETS = tuple(ipaddress.ip_network(n) for n in
                     ((0x0A000000, 8), (0xAC100000, 12), (0xC0A80000, 16)))


class SiteError(Exception):
    """The site settings are missing or not safe to use."""


def check_dir_stat(st) -> None:
    """Folder rule: real directory, owned by root, not writable by group or others."""
    if not stat.S_ISDIR(st.st_mode):
        raise SiteError(f"{SITE_DIR} is not a real directory (symlinks are refused)")
    if st.st_uid != 0:
        raise SiteError(f"{SITE_DIR} must be owned by root")
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise SiteError(f"{SITE_DIR} must not be writable by group or others "
                        f"(it is {oct(st.st_mode & 0o777)})")


def check_file_stat(st) -> None:
    """File rule: regular file, owned by root, not group/other-writable, not other-readable."""
    if not stat.S_ISREG(st.st_mode):
        raise SiteError(f"{SITE_FILE} is not a regular file (symlinks are refused)")
    if st.st_uid != 0:
        raise SiteError(f"{SITE_FILE} must be owned by root")
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise SiteError(f"{SITE_FILE} must not be writable by group or others "
                        f"(it is {oct(st.st_mode & 0o777)})")
    if st.st_mode & (stat.S_IROTH | stat.S_IXOTH):
        raise SiteError(f"{SITE_FILE} must not be readable by others: 0640 or tighter "
                        f"(it is {oct(st.st_mode & 0o777)})")
    # no execute, setuid, setgid or sticky bits either
    if stat.S_IMODE(st.st_mode) not in FILE_MODES:
        raise SiteError(f"{SITE_FILE} mode must be 0640, 0600, 0440 or 0400 "
                        f"(it is {oct(stat.S_IMODE(st.st_mode))})")


def parse(data) -> dict:
    """Validate the settings content. Returns {'scope', 'gateway', 'names'}."""
    if not isinstance(data, dict):
        raise SiteError("settings must be a JSON object")
    # --- scope: an RFC 1918 network no bigger than a /24, given as a string ---
    if not all(isinstance(data.get(k), str) for k in ("scope", "gateway")):
        raise SiteError("'scope' and 'gateway' must be JSON strings")
    try:
        scope = ipaddress.ip_network(data["scope"])
    except (KeyError, ValueError, TypeError):
        raise SiteError("'scope' is missing or not a network") from None
    if (scope.version != 4 or scope.prefixlen < 24
            or not any(scope.subnet_of(n) for n in PRIVATE_NETS)):
        raise SiteError("'scope' must be an RFC 1918 IPv4 network of /24 or smaller")
    # --- gateway: a single address inside the scope ---
    try:
        gateway = ipaddress.ip_address(data["gateway"])
    except (KeyError, ValueError, TypeError):
        raise SiteError("'gateway' is missing or not an address") from None
    if gateway not in scope:
        raise SiteError("'gateway' must be inside 'scope'")
    if gateway in (scope.network_address, scope.broadcast_address):
        raise SiteError("'gateway' must not be the network or broadcast address")
    # --- names: real router/VPN/camera wording for the private report ---
    names = data.get("names", {})
    if not isinstance(names, dict):
        raise SiteError("'names' must be an object")
    missing = [k for k in NAME_KEYS if not isinstance(names.get(k), str) or not names[k].strip()]
    if missing:
        raise SiteError(f"'names' is missing or blank: {', '.join(missing)}")
    bad = [k for k in NAME_KEYS if "\n" in names[k] or "\r" in names[k] or "|" in names[k]
           or len(names[k]) > 200]
    if bad:
        raise SiteError(f"'names' must be single short lines without '|': {', '.join(bad)}")
    return {"scope": scope, "gateway": str(gateway), "names": {k: names[k] for k in NAME_KEYS}}


def load() -> dict:
    """Read /etc/iot-assessment/site.json after checking the folder and the file."""
    cloexec = getattr(os, "O_CLOEXEC", 0)
    # --- folder: opened without following a symlink, then the OPEN folder is checked ---
    try:
        dfd = os.open(SITE_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | cloexec)
    except OSError as e:
        raise SiteError(f"cannot open {SITE_DIR} (symlinks are refused): {e.strerror}") from None
    try:
        check_dir_stat(os.fstat(dfd))
        # --- file: opened relative to that same folder, no symlink, then checked ---
        try:
            fd = os.open(SITE_FILE.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | cloexec,
                         dir_fd=dfd)
        except OSError as e:
            raise SiteError(f"cannot open {SITE_FILE} (symlinks are refused): {e.strerror}") from None
    finally:
        os.close(dfd)
    with os.fdopen(fd, "rb") as fh:             # read() loops until EOF/limit: no short read
        check_file_stat(os.fstat(fh.fileno()))
        raw = fh.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise SiteError(f"{SITE_FILE} is larger than {MAX_BYTES} bytes")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise SiteError(f"{SITE_FILE} is not valid JSON: {e}") from None
    return parse(data)


def main() -> int:
    if sys.argv[1:] != ["--scope"]:
        print("usage: site_config.py --scope", file=sys.stderr)
        return 1
    try:
        print(load()["scope"])
    except SiteError as e:
        print(f"site settings error: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
