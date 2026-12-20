#!/usr/bin/env python3
"""
review_leak_check.py: checks EVERY file AND path name in the shared review folder before (and
after) a copy.

Usage: review_leak_check.py <folder> [--terms config/private-terms.txt]

FAIL on any of, in file contents or in any file/folder name:
  - any IPv4 address, except the RFC 5737 documentation blocks, and those only under tests/,
  - any 192.168.x prefix (subnet or host, in any form),
  - any IPv6 address or prefix, or any MAC address (colon, dash or dotted form),
  - any private term: the private terms list (config/private-terms.txt, mode 600, never shared)
    PLUS the live site settings (gateway and real router/VPN names from
    /etc/iot-assessment/site.json), case-insensitive, also across line breaks,
  - a forbidden path (case-insensitive): raw/, findings/, config/, __pycache__/, .trash/, .git/,
    *.pyc, *.xml, *.json, or a private report (IoT-Assessment-*.md that is not *-public.md),
  - a symlink, a special file, a binary/non-UTF-8 file, a file over the size cap, or anything
    unreadable,
  - an empty folder (nothing checked = FAIL, e.g. a wrong path).
reviews/ is scanned too: it is shared with every reviewer.
Fails closed: missing/unsafe terms or site settings, unreadable files or walk errors are a FAIL.
Hits are printed as path:line + kind only, so the output never repeats an identifier.
Read-only. Exit 0 = PASS, 1 = FAIL.
"""

# --- Imports (standard library only) ---
import importlib.util
import ipaddress
import os
import re
import stat
import sys
from pathlib import Path


# --- Reuse patterns and loaders from the same folder ---
def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(f"{name}.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


leak_check = _load("leak_check")
site_config = _load("site_config")

# --- Rules ---
HOME_NET = re.compile(r"(?<![0-9])192\.168\.\d{1,3}(?![0-9])")        # any 192.168.x[.y][/n]
# RFC 5737 documentation blocks, built from integers so this file passes its own check
DOC_NETS = [ipaddress.ip_network((n, 24)) for n in (0xC0000200, 0xC6336400, 0xCB007100)]
FORBIDDEN_DIRS = {"raw", "findings", "config", "__pycache__", ".trash", ".git"}
FORBIDDEN_SUFFIXES = (".pyc", ".xml", ".json")
MAX_FILE_BYTES = 5 * 1024 * 1024


def forbidden(rel: Path) -> bool:
    """True if this path must never be in the shared folder (case-insensitive)."""
    parts = [p.lower() for p in rel.parts]
    if any(p in FORBIDDEN_DIRS for p in parts):
        return True
    name = parts[-1]
    if name.endswith(FORBIDDEN_SUFFIXES):
        return True
    return name.startswith("iot-assessment-") and name.endswith(".md") and not name.endswith("-public.md")


def ipv4_problem(token: str, in_tests: bool) -> bool:
    """True if this IPv4 literal is not allowed: only documentation blocks, only in tests/."""
    try:
        ip = ipaddress.ip_address(token)
    except ValueError:
        return False                       # e.g. 999.1.1.1: not an address
    return not (in_tests and any(ip in n for n in DOC_NETS))


def text_problems(label: str, text: str, terms: list, in_tests: bool) -> list:
    """All rule hits in one piece of text (a file body or a path name)."""
    out = []
    for n, line in enumerate(text.splitlines() or [""], 1):
        if HOME_NET.search(line):
            out.append(f"LEAK {label}:{n}: home-network address")
        if any(ipv4_problem(t, in_tests) for t in leak_check.IPV4.findall(line)):
            out.append(f"LEAK {label}:{n}: IPv4 address")
    for n, kind in leak_check.scan_text(text, private_terms=terms, ipv4=False):
        out.append(f"LEAK {label}:{n}: {kind}")
    return out


def read_text_file(path: Path) -> str:
    """Open without following symlinks, require a regular file, cap the size, decode UTF-8.
    Raises ValueError with a short reason."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
    except OSError as e:
        raise ValueError(f"UNREADABLE: {e.strerror}") from None
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise ValueError("SPECIAL FILE")
        data = fh.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise ValueError("TOO LARGE")
    if b"\x00" in data:
        raise ValueError("BINARY")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("NOT UTF-8") from None


def check_folder(root: Path, private_terms: list) -> tuple:
    """Return (problems, files_checked). Each problem is a printable string."""
    problems, checked = [], 0
    root = Path(root)
    if not root.is_dir() or root.is_symlink():
        return [f"{root}: not a real directory"], 0

    def walk_error(e):                                   # unreadable folder = FAIL
        problems.append(f"WALK ERROR {e.filename}: {e.strerror}")

    for dirpath, dirnames, filenames in os.walk(root, onerror=walk_error, followlinks=False):
        for name in sorted(dirnames + filenames):
            path = Path(dirpath) / name
            rel = path.relative_to(root)
            in_tests = rel.parts[0] == "tests"
            # --- the path name itself must be clean too ---
            problems += [p.replace("LEAK ", "LEAK (name) ", 1)
                         for p in text_problems(str(rel), str(rel), private_terms, False)]
            try:
                st = os.lstat(path)
            except OSError as e:
                problems.append(f"UNREADABLE {rel}: {e.strerror}")
                continue
            if stat.S_ISLNK(st.st_mode):
                problems.append(f"SYMLINK {rel}")
                continue
            if forbidden(rel):
                problems.append(f"FORBIDDEN {rel}")
            if stat.S_ISDIR(st.st_mode):
                continue
            try:
                text = read_text_file(path)
            except ValueError as e:
                problems.append(f"{e} {rel}")
                continue
            checked += 1
            problems += text_problems(str(rel), text, private_terms, in_tests)
    if checked == 0:
        problems.append(f"EMPTY {root}: no files were checked (wrong folder?)")
    return problems, checked


def site_terms() -> list:
    """Terms from the live site settings: gateway and real router/VPN names (fails closed)."""
    site = site_config.load()
    names = site["names"]
    return [site["gateway"], names["router"], names["vpn"]]


def main() -> int:
    args = sys.argv[1:]
    terms_path = leak_check.DEFAULT_TERMS
    if len(args) == 3 and args[1] == "--terms":
        terms_path = Path(args[2])
        args = args[:1]
    if len(args) != 1:
        print("usage: review_leak_check.py <folder> [--terms private-terms.txt]")
        return 1
    try:
        terms = leak_check.load_private_terms(terms_path) + site_terms()
    except (leak_check.LeakCheckError, site_config.SiteError) as e:
        print(f"REVIEW LEAK CHECK: FAIL (input error: {e})")
        return 1
    problems, checked = check_folder(Path(args[0]), terms)
    print(f"Checked {checked} files and all path names under {args[0]} (reviews/ included) against "
          f"IPv4/IPv6/MAC, home-network addresses, {len(terms)} private terms and forbidden paths")
    for p in problems:
        print(f"  {p}")
    print(f"Total problems: {len(problems)}")
    print("REVIEW LEAK CHECK:", "PASS" if not problems else "FAIL")
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main())
