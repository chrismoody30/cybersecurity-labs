#!/usr/bin/env python3
"""
xml_util.py: one safe way to read an nmap XML file, shared by analyze.py, verify_scope.py
and confirm_high.py.

Standard library only (the brief rules out defusedxml), so the defences are explicit:
  - opened without following a symlink, and must be a regular file,
  - size-capped (MAX_BYTES) and decoded as strict UTF-8 (no silent replacement),
  - any <!ENTITY declaration or external DOCTYPE (SYSTEM/PUBLIC) is refused before parsing,
    so entity expansion and external fetches cannot happen,
  - every failure raises XmlError with a plain message, so callers report a clean FAIL
    instead of crashing.
"""

# --- Imports (standard library only) ---
import os
import re
import stat
import xml.etree.ElementTree as ET
from pathlib import Path

MAX_BYTES = 10 * 1024 * 1024                         # a /24 top-1000 scan is far smaller
EXTERNAL_DOCTYPE = re.compile(r"<!DOCTYPE[^>]*\b(SYSTEM|PUBLIC)\b", re.I)


class XmlError(Exception):
    """The XML file is missing, unsafe, too big or not well-formed."""


def read_nmap_xml(path) -> ET.Element:
    """Read and parse an nmap XML file safely. Returns the <nmaprun> root element."""
    path = Path(path)
    # --- open without following a symlink; check the opened file ---
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | os.O_NONBLOCK)
    except OSError as e:
        raise XmlError(f"cannot open {path.name}: {e.strerror}") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise XmlError(f"{path.name} is not a regular file")
        with os.fdopen(fd, "rb", closefd=False) as f:
            data = f.read(MAX_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_BYTES:
        raise XmlError(f"{path.name} is larger than {MAX_BYTES} bytes")
    # --- strict decoding and DTD screening before the parser sees anything ---
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise XmlError(f"{path.name} is not valid UTF-8: {e.reason}") from None
    if "<!ENTITY" in text:
        raise XmlError(f"{path.name} contains entity declarations; refusing to parse")
    if EXTERNAL_DOCTYPE.search(text):
        raise XmlError(f"{path.name} has an external DOCTYPE; refusing to parse")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as e:
        raise XmlError(f"{path.name} is invalid or incomplete XML: {e}") from None
    if root.tag != "nmaprun":
        raise XmlError(f"{path.name} is not an nmap XML file (root is not <nmaprun>)")
    return root
