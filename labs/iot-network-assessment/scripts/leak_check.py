#!/usr/bin/env python3
"""
leak_check.py: Check 5. Searches the public report for anything identifying.

Looks for:
  - IPv4 addresses, IPv6 addresses and prefixes (any valid form, including a leading
    double colon, a trailing /prefix, or an address followed by a colon in prose), and MAC
    addresses (colon, dash or dotted form). Matches are digit/hex-aware, so text glued to an
    underscore or a letter (host_<address>) is still caught,
  - every private term in config/private-terms.txt (owner name, brands, models, subnet,
    gateway, hostnames; mode 600, never shared), case-insensitive, per line AND across line
    breaks (whitespace is normalised, so a wrapped two-word name is still caught),
  - every hostname (and each non-generic part of it), MAC, vendor, product, version,
    extrainfo, device name and owner-confirmed service name from findings.json, as whole
    phrases and as their individual non-generic words.
Prints each hit as line number + kind only (matched text is not echoed, so the output itself
is safe to paste). Must find zero.
Fails closed: a missing, unsafe or unreadable terms file is a FAIL, not a skip.
Exit code: 0 = zero leaks (PASS), 1 = leaks found or input error (FAIL).
"""

# --- Imports (standard library only) ---
import ipaddress
import json
import os
import re
import stat
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
DEFAULT_TERMS = BASE / "config" / "private-terms.txt"
MAX_TERMS_BYTES = 256 * 1024

# --- Patterns for generic identifiers (no \b: underscores and letters count as edges) ---
IPV4 = re.compile(r"(?<![0-9])(?:\d{1,3}\.){3}\d{1,3}(?![0-9])")
MAC = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}(?![0-9A-Fa-f])"
                 r"|(?<![0-9A-Fa-f])[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}(?![0-9A-Fa-f])")
# IPv6 candidates: runs of hex digits, colons and dots, with an optional /prefix; each
# candidate is then validated by the ipaddress module (so times like 19:03:00 are ignored).
V6_CAND = re.compile(r"[0-9A-Fa-f:.]{2,}(?:/\d{1,3})?")
DOUBLE_COLON = ":" * 2          # written this way so this file never contains an IPv6-shaped literal
# Hostname parts and product words too generic to count as identifying.
GENERIC_LABELS = {"com", "net", "org", "lan", "local", "home", "ts", "www", "localdomain"}
GENERIC_WORDS = {"http", "https", "httpd", "server", "service", "services", "daemon", "sshd",
                 "protocol", "version", "admin", "login", "config", "interface", "port", "open",
                 "device", "generic", "camera", "router", "linux", "public", "private", "with",
                 "web", "and", "the", "for", "net", "middleware", "html"}


class LeakCheckError(Exception):
    """An input needed for the check is missing or unsafe."""


def has_ipv6(line: str) -> bool:
    """True if the line contains any valid IPv6 address or prefix."""
    for m in V6_CAND.finditer(line):
        raw = m.group(0).rstrip(".,;")
        if raw.endswith(":") and not raw.endswith(DOUBLE_COLON):
            raw = raw[:-1]                                   # address followed by ':' in prose
        if DOUBLE_COLON not in raw and raw.count(":") < 7:
            continue                                         # not IPv6-shaped (e.g. a time)
        try:
            ipaddress.IPv6Network(raw, strict=False)
            return True
        except ValueError:
            continue
    return False


def load_private_terms(path: Path = DEFAULT_TERMS) -> list:
    """Read the private terms list safely. Fails closed (LeakCheckError) unless it is a regular
    file owned by this user or root, mode 600 or tighter, in a folder that only its owner can
    write, opened without following symlinks."""
    path = Path(path)
    try:
        dst = os.lstat(path.parent)
        if not stat.S_ISDIR(dst.st_mode) or dst.st_mode & 0o022:
            raise LeakCheckError(f"terms folder {path.parent} must be a real folder writable only by its owner")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
    except OSError as e:
        raise LeakCheckError(f"terms file {path}: {e.strerror}") from None
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077
                or st.st_uid not in (os.getuid(), 0)):
            raise LeakCheckError(f"terms file {path} must be a regular mode-600 file owned by you or root")
        raw = fh.read(MAX_TERMS_BYTES + 1)
    if len(raw) > MAX_TERMS_BYTES:
        raise LeakCheckError(f"terms file {path} is too large")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise LeakCheckError(f"terms file {path} is not valid UTF-8") from None
    terms = []
    for line in text.splitlines():
        t = line.strip()
        if t and not t.startswith("#"):                      # strip first, then skip comments
            terms.append(t)
    if not terms:
        raise LeakCheckError(f"terms file {path} is empty")
    return terms


def sensitive_terms(findings: dict) -> set:
    """Identifying strings from findings.json, matched as whole words: full values plus each
    non-generic word (4+ characters) of multi-word values."""
    values = set()
    service_names = set()
    for h in findings["hosts"]:
        for v in (h.get("hostname"), h.get("mac"), h.get("device_name"), h.get("ip"), h.get("vendor")):
            if v:
                values.add(v)
        for label in (h.get("hostname") or "").split("."):   # 'cam.tail123.example' -> cam, tail123
            if label.lower() not in GENERIC_LABELS:
                values.add(label)
        for p in h.get("ports", []):
            service_names.add((p.get("service") or "").lower())
            for v in (p.get("product"), p.get("version"), p.get("extrainfo"),
                      p.get("devicetype"), p.get("known_as")):
                if v:
                    values.add(v)
    terms = set(values)
    for v in values:                                         # single words of multi-word values
        for word in re.split(r"[\s/()+,]+", v):
            w = word.strip(".-_:")
            if (len(w) >= 4 and w.lower() not in GENERIC_WORDS and w.lower() not in service_names
                    and not w.replace(".", "").isdigit()):
                terms.add(w)
    return {t for t in terms if len(t) >= 2}


def scan_text(text: str, word_terms=(), private_terms=(), ipv4: bool = True) -> list:
    """Return (line_no, kind) hits; line 0 means 'across a line break'.
    ipv4=False skips the any-IPv4 rule (the share gate applies its own IPv4 rule)."""
    hits = []
    word_res = [re.compile(r"(?<![A-Za-z0-9])" + re.escape(t) + r"(?![A-Za-z0-9])", re.I)
                for t in word_terms]
    priv = [" ".join(t.lower().split()) for t in private_terms]
    found_priv = set()
    for n, line in enumerate(text.splitlines(), 1):
        low = " ".join(line.lower().split())
        if ipv4 and IPV4.search(line):
            hits.append((n, "IPv4"))
        if has_ipv6(line):
            hits.append((n, "IPv6"))
        if MAC.search(line):
            hits.append((n, "MAC"))
        for i, t in enumerate(priv, 1):
            if t in low:
                hits.append((n, f"private term #{i}"))
                found_priv.add(i)
        if any(r.search(line) for r in word_res):
            hits.append((n, "name from findings"))
    # --- multi-word private terms wrapped over lines (whitespace normalised) ---
    flat = " ".join(text.lower().split())
    for i, t in enumerate(priv, 1):
        if i not in found_priv and t in flat:
            hits.append((0, f"private term #{i} (across a line break)"))
    return hits


def scan(report_text: str, findings: dict, private_terms=()) -> list:
    """Check 5 core: hits in a public report (kept for the tests and verify tools)."""
    return scan_text(report_text, sensitive_terms(findings), private_terms)


def main() -> int:
    args = sys.argv[1:]
    terms_path = DEFAULT_TERMS
    if len(args) == 4 and args[2] == "--terms":
        terms_path = Path(args[3])
        args = args[:2]
    if len(args) != 2:
        print("usage: leak_check.py <public-report.md> <findings.json> [--terms private-terms.txt]")
        return 1
    try:
        private = load_private_terms(terms_path)
        report = Path(args[0]).read_text(encoding="utf-8")
        findings = json.loads(Path(args[1]).read_text(encoding="utf-8"))
    except (LeakCheckError, OSError, ValueError) as e:
        print(f"CHECK 5 RESULT: FAIL (input error: {e})")
        return 1
    terms = sensitive_terms(findings)
    hits = scan(report, findings, private)
    print(f"Checked {args[0]} for IPv4, IPv6, MAC, {len(private)} private terms "
          f"and {len(terms)} names/words from findings")
    for n, kind in hits:
        print(f"  LEAK line {n}: {kind}")
    print(f"Leaks found: {len(hits)}")
    print("CHECK 5 RESULT:", "PASS" if not hits else "FAIL")
    return 0 if not hits else 1


if __name__ == "__main__":
    sys.exit(main())
