#!/usr/bin/env python3
"""
verify_report.py: Check 4. The reports must be an exact regeneration of findings.json,
and the summary counts must match a per-port recount.

What it proves: no hand edits after rendering or to findings.json (it must equal a fresh
parse of the raw scan), and consistent counts. What it does NOT prove: that the rules or
the renderer are right (a rule or renderer mistake would be repeated in every copy).

How:
  1. Rebuild both reports from findings.json with analyze.render_report. PASS only if
     each file on disk is exactly equal to the rebuild; a diff is printed only to
     explain a mismatch.
  2. Every host is in scope, and every IPv4 address in the private report is a scanned host
     (or the scope's network address); nothing else from scan_args is trusted.
  3. Analyst and tool counts, risk labels and each host's worst risk are recomputed.
  4. findings.json must equal a fresh parse of the raw scan it names (same devices.json),
     so a hand-edited findings file fails too.
The 'Already in place' and 'Limits' sections are not scan data; they are printed
as labelled, owner-stated / method statements.
Exit code: 0 = PASS, 1 = FAIL.
"""

# --- Imports (standard library only) ---
import difflib
import ipaddress
import importlib.util
import json
import os
import re
import sys
from pathlib import Path

# --- Load analyze.py from the same folder (no install needed) ---
_spec = importlib.util.spec_from_file_location("analyze", Path(__file__).with_name("analyze.py"))
analyze = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(analyze)


IPV4 = re.compile(r"(?<![0-9])(?:\d{1,3}\.){3}\d{1,3}(?![0-9])")   # no \b: catches host_<ip> too
RISKS = ("High", "Medium", "Low")


def check(fpath: Path, devices=None, before_path=None, base=None) -> list:
    """Run every Check 4 test for one findings file. Returns (ok, message) pairs.
    devices: the owner overrides to re-parse the raw scan with (default: config/devices.json).
    base: the project root (default: this project; never taken from the findings path)."""
    results = []
    base = Path(base or analyze.BASE).resolve()
    paths = [Path(os.path.abspath(fpath))] + ([Path(os.path.abspath(before_path))] if before_path is not None else [])
    if any(x.parent != base / "findings" for x in paths):
        return [(False, "findings files must be inside this project's findings/ folder")]
    f = analyze.load_findings(paths[0])
    date = analyze.tag_from(paths[0], "findings-")
    reports = base / "reports"

    # --- 0. Each inventory belongs to its own raw scan, which passes Check 1; pair is comparable ---
    problems = analyze.check_inventory(f, date, base)
    before = None
    if before_path is not None:
        before = analyze.load_findings(paths[1])
        problems += analyze.check_inventory(before, analyze.tag_from(paths[1], "findings-"), base)
        problems += analyze.comparison_problems(before, f)
    results.append((not problems, "scan scope, coverage, command profile and order are acceptable"))
    if problems:
        return results + [(False, f"    {x}") for x in problems]
    proof = analyze.load_evidence(base / "config" / "f01-evidence.json")

    # --- 1. Reports must be byte-for-byte equal to a fresh render (contents are never printed) ---
    snapshots = {}
    for public in (False, True):
        name = f"IoT-Assessment-{date}{'-public' if public else ''}.md"
        snapshots[public] = analyze.private_io.read_regular(reports / name)
        expected = analyze.render_report(f, public, date, before, proof).encode("utf-8")
        same = snapshots[public] == expected            # decision: exact equality only
        results.append((same, f"{name} is an exact regeneration of findings.json"))
        if not same:                                    # explain by line number only
            ops = difflib.SequenceMatcher(None, expected.split(b"\n"),
                                          snapshots[public].split(b"\n"), autojunk=False).get_opcodes()
            lines = [j1 + 1 for tag, _, _, j1, _ in ops if tag != "equal"]
            results.append((False, f"    {len(lines)} differing block(s), starting at line(s) {lines[:20]}"))

    # --- 2. Every host is in scope; the private report names only scanned hosts ---
    hosts_in_scope = all(isinstance(h.get("ip"), str) and
                         ipaddress.ip_address(h["ip"]) in analyze.SCOPE for h in f["hosts"])
    results.append((hosts_in_scope, "every host in findings.json is inside the scope"))
    private = snapshots[False].decode("utf-8", "replace")     # same bytes as compared above
    known = {h["ip"] for h in f["hosts"]} | {str(analyze.SCOPE.network_address)}
    if before:                                      # baseline devices may appear in the comparison
        known |= {h["ip"] for h in before["hosts"]}
    stray = set(IPV4.findall(private)) - known
    results.append((not stray, f"IPs in the private report that are not scanned hosts: {len(stray)}"))

    # --- 3. Counts and per-host values agree with the per-port data ---
    ports = [p for h in f["hosts"] for p in h["ports"]]
    s = f["summary"]
    labels_ok = all(p.get("risk") in RISKS and p.get("tool_risk") in RISKS for p in ports)
    results.append((labels_ok, "every port has a valid analyst and tool risk label"))
    counts_ok = ("tool" in s and s["hosts_up"] == len(f["hosts"]) and s["open_ports"] == len(ports)
                 and all(s[r.lower()] == sum(p.get("risk") == r for p in ports) for r in RISKS)
                 and all(s["tool"][r.lower()] == sum(p.get("tool_risk") == r for p in ports) for r in RISKS)
                 and sum(s[r.lower()] for r in RISKS) == s["open_ports"]
                 and sum(s["tool"][r.lower()] for r in RISKS) == s["open_ports"])
    results.append((counts_ok, f"summary counts (analyst and tool) recomputed from ports: {s}"))
    worst_ok = all(h.get("risk") == max((p["risk"] for p in h["ports"]),
                                        key=analyze.RISK_RANK.get, default="Low")
                   for h in f["hosts"] if labels_ok)
    results.append((worst_ok and labels_ok, "each host's worst risk recomputed from its ports"))

    # --- 4. findings.json equals a fresh parse of the raw scan it names ---
    scan_file = f.get("scan_file", "")
    if not (isinstance(scan_file, str) and re.fullmatch(r"scan-[0-9-]+\.xml", scan_file)):
        results.append((False, "findings.json names no valid raw scan file"))
    else:
        if devices is None:
            devices = analyze.load_devices(base / "config" / "devices.json", explicit=False)
        fresh = json.loads(json.dumps(analyze.parse_xml(base / "raw" / scan_file, devices)))
        results.append((fresh == f, f"findings.json equals a fresh parse of raw/{scan_file}"))

    # --- 5. The baseline must also equal a fresh parse of its own raw scan ---
    if before:
        name = before.get("scan_file", "")
        ok = bool(isinstance(name, str) and re.fullmatch(r"scan-[0-9-]+\.xml", name))
        if ok:
            if devices is None:
                devices = analyze.load_devices(base / "config" / "devices.json", explicit=False)
            ok = json.loads(json.dumps(analyze.parse_xml(base / "raw" / name, devices))) == before
        results.append((ok, "baseline findings equal a fresh parse of their raw scan"))
    return results


def main() -> int:
    args = sys.argv[1:]
    before_path = None
    if len(args) == 3 and args[1] == "--before" and args[2]:    # reports with a 'Before and after' section
        args, before_path = args[:1], Path(args[2])
    if len(args) != 1:
        print("usage: verify_report.py findings/findings-<date>.json [--before findings-<old>.json]")
        return 1
    try:
        analyze.use_site(analyze.site_config.load())   # scope + private names
    except analyze.site_config.SiteError as e:
        print(f"FAIL: site settings: {e}")
        print("CHECK 4 RESULT: FAIL")
        return 1
    try:
        results = check(Path(args[0]), before_path=before_path)
    except (OSError, ValueError, KeyError, TypeError, analyze.private_io.PrivateIOError) as e:
        print(f"FAIL: cannot complete Check 4: {e}")
        print("CHECK 4 RESULT: FAIL")
        return 1
    ok = True
    for r, msg in results:
        print(msg if msg.startswith("    ") else f"{'PASS' if r else 'FAIL'}: {msg}")
        ok &= r
    print("NOTE: 'Already in place' = owner-stated, not scan data (labelled in report).")
    print("CHECK 4 RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
