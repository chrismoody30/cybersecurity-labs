#!/usr/bin/env python3
"""
verify_scope.py: Check 1. Confirms each nmap XML is evidence of an approved, in-scope run.

Usage: verify_scope.py <scan-or-confirm.xml> [more.xml ...]
       (scan-*.xml = full discovery scan, confirm-*.xml = Check 3 single-port re-scan)

PASS for a file only if ALL of these hold:
  - the recorded command (<nmaprun args>) matches an APPROVED profile exactly: the same
    option set (no extra, missing or combined flags such as -sTC), the same option values,
    and exactly one target: the private scope (scan) or one in-scope IPv4 address (re-scan),
  - the -oX path in the record is this file (raw/<same name>), so the record is bound to it,
  - the 2026-12-17 command profiles are used only by files dated 2026-12-17,
  - any script output comes from nmap's "version" category (no pre/post/host scripts),
  - <scaninfo> says a TCP connect scan of the expected port count (1000, or the one port),
  - the run finished successfully (<runstats><finished exit="success">),
  - every address in the results is IPv4 and inside the scope (any IPv6 or MAC = FAIL;
    MACs only appear in root/ARP scans); a re-scan reports only its one target,
  - the evidence is single and clean: exactly one <scaninfo> and one <finished>, scanner="nmap",
    no OS-detection (<os>) or traceroute (<trace>) output, every <port> is TCP, and the host
    total is no more than the scope size (1 for a re-scan); a re-scan file name matches its
    recorded target and port.
The file is read with xml_util (no symlink, size cap, strict UTF-8, no DTD tricks).
The scope comes from the root-owned /etc/iot-assessment/site.json (via site_config.py); nothing here names it.
Read-only: never deletes. On FAIL the scan is moved to .trash by hand (see VERIFY.md).
Exit code: 0 = every file PASS, 1 = any FAIL.
"""

# --- Imports (standard library only) ---
import importlib.util
import ipaddress
import re
import shlex
import sys
from pathlib import Path

# --- Load helpers from the same folder: site settings and the safe XML reader ---
def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(f"{name}.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


site_config = _load("site_config")
xml_util = _load("xml_util")
CONFIRM_NAME = re.compile(r"^confirm-\d{4}-\d{2}-\d{2}-(?P<ip>[0-9.]+)-(?P<port>\d+)(?:-\d{6}(?:-\d+)?)?\.xml$")

# Set by main() from /etc/iot-assessment/site.json; tests set them to a documentation network.
TARGET = None
SCOPE = None

# --- Script output allowed in results: nmap's own "version" category (run by -sV), nothing else ---
VERSION_SCRIPTS = frozenset((
    "allseeingeye-info", "amqp-info", "bacnet-info", "cccam-version",
    "db2-das-info", "docker-version", "drda-info", "enip-info",
    "fingerprint-strings", "fox-info", "freelancer-info", "hnap-info",
    "http-server-header", "http-trane-info", "https-redirect", "iax2-version",
    "iec61850-mms", "ike-version", "jdwp-version", "maxdb-info",
    "mcafee-epo-agent", "mikrotik-routeros-version", "mqtt-subscribe", "murmur-version",
    "ndmp-version", "netbus-version", "omron-info", "openlookup-info",
    "oracle-tns-version", "ovs-agent-version", "pptp-version", "quake1-info",
    "quake3-info", "rfc868-time", "rpc-grind", "rpcinfo",
    "s7-info", "skypev2-version", "snmp-info", "stun-version",
    "teamspeak2-version", "tftp-version", "ubiquiti-discovery", "ventrilo-info",
    "vmware-version", "wdb-version", "weblogic-t3-info", "xmpp-info",
))
# Profiles "as run 2026-12-17" are accepted only for files carrying that date.
LEGACY_NAME = re.compile(r"^(scan|confirm)-2026-12-17[-.]")

# --- Approved command profiles: exact option sets. "<port>" = the one re-scanned port. ---
# Options that take a value; every other token starting with '-' is a bare flag.
TAKES_VALUE = {"-oX", "--top-ports", "-p", "-T"}
APPROVED = {
    "scan": {   # discovery scan
        "scan as run 2026-12-17": {"-sT": None, "-sV": None, "--version-light": None,
                                   "-T3": None, "--top-ports": "1000"},
        "scan approved 2026-12-17 (next run)": {"-sT": None, "-sV": None, "--version-light": None,
                                                "-T3": None, "--top-ports": "1000",
                                                "-n": None, "--unprivileged": None},
    },
    "confirm": {   # Check 3 single-port re-scan
        "re-scan as run 2026-12-17": {"-sT": None, "-sV": None, "-p": "<port>"},
        "re-scan approved 2026-12-17 (next run)": {"-sT": None, "-sV": None, "--version-light": None,
                                                   "-n": None, "--unprivileged": None, "-p": "<port>"},
    },
}


def parse_args(args: str):
    """Split a recorded nmap command into (program, {option: value-or-None}, [targets], errors)."""
    errors = []
    try:
        tokens = shlex.split(args)
    except ValueError as e:
        return "", {}, [], [f"args line cannot be parsed: {e}"]
    if not tokens:
        return "", {}, [], ["args line is empty"]
    program, rest = tokens[0], tokens[1:]
    opts, targets, i = {}, [], 0
    while i < len(rest):
        t = rest[i]
        if t.startswith("-"):
            if t in opts:
                errors.append(f"option repeated: {t}")
            if t in TAKES_VALUE:
                if i + 1 >= len(rest):
                    errors.append(f"option {t} has no value")
                    break
                opts[t] = rest[i + 1]
                i += 2
                continue
            opts[t] = None
        else:
            targets.append(t)
        i += 1
    return program, opts, targets, errors


def check(xml_path: Path) -> list:
    """Return a list of (ok, message) results for one XML file."""
    xml_path = Path(xml_path)
    kind = ("scan" if xml_path.name.startswith("scan-") else
            "confirm" if xml_path.name.startswith("confirm-") else None)
    if kind is None:
        return [(False, f"{xml_path.name}: not a scan-*.xml or confirm-*.xml file")]
    if SCOPE is None:
        return [(False, "scope not loaded (/etc/iot-assessment/site.json)")]
    try:
        root = xml_util.read_nmap_xml(xml_path)
    except xml_util.XmlError as e:
        return [(False, f"XML not usable: {e}")]
    results = []
    results.append((root.get("scanner") == "nmap", f"scanner is nmap: {root.get('scanner') or '-'}"))

    # --- 1. Recorded command matches one approved profile exactly ---
    program, opts, targets, errors = parse_args(root.get("args", ""))
    results.append((not errors, f"args parsed cleanly: {errors or 'yes'}"))
    results.append((Path(program).name == "nmap", f"program is nmap: {Path(program).name or '-'}"))
    out = opts.pop("-oX", None)
    port = opts.get("-p")
    matched = None
    for name, profile in APPROVED[kind].items():
        if "as run" in name and not LEGACY_NAME.match(xml_path.name):
            continue                                    # old command: only for the old files
        expected = {k: (port if v == "<port>" else v) for k, v in profile.items()}
        if opts == expected and (kind == "scan" or (port or "").isascii() and (port or "").isdigit()):
            matched = name
    results.append((matched is not None,
                    f"options match an approved profile: {matched or 'NO (' + ' '.join(sorted(opts)) + ')'}"))

    # --- 2. Exactly one target: the scope (scan) or one in-scope IPv4 address (re-scan) ---
    if kind == "scan":
        ok_target = targets == [TARGET]
        results.append((ok_target, f"single target is the private scope: {'yes' if ok_target else 'NO'}"))
    else:
        try:
            ok_target = (len(targets) == 1 and ipaddress.ip_address(targets[0]).version == 4
                         and ipaddress.ip_address(targets[0]) in SCOPE)
        except ValueError:
            ok_target = False
        results.append((ok_target, f"single target is one in-scope IPv4 address: {'yes' if ok_target else 'NO'}"))
    if kind == "confirm":
        ok_port = bool(port) and port.isascii() and port.isdigit() and 1 <= int(port) <= 65535
        results.append((ok_port, f"re-scan port is valid: {port if ok_port else 'NO'}"))
        m = CONFIRM_NAME.match(xml_path.name)
        named = bool(m) and len(targets) == 1 and m["ip"] == targets[0] and m["port"] == port
        results.append((named, f"file name matches the recorded target and port: {'yes' if named else 'NO'}"))

    # --- 3. The record is bound to this file: -oX raw/<this file name> ---
    bound = (out is not None and Path(out).name == xml_path.name and Path(out).parent.name == "raw"
             and xml_path.resolve().parent.name == "raw"
             and (not Path(out).is_absolute() or Path(out).resolve() == xml_path.resolve()))
    results.append((bound, f"-oX path is raw/{xml_path.name}: {'yes' if bound else 'NO'}"))

    # --- 4. TCP connect scan of the expected port count; run completed ---
    infos, fins = root.findall("scaninfo"), root.findall("runstats/finished")
    results.append((len(infos) == 1 and len(fins) == 1,
                    f"exactly one scaninfo and one finished record: {len(infos)} / {len(fins)}"))
    info = infos[0] if infos else None
    want_n = "1000" if kind == "scan" else "1"
    ok_info = (info is not None and info.get("type") == "connect" and info.get("protocol") == "tcp"
               and info.get("numservices") == want_n
               and (kind == "scan" or info.get("services") == port))
    results.append((ok_info, f"scaninfo = TCP connect, {want_n} port(s): {'yes' if ok_info else 'NO'}"))
    fin = fins[0] if fins else None
    done = fin is not None and fin.get("exit") == "success"
    extra = sorted({e.tag for e in root.iter() if e.tag in ("os", "trace")})
    results.append((not extra, f"no OS-detection or traceroute output: {extra or 'none'}"))
    nontcp = [pt.get("protocol") for pt in root.iter("port") if pt.get("protocol") != "tcp"]
    results.append((not nontcp, f"every port is TCP: {'yes' if not nontcp else 'NO'}"))
    foreign = [t for t in ("prescript", "postscript", "hostscript") if root.find(f".//{t}") is not None]
    foreign += ["script outside the version category"
                for s in root.iter("script") if s.get("id") not in VERSION_SCRIPTS][:1]
    results.append((not foreign, f"script output is version-category only: {foreign or 'yes'}"))
    hosts = root.find("runstats/hosts")
    limit = SCOPE.num_addresses if kind == "scan" else 1
    try:
        total_ok = hosts is not None and 0 <= int(hosts.get("total", "x")) <= limit
    except ValueError:
        total_ok = False
    results.append((total_ok, f"host total within {limit}: {hosts.get('total') if hosts is not None else 'missing'}"))
    results.append((done, f"run finished successfully: {'yes' if done else 'NO'}"))

    # --- 5. Every reported address is IPv4, in scope (re-scan: only its target) ---
    bad = []
    for addr in root.iter("address"):
        a, t = addr.get("addr", ""), addr.get("addrtype")
        if t != "ipv4":
            bad.append(f"{t} address")
            continue
        try:
            ip = ipaddress.ip_address(a)
        except ValueError:
            bad.append("invalid address")
            continue
        if ip not in SCOPE:
            bad.append("address outside scope")
        elif kind == "confirm" and targets and a != targets[0]:
            bad.append("re-scan reports a host other than its target")
    results.append((not bad, f"all addresses IPv4 and in scope: {'yes' if not bad else sorted(set(bad))}"))
    return results


def main() -> int:
    global TARGET, SCOPE
    if len(sys.argv) < 2:
        print("usage: verify_scope.py <scan-or-confirm.xml> [more.xml ...]")
        return 1
    try:
        SCOPE = site_config.load()["scope"]
    except site_config.SiteError as e:
        print(f"FAIL: site settings: {e}")
        print("CHECK 1 RESULT: FAIL (scope could not be loaded)")
        return 1
    TARGET = str(SCOPE)
    all_ok = True
    for name in sys.argv[1:]:
        results = check(Path(name))
        ok = all(r for r, _ in results)
        all_ok &= ok
        print(f"--- {Path(name).name}: {'PASS' if ok else 'FAIL'}")
        for r, msg in results:
            print(f"  {'PASS' if r else 'FAIL'}: {msg}")
    print("CHECK 1 RESULT:", "PASS" if all_ok else "FAIL - move failing scans to .trash and stop")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
