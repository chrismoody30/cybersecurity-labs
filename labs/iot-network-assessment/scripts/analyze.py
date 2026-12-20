#!/usr/bin/env python3
"""
analyze.py: turn an nmap XML scan into findings, a markdown table and reports.

Standard library only. Everything read from the scan (hostnames, banners,
product strings) is UNTRUSTED data: it is cleaned before it is written to
markdown and is never acted on.

Usage:
  (scope, gateway and real names come from the root-owned /etc/iot-assessment/site.json; see site_config.py)
  analyze.py raw/scan-2026-12-17.xml [--devices config/devices.json]
      -> findings/findings-2026-12-17.json and findings/findings-2026-12-17.md
  analyze.py --report findings/findings-2026-12-17.json
      -> reports/IoT-Assessment-2026-12-17.md and ...-public.md
  analyze.py --report findings/findings-NEW.json --before findings/findings-OLD.json
      -> the same reports, plus a "Before and after" section
  analyze.py --diff findings/findings-OLD.json findings/findings-NEW.json
      -> prints new hosts and new open ports
"""

# ---------------------------------------------------------------------------
# Imports (standard library only)
# ---------------------------------------------------------------------------
import argparse
import ipaddress
import json
import os
import re
import sys
import importlib.util
from datetime import datetime
from pathlib import Path

# --- Load site_config.py from the same folder (private scope, gateway and names) ---
def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(f"{name}.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


site_config = _load("site_config")   # private scope, gateway and names
xml_util = _load("xml_util")         # safe, size-capped nmap XML reader
private_io = _load("private_io")     # atomic mode-600 writes and safe bounded reads
verify_scope = _load("verify_scope") # Check 1, reused before any inventory is compared

# Device types a devices.json override may use (anything else is refused).
VALID_TYPES = {"Router", "Server", "Camera", "TV", "Printer", "Phone", "Computer", "IoT", "Device"}

# ---------------------------------------------------------------------------
# Constants: project paths, scan scope and risk ordering
# ---------------------------------------------------------------------------
BASE = Path(__file__).resolve().parent.parent          # ~/iot-assessment
# Scope, gateway and real names are set by use_site() from /etc/iot-assessment/site.json (root-owned).
# They stay None until then, so nothing can run against a guessed network.
SCOPE = None                                            # the only network in scope
GATEWAY = None                                          # the router's address (owner-set)
PRIVATE_NAMES = None                                    # real router/VPN/camera wording
RISK_RANK = {"High": 3, "Medium": 2, "Low": 1}          # for sorting and "worst risk"

# Device types that are expected to share files or run servers (SMB rule).
SERVER_TYPES = {"Server", "Computer"}
# Embedded/IoT device types (SSH rule). "Device" = unknown type, treated as IoT
# so that an unidentified box with SSH is not silently rated Low.
EMBEDDED_TYPES = {"Camera", "TV", "IoT", "Printer", "Router", "Device"}

# ---------------------------------------------------------------------------
# Device-type guessing: hostname words first, then service hints.
# A non-root TCP scan gets no MAC address or vendor, so this is a best guess.
# config/devices.json can override the type (and name owner-confirmed ports via
# "known_ports") for any IP. That file is private and never shared.
# ---------------------------------------------------------------------------
TYPE_KEYWORDS = [
    ("Router",   ["router", "gateway", "openwrt"]),
    ("Server",   ["server", "nas", "synology", "qnap", "unraid", "proxmox", "pihole"]),
    ("Camera",   ["cam", "camera", "ipc", "doorbell", "wyze", "reolink"]),
    ("TV",       ["tv", "roku", "chromecast", "firetv", "firestick", "bravia",
                  "webos", "tizen", "shield", "appletv"]),
    ("Printer",  ["printer", "epson", "brother", "canon", "laserjet", "officejet"]),
    ("Phone",    ["iphone", "android", "pixel", "galaxy", "phone"]),
    ("Computer", ["laptop", "desktop", "macbook", "imac", "pc", "workstation"]),
    ("IoT",      ["plug", "bulb", "kasa", "shelly", "tuya", "esp", "sonoff", "echo",
                  "alexa", "nest", "hue", "hub", "sensor", "vacuum"]),
]

# Words in a plain-HTTP service banner that suggest an admin login page.
ADMIN_HINT = re.compile(r"admin|login|router|luci|config|management|webui|"
                        r"web ui|openwrt", re.I)

# ---------------------------------------------------------------------------
# Plain-English fixes for each rule, used in the top-5 risks table.
# ---------------------------------------------------------------------------
FIXES = {
    "telnet": "Turn Telnet off in the device settings and update its firmware. If it "
              "can't be turned off, keep the device on the IoT network and block it "
              "from the main LAN in the {router} firewall, or replace it.",
    "ftp": "Turn FTP off on the device. Use SFTP or SMB with a password instead.",
    "adb": "Turn off Developer options / network (ADB) debugging on the device.",
    "mqtt": "Require a username and password on the MQTT broker and switch clients "
            "to TLS on port 8883. Keep port 1883 closed outside the IoT network.",
    "upnp": "Turn UPnP off in the {router} admin panel and on the device, so devices "
            "can't open ports by themselves. Add port forwards by hand only if needed.",
    "smb": "Turn off file sharing on this device, or at least disable SMBv1. Block "
           "ports 139/445 from the IoT network in the {router} firewall.",
    "http_admin": "Use the HTTPS admin page if the device has one, change any default "
                  "password, and only manage it from the main LAN or {vpn}.",
    "rtsp": "Turn the RTSP/camera account off if you don't use it. If you do, give it "
            "a long unique password and keep the camera on the IoT network.",
    "web_ui": "Change the default password, update firmware, and use HTTPS if the "
              "device offers it.",
    "ssh_iot": "Turn SSH off if you don't use it. If you do, use key-only login and "
               "allow it only from the main LAN or {vpn}.",
    "unknown": "Find out what this service is (check the device's manual/app). Turn "
               "it off if it isn't needed.",
}


# Owner-specific names. The private report uses the real ones (PRIVATE_NAMES, from the
# root-owned /etc/iot-assessment/site.json); the public report uses this generic wording instead.
PUBLIC_NAMES = {"router": "router", "vpn": "the VPN",
                "camera_line": "A camera is blocked from the internet at the consumer router.",
                "vpn_line": "Remote access is through a VPN overlay with no open ports to the internet."}

# Device types that should live on the separate IoT network, not the main LAN.
IOT_TYPES = {"Camera", "IoT", "TV", "Printer"}

# Within one risk level, which rules to list first in "Top risks" (higher = first).
# Puts a camera's video stream ahead of router SSH, instead of sorting by IP address.
RULE_RANK = {"telnet": 10, "adb": 9, "ftp": 8, "mqtt": 7, "smb": 6, "upnp": 5,
             "http_admin": 4, "rtsp": 3, "web_ui": 2, "unknown": 1, "ssh_iot": 0}


def use_site(site: dict) -> None:
    """Install the private site settings (from site_config.load())."""
    global SCOPE, GATEWAY, PRIVATE_NAMES
    SCOPE, GATEWAY, PRIVATE_NAMES = site["scope"], site["gateway"], site["names"]
    verify_scope.SCOPE, verify_scope.TARGET = SCOPE, str(SCOPE)


def names_for(public: bool) -> dict:
    """Generic names for the public report, real ones for the private report."""
    if public:
        return PUBLIC_NAMES
    if PRIVATE_NAMES is None:
        raise RuntimeError("private names not loaded; call use_site() first")
    return PRIVATE_NAMES


def fix_text(rule: str, public: bool) -> str:
    """Fix advice for a rule, with real (private) or generic (public) names filled in."""
    return FIXES.get(rule, "").format(**names_for(public))

# ---------------------------------------------------------------------------
# Helpers: write private files and clean untrusted text
# ---------------------------------------------------------------------------
def write_private(path: Path, text: str) -> None:
    """Atomic mode-600 write into a verified private (700) folder (see private_io.py)."""
    private_io.write_private(path, text)


def load_devices(path: Path, explicit: bool) -> dict:
    """Read the private devices.json (owner overrides). It can lower ratings, so it must be a
    regular mode-600 file owned by this user (opened without following symlinks).
    Missing is fine only when the default path was used; a missing explicit path is an error.
    Every entry is validated: type from VALID_TYPES, known_ports as {"<port>": {...}}."""
    try:
        raw = private_io.read_regular(path, 1024 * 1024, private=True)
    except FileNotFoundError:
        if explicit:
            raise ValueError(f"devices file {path} does not exist") from None
        return {}
    except private_io.PrivateIOError as e:
        raise ValueError(f"devices file: {e}") from None
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise ValueError(f"devices file is not valid JSON: {e}") from None
    if not isinstance(data, dict):
        raise ValueError("devices file must be a JSON object keyed by IP")
    for ip, entry in data.items():
        if not isinstance(entry, dict):
            raise ValueError("each devices entry must be an object")
        if "type" in entry and entry["type"] not in VALID_TYPES:
            raise ValueError(f"device type must be one of {sorted(VALID_TYPES)}")
        kp = entry.get("known_ports", {})
        if not isinstance(kp, dict) or not all(isinstance(k, str) and k.isascii() and k.isdigit()
                                               for k in kp):
            raise ValueError("known_ports must map port numbers (as strings) to entries")
    return data


def clean(text, maxlen: int = 60) -> str:
    """Make untrusted scan text safe for a markdown table.

    Keeps only letters, digits and a few punctuation marks, so banners can't
    inject markdown (tables, links, images, HTML) or control characters.
    """
    if not text:
        return ""
    text = re.sub(r"[^A-Za-z0-9 .\-_/:()+,]", " ", str(text))  # drop risky chars
    text = text.replace("://", " ")                             # no clickable bare URLs
    text = re.sub(r"(?i)www\.", "www ", text)                   # no autolinked web names
    text = re.sub(r"\s+", " ", text).strip()                    # tidy whitespace
    return text[:maxlen]


# ---------------------------------------------------------------------------
# Device-type and label logic
# ---------------------------------------------------------------------------
def guess_type(ip: str, hostname: str, ports: list) -> str:
    """Best-guess device type from hostname words and open services."""
    if ip == GATEWAY:
        return "Router"
    tokens = re.split(r"[^a-z0-9]+", (hostname or "").lower())
    for dtype, words in TYPE_KEYWORDS:
        for tok in tokens:
            if tok and any(tok == w or tok.startswith(w) for w in words):
                return dtype
    nums = {p["port"] for p in ports}
    names = {p["service"] for p in ports}
    if 554 in nums or "rtsp" in names:
        return "Camera"
    if nums & {631, 9100} or "ipp" in names:
        return "Printer"
    if nums & {5555, 8008, 8009}:
        return "TV"
    if 3389 in nums or (135 in nums and 445 in nums):
        return "Computer"
    return "Device"


def assign_labels(hosts: list) -> None:
    """Give each host a public label like Camera-1, numbered by IP order."""
    counters = {}
    for h in sorted(hosts, key=lambda h: ipaddress.ip_address(h["ip"])):
        n = counters.get(h["device_type"], 0) + 1
        counters[h["device_type"]] = n
        h["label"] = f"{h['device_type']}-{n}"


# ---------------------------------------------------------------------------
# Risk rules (from the assessment brief), applied per open port
# Returns (risk, rule_key, why). rule_key picks the fix text.
# ---------------------------------------------------------------------------
def classify(port: dict, dtype: str) -> tuple:
    p = port["port"]
    svc = (port["service"] or "").lower()
    tls = port.get("tunnel") == "ssl" or svc in ("https", "ssl")
    banner = " ".join([port.get("product", ""), port.get("extrainfo", ""),
                       port.get("devicetype", "")])

    # --- High ---
    if p == 23 or svc == "telnet":
        return "High", "telnet", "Telnet sends logins in clear text; a common IoT botnet entry point."
    if p == 21 or svc == "ftp":
        return "High", "ftp", "FTP sends logins and files in clear text."
    if p == 5555:  # nmap's port table calls 5555 'freeciv'; on a LAN it is usually ADB
        return "High", "adb", "Port 5555 is usually Android Debug Bridge: full device control, often no password."
    if (p == 1883 or svc == "mqtt") and not tls:
        return "High", "mqtt", "MQTT without TLS: messages and passwords travel in clear text."
    if p in (1900, 5000) or svc in ("upnp", "ssdp"):
        return "High", "upnp", "UPnP/SSDP port: lets devices open router ports by themselves (port 5000 can also be NAS/AirPlay; check)."
    if p in (139, 445) or svc in ("netbios-ssn", "microsoft-ds"):
        if dtype not in SERVER_TYPES:
            return "High", "smb", f"SMB file sharing on a non-server device ({dtype})."
        return "Low", "smb_server", f"SMB on a {dtype}, where file sharing is expected."
    if svc.startswith("http") and not tls:
        if dtype == "Router" or ADMIN_HINT.search(banner):
            return "High", "http_admin", "Possible admin page over plain HTTP: a password entered there could be sniffed."
        if p in (80, 8080):
            return "Medium", "web_ui", "Web interface over plain HTTP."

    # --- Medium ---
    if p == 554 or svc == "rtsp":
        return "Medium", "rtsp", "RTSP video stream: camera feed may be viewable on the LAN."
    if svc == "ssh":
        if dtype in EMBEDDED_TYPES:
            return "Medium", "ssh_iot", f"SSH open on an embedded/IoT device ({dtype})."
        return "Low", "ssh", f"SSH on a {dtype}, where remote admin is expected."
    unidentified = port.get("method") == "table" and not port.get("product")
    if svc in ("", "unknown") or svc.endswith("?") or unidentified:
        return "Medium", "unknown", "Service could not be identified."

    # --- Low ---
    return "Low", "other", "Identified service; no rule matched."


# ---------------------------------------------------------------------------
# XML parsing: nmap XML -> findings dict
# ---------------------------------------------------------------------------
# Service names that show a probe really identified what a rule suspects. A rule that fired on
# the port number alone (service differs) is labelled inferred. ADB has no such name.
RULE_SERVICES = {"telnet": {"telnet"}, "ftp": {"ftp"}, "mqtt": {"mqtt"}, "upnp": {"upnp", "ssdp"},
                 "smb": {"netbios-ssn", "microsoft-ds"}, "smb_server": {"netbios-ssn", "microsoft-ds"},
                 "rtsp": {"rtsp"}, "adb": set()}


def evidence(port: dict, dtype: str, type_basis: str) -> str:
    """How a port's rating was reached: probed, inferred (and from what), or owner-confirmed."""
    rule = port["rule"]
    banner = " ".join([port.get("product", ""), port.get("extrainfo", ""), port.get("devicetype", "")])
    if rule == "known":
        return "owner-confirmed"
    if rule == "unknown":
        return "unidentified"
    if rule == "http_admin":            # no page is ever opened (discovery only)
        return "inferred: banner keyword" if ADMIN_HINT.search(banner) else "inferred: router role"
    wanted = RULE_SERVICES.get(rule)
    if wanted is not None and (port.get("service") or "").lower() not in wanted:
        return "inferred: port number"
    if port.get("method") != "probed":  # nmap only named it from its port table
        return "inferred: port number"
    if rule in ("ssh_iot", "ssh", "smb", "smb_server") and type_basis == "inferred":
        return "probed; device role inferred"
    return "probed"


def known_match(entry, port: dict) -> tuple:
    """Compare an owner-confirmed port entry with what the scan saw.

    The entry must pin the expected service: {"name": ..., "service": ..., "tunnel": ...}.
    Returns ("match", name) or (reason, name); anything not pinned does NOT match (fail closed).
    """
    if isinstance(entry, str):
        return "no expected service is pinned", clean(entry, 30)
    if not isinstance(entry, dict):
        return "the entry is not valid", ""
    name = clean(entry.get("name", ""), 30)
    if not entry.get("service"):
        return "no expected service is pinned", name
    if port.get("proto") != "tcp" or port.get("method") != "probed":
        return "nmap did not identify the service by probing", name
    want = (clean(str(entry["service"]), 20).lower(), clean(str(entry.get("tunnel", "")), 20).lower())
    seen = ((port.get("service") or "").lower(), (port.get("tunnel") or "").lower())
    if want != seen:
        port["pin_expected"] = want[0] + ("/" + want[1] if want[1] else "")   # private report only
        return "the service changed", name
    return "match", name


def parse_xml(xml_path: Path, devices: dict) -> dict:
    try:
        root = xml_util.read_nmap_xml(xml_path)          # no symlink, size cap, no DTD tricks
    except xml_util.XmlError as e:
        raise ValueError(str(e)) from None

    if SCOPE is None:
        raise RuntimeError("scan scope not loaded; call use_site() first")
    hosts, skipped = [], []
    for h in root.findall("host"):
        # --- only hosts that are up ---
        status = h.find("status")
        if status is None or status.get("state") != "up":
            continue
        # --- addresses (MAC/vendor only appear in root scans; kept if present) ---
        ip, mac, vendor = None, "", ""
        for a in h.findall("address"):
            if a.get("addrtype") == "ipv4":
                ip = a.get("addr")
            elif a.get("addrtype") == "mac":
                mac, vendor = clean(a.get("addr", ""), 17), a.get("vendor", "")
        try:
            in_scope = bool(ip) and ipaddress.ip_address(ip).version == 4 and ipaddress.ip_address(ip) in SCOPE
        except ValueError:
            raise ValueError("a host address in the XML is not a valid IP address") from None
        if not in_scope:
            skipped.append(clean(ip or "", 45))  # out-of-scope result: never reported
            continue
        names = [n.get("name", "") for n in h.findall("hostnames/hostname")]
        hostname = clean(names[0], 80) if names else ""
        # --- open ports and their service details ---
        ports = []
        for p in h.findall("ports/port"):
            st = p.find("state")
            if st is None or st.get("state") != "open":
                continue
            s = p.find("service")
            g = (lambda k: clean(s.get(k, ""))) if s is not None else (lambda k: "")
            portid = p.get("portid", "")
            if not (portid.isascii() and portid.isdigit() and 1 <= int(portid) <= 65535):
                raise ValueError("a port number in the XML is not valid")
            if p.get("protocol") != "tcp":
                raise ValueError("non-TCP port in the XML; this assessment is TCP only")
            ports.append({
                "port": int(portid), "proto": "tcp",
                "service": g("name").lower(), "product": g("product"),
                "version": g("version"), "extrainfo": g("extrainfo"),
                "devicetype": g("devicetype"), "tunnel": g("tunnel"),
                "method": g("method"),
            })
        # --- device type: config override, else best guess (recorded as inferred) ---
        override = devices.get(ip, {})
        if override.get("type") and override["type"] not in VALID_TYPES:
            raise ValueError("device type override is not one of the allowed types")
        dtype = override.get("type") or guess_type(ip, hostname, ports)
        if override.get("type"):
            type_basis = "owner config"
        elif ip == GATEWAY:
            type_basis = "gateway (owner config)"
        else:
            type_basis = "inferred"
        # Two ratings per port:
        #   tool_risk = what the rules in classify() say,
        #   risk      = the analyst rating used in the report (owner decisions 2026-12-17):
        #     - owner-confirmed ports are Low, but only while the service still matches the pin,
        #     - plain-HTTP admin pages that are only inferred are Medium.
        known = override.get("known_ports", {})
        for port in ports:
            port["tool_risk"], port["rule"], port["why"] = classify(port, dtype)
            port["risk"] = port["tool_risk"]
            port["evidence"] = evidence(port, dtype, type_basis)
            entry = known.get(str(port["port"]))
            if entry is not None:
                status, name = known_match(entry, port)
                port["known_as"] = name
                if status == "match" and port["tool_risk"] == "High":
                    port["evidence"] += "; owner-confirmed, rating not lowered"
                    port["why"] += " Listed as owner-confirmed, but a High rating is never lowered by a pin."
                elif status == "match":
                    port["tool_rule"], port["rule"] = port["rule"], "known"
                    port["risk"], port["evidence"] = "Low", "owner-confirmed"
                    port["why"] = (f"Known service ({name}), confirmed by owner; service matches the "
                                   "pinned one, but TLS and login were not checked.")
                else:   # pin missing or different service: rate by the normal rules, say why
                    port["evidence"] = f"{port['evidence']}; owner-confirmed port, but {status}"
                    port["why"] = f"Listed as owner-confirmed, but {status}. " + port["why"]
                    port["pin_failed"] = status
            if port["rule"] == "http_admin" and port["tool_risk"] == "High" and \
                    ("inferred" in port["evidence"]) and port["risk"] == "High":
                port["risk"] = "Medium"
                port["why"] += " Analyst rating Medium: no login page was confirmed."
        worst = max((p["risk"] for p in ports), key=RISK_RANK.get, default="Low")
        hosts.append({
            "ip": ip, "hostname": hostname, "mac": mac, "vendor": clean(vendor),
            "device_name": clean(override.get("name", "")),
            "device_type": dtype, "type_basis": type_basis, "ports": ports, "risk": worst,
        })

    assign_labels(hosts)
    hosts.sort(key=lambda h: ipaddress.ip_address(h["ip"]))
    all_ports = [p for h in hosts for p in h["ports"]]
    return {
        "scan_file": xml_path.name,
        "scan_args": root.get("args", ""),
        "scan_start": root.get("startstr", ""),
        "nmap_version": root.get("version", ""),
        "skipped_out_of_scope": skipped,
        "summary": {
            "hosts_up": len(hosts),
            "open_ports": len(all_ports),
            **{r.lower(): sum(p["risk"] == r for p in all_ports) for r in RISK_RANK},
            "tool": {r.lower(): sum(p["tool_risk"] == r for p in all_ports) for r in RISK_RANK},
        },
        "hosts": hosts,
    }


# ---------------------------------------------------------------------------
# Markdown table: one row per open port (hosts with none get one row)
# ---------------------------------------------------------------------------
def svc_text(p: dict, public: bool = False) -> str:
    """Service/version string. The public view shows only the generic service name
    (e.g. 'http'): product, version and extrainfo can name a device model or a host."""
    if public:
        return clean(p["service"], 30) or "unknown"
    parts = [p["service"], p["product"], p["version"], p["extrainfo"]]
    return clean(" ".join(x for x in parts if x), 70) or "unknown"


def risk_text(p: dict) -> str:
    """Analyst rating, with the tool's rating next to it when they differ."""
    tool = p.get("tool_risk", p["risk"])
    return p["risk"] if tool == p["risk"] else f"{p['risk']} (tool: {tool})"


def findings_table(f: dict) -> str:
    """Private per-port table (findings-<date>.md), with how each rating was reached."""
    rows = ["| Host | Hostname/vendor | Open port | Service/version | Risk | Evidence | Why |",
            "|---|---|---|---|---|---|---|"]
    for h in f["hosts"]:
        who = " / ".join(x for x in [h["hostname"], h["vendor"]] if x) or "-"
        if not h["ports"]:
            rows.append(f"| {h['ip']} | {who} | none | - | Low | - | No open ports in top 1000. |")
        for p in h["ports"]:
            rows.append(f"| {h['ip']} | {who} | {p['port']}/{p['proto']} | "
                        f"{svc_text(p)} | {risk_text(p)} | {p['evidence']} | {p['why']} |")
    return "\n".join(rows) + "\n"


# ---------------------------------------------------------------------------
# Report rendering (private and public), built only from findings.json
# so every number in it traces back to the data (Check 4).
# ---------------------------------------------------------------------------
def top_risks(f: dict, n: int = 5) -> list:
    """Worst port findings first (High, then Medium); Low is never a 'top risk'.
    Sorted by analyst rating, then the tool's rating, then rule priority (RULE_RANK),
    then device order and port."""
    items = [(h, p) for h in f["hosts"] for p in h["ports"] if p["risk"] != "Low"]
    items.sort(key=lambda hp: (-RISK_RANK[hp[1]["risk"]],
                               -RISK_RANK[hp[1].get("tool_risk", hp[1]["risk"])],
                               -RULE_RANK.get(hp[1]["rule"], -1),
                               ipaddress.ip_address(hp[0]["ip"]), hp[1]["port"]))
    return items[:n]


def iot_on_main_lan(f: dict) -> list:
    """Hosts whose type belongs on the IoT network but which answered on the scanned main LAN."""
    return [h for h in f["hosts"] if h["device_type"] in IOT_TYPES]


# ---------------------------------------------------------------------------
# Before/after comparison: compares two device inventories (used for F-01).
# Unlike --diff, it also shows what disappeared.
# ---------------------------------------------------------------------------
CAMERA_PORTS = {554, 2020}                  # camera video ports named in F-01


def scan_date(f: dict) -> str:
    """Date of a findings file's raw scan, taken from the scan file name."""
    m = re.match(r"scan-(\d{4}-\d{2}-\d{2})", f.get("scan_file", ""))
    return m.group(1) if m else "unknown date"


def start_time(f: dict) -> datetime:
    """When the raw scan started, from nmap's recorded start string."""
    try:
        return datetime.strptime(" ".join(str(f.get("scan_start", "")).split()), "%a %b %d %H:%M:%S %Y")
    except ValueError:
        raise ValueError("findings have no readable scan start time") from None


def coverage(f: dict) -> tuple:
    """(targets, port count, connect scan?, version scan?) from the recorded command."""
    _, opts, targets, errors = verify_scope.parse_args(f.get("scan_args", ""))
    if errors or not targets:
        raise ValueError("findings have no readable scan command")
    return (tuple(targets), opts.get("--top-ports"), "-sT" in opts, "-sV" in opts)


def comparison_problems(before: dict, after: dict) -> list:
    """Reasons two inventories must not be compared (empty list = comparable)."""
    try:
        problems = []
        if before.get("skipped_out_of_scope") or after.get("skipped_out_of_scope"):
            problems.append("a scan reported hosts outside the scope")
        if coverage(before) != coverage(after):
            problems.append("the scans differ in scope or port coverage")
        if not start_time(before) < start_time(after):
            problems.append("the 'after' scan is not newer than the 'before' scan")
        return problems
    except ValueError as e:
        return [str(e)]


def check_inventory(f: dict, tag: str, base: Path) -> list:
    """Bind a findings file to its own raw scan and require that scan to pass Check 1
    (scope, port count, command profile for its date, completed). Returns problems."""
    name = f"scan-{tag}.xml"
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}(-\d{6}(-\d+)?)?", tag) or f.get("scan_file") != name:
        return [f"findings-{tag} does not belong to {name}"]
    problems = [f"{name}: {msg}" for ok, msg in verify_scope.check(Path(base) / "raw" / name) if not ok]
    if f.get("skipped_out_of_scope"):
        problems.append(f"{name}: hosts outside the scope were skipped")
    try:
        if start_time(f).strftime("%Y-%m-%d") != tag[:10]:
            problems.append(f"{name}: recorded start date does not match the file date")
    except ValueError as e:
        problems.append(f"{name}: {e}")
    return problems


def load_findings(path: Path) -> dict:
    """Read a findings file safely and require the fields the reports use."""
    try:
        f = json.loads(private_io.read_regular(path).decode("utf-8"))
    except (OSError, UnicodeDecodeError, private_io.PrivateIOError) as e:
        raise ValueError(f"cannot read findings: {e}") from None
    if not (isinstance(f, dict) and isinstance(f.get("hosts"), list)
            and isinstance(f.get("summary"), dict) and isinstance(f.get("scan_file"), str)):
        raise ValueError("not a findings file")
    return f


def load_evidence(path: Path):
    """Owner-supplied evidence that the camera is alive elsewhere. None if there is no file."""
    try:
        e = json.loads(private_io.read_regular(path, 64 * 1024, private=True).decode("utf-8"))
    except FileNotFoundError:
        return None
    except (UnicodeDecodeError, private_io.PrivateIOError) as err:
        raise ValueError(f"evidence file: {err}") from None
    if not (isinstance(e, dict) and e.get("source") == "owner"
            and re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(e.get("observed_on", "")))
            and isinstance(e.get("tcp_ports"), list) and all(type(n) is int for n in e["tcp_ports"])
            and type(e.get("recorder_receiving")) is bool and isinstance(e.get("recorder"), str)):
        raise ValueError("evidence file does not have the expected fields")
    return e


def evidence_ok(e, after: dict) -> bool:
    """Positive evidence: same day as the after-scan, both camera ports answered, recording."""
    return bool(e and e["observed_on"] == scan_date(after)
                and CAMERA_PORTS <= set(e["tcp_ports"]) and e["recorder_receiving"])


def camera_seen(after: dict) -> bool:
    """A camera-type device, a camera video port or an RTSP service is in the inventory."""
    return any(h["device_type"] == "Camera"
               or any(p["port"] in CAMERA_PORTS or p["service"] == "rtsp" for p in h["ports"])
               for h in after["hosts"])


def camera_gone(before: dict, after: dict) -> bool:
    """Absence only (not proof of a move): the baseline had a camera, nothing answers at its
    old address and no camera indicator is seen."""
    old_ips = {h["ip"] for h in before["hosts"] if h["device_type"] == "Camera"}
    return bool(old_ips) and not camera_seen(after) and not any(h["ip"] in old_ips for h in after["hosts"])


def f01_state(before, after: dict, proof=None):
    """'open', 'remediated', 'unverified', 'inconclusive', or None (F-01 does not apply)."""
    if before is None:
        return "open" if any(h["device_type"] == "Camera" for h in after["hosts"]) else None
    if not any(h["device_type"] == "Camera" for h in before["hosts"]):
        return "open" if any(h["device_type"] == "Camera" for h in after["hosts"]) else None
    if camera_seen(after):
        return "open"
    if not camera_gone(before, after):
        return "inconclusive"
    return "remediated" if evidence_ok(proof, after) else "unverified"


def before_after_lines(before: dict, after: dict, public: bool) -> list:
    """Markdown for 'Before and after'. Rows are ADDRESSES: the same address does not prove
    the same device, and device labels are numbered afresh in each scan."""
    old = {h["ip"]: h for h in before["hosts"]}
    new = {h["ip"]: h for h in after["hosts"]}
    ports = lambda h: (", ".join(str(p["port"]) for p in h["ports"]) or "none") if h else "-"
    who = lambda h: (h["label"] if public else (h["device_name"] or h["hostname"] or h["label"])) if h else "-"
    out = ["## Before and after\n",
           f"Baseline scan {scan_date(before)} compared with verification scan {scan_date(after)}.\n",
           "| Measure | Before | After |\n|---|---|---|"]
    for key, title in (("hosts_up", "Devices up"), ("open_ports", "Open ports"),
                       ("high", "High"), ("medium", "Medium"), ("low", "Low")):
        out.append(f"| {title} | {before['summary'][key]} | {after['summary'][key]} |")
    out.append("\n| Address | Seen before | Seen after | Change |\n|---|---|---|---|" if public else
               "\n| Address | Seen before | Ports before | Seen after | Ports after | Change |\n"
               "|---|---|---|---|---|---|")
    for n_row, ip in enumerate(sorted(set(old) | set(new), key=ipaddress.ip_address), 1):
        b, n = old.get(ip), new.get(ip)
        if b and n:
            change = ("same ports" if {p["port"] for p in b["ports"]} == {p["port"] for p in n["ports"]}
                      else "different ports")
            if b["device_type"] != n["device_type"]:
                change += ", different type"
        else:
            change = "nothing seen after" if b else "nothing seen before"
        if public:                                  # no port numbers in the public table
            out.append(f"| A{n_row} | {who(b)} | {who(n)} | {change} |")
        else:
            out.append(f"| {ip} | {who(b)} | {ports(b)} | {who(n)} | {ports(n)} | {change} |")
    out.append("\nRows compare addresses. The same address does not prove the same device.\n")
    return out


def render_report(f: dict, public: bool, date: str, before: dict = None, proof: dict = None) -> str:
    if before is not None and comparison_problems(before, f):
        raise ValueError("cannot compare: " + "; ".join(comparison_problems(before, f)))
    s = f["summary"]
    names = names_for(public)
    dev = (lambda h: h["label"]) if public else \
          (lambda h: f"{h['ip']} ({h['device_name'] or h['hostname'] or h['label']})")
    scope = "the home LAN (/24)" if public else str(SCOPE)
    iot = iot_on_main_lan(f)
    unidentified = [h for h in f["hosts"] if h["device_type"] == "Device"]
    known = [(h, p) for h in f["hosts"] for p in h["ports"] if p["rule"] == "known"]
    changed = [(h, p) for h in f["hosts"] for p in h["ports"]
               if p.get("pin_failed")]
    tool = s.get("tool", {})
    out = []

    # --- title ---
    out.append(f"# IoT Security Assessment: home network ({date})"
               + (" (public version)" if public else "") + "\n")

    # --- key finding first: IoT devices on the main LAN (segmentation not finished) ---
    state = f01_state(before, f, proof)
    titles = {"remediated": "the camera is off the main LAN",
              "unverified": "camera not present on subnet (cause unverified)",
              "inconclusive": "camera status is inconclusive"}
    if iot or state == "open":
        title = "IoT segmentation is not finished"
    else:
        title = titles.get(state, "no IoT-type device found on the main LAN")
    out.append(f"## Key finding: {title}\n")
    if iot:
        out.append(f"The owner states IoT devices have a separate network, but this scan of the main LAN "
                   f"found **{len(iot)}** IoT-type device(s) on it:\n")
        for h in iot:
            ports = ", ".join(str(p["port"]) for p in h["ports"]) or "none"
            out.append(f"- **{dev(h)}** ({h['device_type']}), open ports: {ports}.")
        out.append("\n**Fix:** move these devices to the IoT network, then block IoT-to-main-LAN traffic "
                   "(especially to router admin ports and server file shares). Re-scan the main LAN "
                   "afterwards to confirm they are gone from it.")
    else:
        out.append("No IoT-type devices were found on the scanned main LAN.")
    if state == "open" and before is None:          # owner's plan, not scan data
        out.append("\n**F-01 (camera on the main LAN): OPEN.** Remediation planned by the owner, "
                   "not yet verified: move the camera to the IoT network, allow one rule from the "
                   "server to the camera on TCP 554 and 2020, then run a verification scan and "
                   "compare it with this one (--diff).")
    elif state == "open":
        out.append("\n**F-01 (camera on the main LAN): OPEN.** A camera or a camera video port is "
                   "still seen on the scanned main LAN.")
    elif state is not None:                         # the baseline had a camera that is not seen now
        cams = [h for h in before["hosts"] if h["device_type"] == "Camera"]
        was = ", ".join(dev(h) + (" (type inferred)" if h.get("type_basis") == "inferred" else "")
                        for h in cams)
        if state == "inconclusive":
            out.append(f"\n**F-01 (camera on the main LAN): INCONCLUSIVE.** {was} was on the main LAN on "
                       f"{scan_date(before)}. No camera port is seen now, but another device answers at "
                       "its former address.")
        elif state == "unverified":
            out.append(f"\n**F-01 (camera on the main LAN): not present on subnet (cause unverified).** {was} "
                       f"was on the main LAN on {scan_date(before)} and was not seen on {scan_date(f)}. It "
                       "could be off or unreachable; there is no evidence that it is alive elsewhere.")
        else:
            recorder = "the video recorder" if public else clean(proof["recorder"], 30)
            out.append(f"\n**F-01 (camera on the main LAN): REMEDIATED.** Scan result: {was} was on the "
                       f"main LAN on {scan_date(before)} and was not seen on {scan_date(f)}.")
            out.append(f"\nOwner-supplied evidence that it is alive elsewhere (not tested by this scan): on "
                       f"{proof['observed_on']}, the server's connection test to the camera's IoT network "
                       f"address succeeded on TCP 554 and 2020, and {recorder} was recording from it.")
            out.append("\nAlso stated by the owner, not tested: the camera is reachable only from the "
                       "server on TCP 554 and 2020.")
    if unidentified:
        out.append("\nNot identified (check whether they belong on the IoT network): "
                   + ", ".join(dev(h) for h in unidentified) + ".")
    out.append("\nThis is a host-level finding; it is not counted in the per-port totals below.\n")

    # --- summary ---
    out.append("## Summary\n")
    out.append(f"Discovery-only TCP scan of {scope}, top 1000 ports, no login attempts. "
               f"**{s['hosts_up']}** devices up, **{s['open_ports']}** open ports: "
               f"**{s['high']} High**, **{s['medium']} Medium**, **{s['low']} Low** "
               f"(analyst ratings, per port; {len(known)} of the Low ratings "
               f"{'is an' if len(known) == 1 else 'are'} owner-confirmed service{'' if len(known) == 1 else 's'}).")
    if tool and any(tool[k] != s[k] for k in ("high", "medium", "low")):
        out.append(f"The tool's own rules rated them {tool['high']} High / {tool['medium']} Medium / "
                   f"{tool['low']} Low. Where the ratings differ, the report shows the analyst rating "
                   "first and the tool's in brackets (inferred findings and owner-confirmed services).\n")
    else:
        out.append("")

    # --- before/after comparison, only when a baseline was given ---
    if before is not None:
        out.extend(before_after_lines(before, f, public))

    # --- inventory (types marked when guessed) ---
    out.append("## Device inventory\n")
    out.append("| Device | Type | Open ports | Worst risk |\n|---|---|---|---|")
    for h in f["hosts"]:
        ports = ", ".join(str(p["port"]) for p in h["ports"]) or "none"
        dtype = h["device_type"] + (" (inferred)" if h.get("type_basis") == "inferred" else "")
        shown = str(len(h["ports"])) if public else ports      # public: the count only
        out.append(f"| {dev(h)} | {dtype} | {shown} | {h['risk']} |")

    # --- top 5 risks with fixes and how each rating was reached ---
    tops = top_risks(f)
    out.append(f"\n## Top {len(tops)} risks and fixes\n")
    if tops:
        out.append("| # | Device | Port / service | Risk | Evidence | Why | Fix |\n"
                   "|---|---|---|---|---|---|---|")
        for i, (h, p) in enumerate(tops, 1):
            out.append(f"| {i} | {dev(h)} | {p['port']} {svc_text(p, public)} | {risk_text(p)} | "
                       f"{p['evidence']} | {p['why']} | {fix_text(p['rule'], public)} |")
        out.append("\nEvidence: *probed* = nmap identified the service; *inferred* = rated from the "
                   "device's role, a banner keyword or the port number, not confirmed (no page was "
                   "opened, no login tried).")
    else:
        out.append("No High or Medium findings.")

    # --- owner-confirmed services (disclosed: their Low rating is the owner's word) ---
    out.append("\n## Owner-confirmed services\n")
    if known:
        for h in sorted({id(h): h for h, _ in known}.values(), key=lambda h: ipaddress.ip_address(h["ip"])):
            ps = [p for hh, p in known if hh is h]
            items = ", ".join(str(p["port"]) if public else f"{p['port']} ({p.get('known_as', '')})"
                              for p in ps)
            out.append(f"- {dev(h)}: port(s) {items} rated Low because the owner confirmed them as "
                       "expected services.")
        out.append("- Each is Low only while the scan sees the same service the owner pinned; the scan "
                   "did not check their TLS or login settings.")
    for h, p in changed:
        out.append(f"- {dev(h)}: port {p['port']} is listed as owner-confirmed, but "
                   f"{p['pin_failed']}; it is rated by the normal rules ({risk_text(p)})."
                   + (f" Expected: {p['pin_expected']}." if not public and p.get("pin_expected") else ""))
    if not known and not changed:
        out.append("None.")

    # --- owner-stated controls (not from scan data; labelled as such) ---
    out.append("\n## Already in place (stated by owner, not tested by this scan)\n")
    out.append(f"- {names['camera_line']}")
    if iot:
        out.append(f"- IoT devices have a separate network. This scan of {scope} found {len(iot)} "
                   "IoT-type device(s) on the main LAN, so segmentation is not finished (see Key finding).")
    else:
        out.append(f"- IoT devices have a separate network. This scan covered only {scope}.")
    out.append(f"- {names['vpn_line']}")

    # --- method limits ---
    out.append("\n## Limits\n")
    out.append("- TCP only: UDP services (e.g. SSDP on UDP 1900, mDNS) are not seen.")
    out.append("- Host discovery without root checks only TCP 80 and 443; devices that silently "
               "drop both may be missed, so the device count is a minimum.")
    out.append("- No root: no MAC addresses or vendors. Device types marked (inferred) are guessed "
               "from hostnames and services.")
    out.append("- 'Possible admin page over plain HTTP' is inferred from the device's router role or "
               "a banner keyword; no page was opened, so a login form is not confirmed.")
    out.append("- A High re-scan (Check 3) confirms only that the port answered again.")
    if before is not None:
        out.append("- 'Gone' means not seen from the main LAN. The IoT network and its firewall rules "
                   "were not scanned or tested.")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# Diff mode: new hosts and new open ports between two findings files
# ---------------------------------------------------------------------------
def diff(old: dict, new: dict) -> dict:
    old_hosts = {h["ip"]: {p["port"] for p in h["ports"]} for h in old["hosts"]}
    new_hosts, new_ports = [], []
    for h in new["hosts"]:
        if h["ip"] not in old_hosts:
            new_hosts.append(h["ip"])
            continue
        for p in h["ports"]:
            if p["port"] not in old_hosts[h["ip"]]:
                new_ports.append(f"{h['ip']}:{p['port']} ({p['service'] or 'unknown'}, {p['risk']})")
    return {"new_hosts": new_hosts, "new_ports": new_ports}


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------
def tag_from(path: Path, prefix: str) -> str:
    """'scan-2026-12-17.xml' -> '2026-12-17' (keeps any time suffix)."""
    return path.stem[len(prefix):] if path.stem.startswith(prefix) else path.stem


def main(argv=None) -> int:
    os.umask(0o077)  # anything this script creates is private
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("xml", nargs="?", help="nmap XML file to parse")
    ap.add_argument("--devices", default=None,
                    help="optional IP -> {type, name} overrides")
    ap.add_argument("--report", metavar="FINDINGS_JSON", help="write the two reports")
    ap.add_argument("--before", metavar="FINDINGS_JSON",
                    help="with --report: baseline for the 'Before and after' section")
    ap.add_argument("--diff", nargs=2, metavar=("OLD", "NEW"), help="compare two findings files")
    ap.add_argument("--outdir", default=str(BASE), help="project root for outputs (tests)")
    a = ap.parse_args(argv)
    outdir = Path(a.outdir)

    if a.diff:  # --- diff mode ---
        old, new = (json.loads(Path(p).read_text()) for p in a.diff)
        d = diff(old, new)
        print(f"New hosts ({len(d['new_hosts'])}):")
        for x in d["new_hosts"]:
            print(f"  {x}")
        print(f"New ports ({len(d['new_ports'])}):")
        for x in d["new_ports"]:
            print(f"  {x}")
        return 0

    # --- private site settings (scope, gateway, real names); stop if missing/bad ---
    try:
        use_site(site_config.load())
    except site_config.SiteError as e:
        print(f"site settings error: {e}", file=sys.stderr)
        return 2

    if a.report:  # --- report mode ---
        fpath = Path(a.report)
        date = tag_from(fpath, "findings-")
        try:
            f = load_findings(fpath)
            problems = check_inventory(f, date, BASE)
            before = None
            if a.before is not None:                 # supplied at all, even if empty or null
                before = load_findings(Path(a.before))
                problems += check_inventory(before, tag_from(Path(a.before), "findings-"), BASE)
                problems += comparison_problems(before, f)
            if problems:
                raise ValueError("; ".join(problems))
            proof = load_evidence(BASE / "config" / "f01-evidence.json")
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        for public in (False, True):
            name = f"IoT-Assessment-{date}{'-public' if public else ''}.md"
            write_private(outdir / "reports" / name, render_report(f, public, date, before, proof))
            print(f"Wrote reports/{name}")
        return 0

    if not a.xml:
        ap.error("give an XML file, --report or --diff")
    # --- parse mode ---
    try:
        devices = load_devices(Path(a.devices or BASE / "config" / "devices.json"),
                               explicit=a.devices is not None)
        xml_path = Path(a.xml)
        f = parse_xml(xml_path, devices)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    tag = tag_from(xml_path, "scan-")
    jpath = outdir / "findings" / f"findings-{tag}.json"
    write_private(jpath, json.dumps(f, indent=2) + "\n")
    write_private(jpath.with_suffix(".md"), findings_table(f))
    s = f["summary"]
    print(f"Wrote {jpath.relative_to(outdir)} and .md: {s['hosts_up']} hosts, "
          f"{s['open_ports']} open ports, {s['high']} High / {s['medium']} Medium / {s['low']} Low")
    if f["skipped_out_of_scope"]:
        print(f"WARNING: skipped out-of-scope hosts: {f['skipped_out_of_scope']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
