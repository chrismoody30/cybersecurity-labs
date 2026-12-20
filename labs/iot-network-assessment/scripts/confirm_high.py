#!/usr/bin/env python3
"""
confirm_high.py: Check 3. Re-scans each High finding on its own to confirm it.

For every port the tool or the analyst rated High in findings.json it runs, as the normal user:
    nmap -sT -sV --version-light -n --unprivileged -p <port> <ip> -oX raw/confirm-<date>-<ip>-<port>[-HHMMSS].xml
(the command approved 2026-12-17; unchanged here) and records one status per port:
    confirmed                  the port answered again on the same host over TCP, same service
    open: service changed      it answered, but nmap now sees a different service
    not reproduced             a valid, finished re-scan shows the port not open
    error: <reason>            the re-scan file failed Check 1 or could not be read
Results go to findings/confirm-<date>[-HHMMSS].json (mode 600, written atomically).

Safety:
  - every target is validated BEFORE the first nmap call: IP must be an IPv4 string inside the
    private scope (/etc/iot-assessment/site.json) and not its network/broadcast address; port must
    be a real integer 1-65535 (no bool/float); protocol must be tcp; duplicates are dropped.
    If anything is invalid, nothing is scanned.
  - arguments are passed as a list with no shell, so data cannot change the command.
  - each re-scan file is checked with Check 1 (verify_scope.check) before it is trusted.
  - output files get unique names, so earlier evidence is never overwritten.
"""

# --- Imports (standard library only) ---
import importlib.util
import ipaddress
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path


# --- Load helpers from the same folder ---
def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(f"{name}.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


NMAP = "/usr/bin/nmap"                              # fixed path, never searched in PATH
DROP_ENV = ("NMAPDIR", "NMAP_PRIVILEGED")           # could change scripts used or allow raw sockets

site_config = _load("site_config")
verify_scope = _load("verify_scope")
xml_util = _load("xml_util")
private_io = _load("private_io")

DATE_TAG = re.compile(r"^\d{4}-\d{2}-\d{2}(-\d{6}(-\d+)?)?$")


def select_targets(f: dict, scope) -> tuple:
    """Validate every High finding first. Returns (targets, errors); targets are
    (ip, port, rule, expected_service) tuples without duplicates."""
    targets, errors, seen = [], [], set()
    for h in f.get("hosts", []):
        for p in h.get("ports", []):
            if "High" not in (p.get("risk"), p.get("tool_risk")):   # analyst or tool High
                continue
            ip, port = h.get("ip"), p.get("port")
            if not isinstance(ip, str):
                errors.append(f"host IP is not a string: {ip!r}")
                continue
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                errors.append("host IP is not a valid address")
                continue
            if (addr.version != 4 or addr not in scope
                    or addr in (scope.network_address, scope.broadcast_address)):
                errors.append("host IP is outside the scope (or its network/broadcast address)")
                continue
            if type(port) is not int or not 1 <= port <= 65535:
                errors.append(f"port is not an integer 1-65535: {port!r}")
                continue
            if p.get("proto") != "tcp":
                errors.append(f"port {port} is not TCP")
                continue
            if (str(addr), port) in seen:
                continue
            seen.add((str(addr), port))
            targets.append((str(addr), port, p.get("rule", ""), (p.get("service") or "").lower()))
    return targets, errors


def judge(xml_path: Path, ip: str, port: int, expected_service: str) -> str:
    """Decide the status of one re-scan from its XML (after Check 1 on the file)."""
    checks = verify_scope.check(xml_path)
    failed = [msg for ok, msg in checks if not ok]
    if failed:
        return f"error: re-scan file failed Check 1 ({failed[0]})"
    try:
        root = xml_util.read_nmap_xml(xml_path)
    except xml_util.XmlError as e:
        return f"error: {e}"
    for host in root.findall("host"):
        addrs = [a.get("addr") for a in host.findall("address") if a.get("addrtype") == "ipv4"]
        if addrs != [ip]:
            continue
        for pt in host.findall("ports/port"):
            if pt.get("protocol") != "tcp" or pt.get("portid") != str(port):
                continue
            state = pt.find("state")
            if state is None or state.get("state") != "open":
                return "not reproduced"
            svc = pt.find("service")
            seen = (svc.get("name", "") if svc is not None else "").lower()
            if expected_service and seen != expected_service:
                return f"open: service changed ({xml_util_safe(seen)})"
            return "confirmed"
    return "not reproduced"


def xml_util_safe(text: str) -> str:
    """Short, plain version of device-supplied text for the status line."""
    return re.sub(r"[^a-z0-9.\-_/]", "", text.lower())[:20] or "unknown"


def main() -> int:
    os.umask(0o077)  # anything created here is private
    if len(sys.argv) != 2:
        print("usage: confirm_high.py findings/findings-<date>.json")
        return 1
    if os.geteuid() == 0:
        print("Refusing to run as root.")
        return 1
    if not os.access(NMAP, os.X_OK):
        print("nmap is not installed. See proposals/2026-12-17-install-nmap.sh")
        return 2
    try:
        scope = site_config.load()["scope"]          # fails closed if settings are missing/bad
    except site_config.SiteError as e:
        print(f"site settings error: {e}")
        return 1
    verify_scope.SCOPE, verify_scope.TARGET = scope, str(scope)

    fpath = Path(sys.argv[1])
    date = fpath.stem[len("findings-"):] if fpath.stem.startswith("findings-") else ""
    if not DATE_TAG.match(date):
        print("findings file must be named findings-<YYYY-MM-DD>[-HHMMSS].json")
        return 1
    base = fpath.resolve().parent.parent
    try:
        f = json.loads(fpath.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        print(f"cannot read findings: {e}")
        return 1

    # --- validate everything before any scan ---
    targets, errors = select_targets(f, scope)
    if errors:
        print("Not scanning: findings contain invalid targets:")
        for e in errors:
            print(f"  {e}")
        return 1

    results = []
    for ip, port, rule, expected in targets:
        # --- single-host, single-port re-scan (no shell); approved command, unchanged ---
        out = private_io.unique_path(base / "raw", f"confirm-{date}-{ip}-{port}", ".xml")
        subprocess.run([NMAP, "-sT", "-sV", "--version-light", "-n", "--unprivileged",
                        "-p", str(port), ip, "-oX", str(out)],
                       check=True, stdout=subprocess.DEVNULL,
                       env={k: v for k, v in os.environ.items() if k not in DROP_ENV})
        st = os.lstat(out)
        if not stat.S_ISREG(st.st_mode):
            status = "error: re-scan output is not a regular file"
        else:
            os.chmod(out, 0o600)
            status = judge(out, ip, port, expected)
        results.append({"ip": ip, "port": port, "rule": rule, "status": status,
                        "file": out.name})

    # --- save (atomic, 600, unique name) and print ---
    dest = private_io.unique_path(base / "findings", f"confirm-{date}", ".json")
    private_io.write_private(dest, json.dumps(results, indent=2) + "\n")
    for r in results:
        print(f"{r['ip']}:{r['port']}  {r['rule']}  {r['status']}")
    print(f"High findings checked: {len(results)}, confirmed: "
          f"{sum(r['status'] == 'confirmed' for r in results)}  -> {dest.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
