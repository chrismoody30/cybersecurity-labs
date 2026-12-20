#!/usr/bin/env python3
"""
test_analyze.py: Check 2. Tests analyze.py, leak_check.py, review_leak_check.py,
verify_scope.py and site_config.py against a small FAKE nmap XML.
No network access; nothing here is real scan data. The scope is a documentation
network and the router/VPN/camera names are invented ("Acme..."), so this file
holds no home-network address or owner brand.

Run:  python3 -m unittest -v tests/test_analyze.py   (from ~/iot-assessment)
"""

# --- Imports and loading the scripts by path (they are not a package) ---
import importlib.util
import ipaddress
import json
import os
import tempfile
import unittest
from types import SimpleNamespace
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"


def load(name):
    """Import scripts/<name>.py as a module."""
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


analyze = load("analyze")
leak_check = load("leak_check")
review_leak_check = load("review_leak_check")
verify_scope = load("verify_scope")
site_config = load("site_config")

# --- Fake site settings: TEST-NET-2 (RFC 5737, documentation only, never routed) ---
# The real scope, gateway and names live only in the root-owned /etc/iot-assessment/site.json.
NET = "198.51.100"
TEST_SCOPE = f"{NET}.0/24"
FAKE_NAMES = {"router": "AcmeRouter X1", "vpn": "AcmeVPN",
              "camera_line": "AcmeCam camera is blocked from the internet at the router.",
              "vpn_line": "Remote access is through AcmeVPN, with no open ports to the internet."}
analyze.use_site({"scope": ipaddress.ip_network(TEST_SCOPE), "gateway": f"{NET}.1",
                  "names": FAKE_NAMES})
verify_scope.TARGET = TEST_SCOPE
verify_scope.SCOPE = ipaddress.ip_network(TEST_SCOPE)


# Owner-confirmed port entry with the expected service pinned (matches the fake 8080 port).
PIN = {"name": "Example app", "service": "http", "tunnel": ""}


def write_private(path: Path, text: str) -> Path:
    """Write a mode-600 file (the loaders refuse anything more open)."""
    path.write_text(text)
    os.chmod(path, 0o600)
    return path

# --- Fake scan: one Telnet, one RTSP and one plain-HTTP device ---
# Hostnames are made up. The HTTP device's hostname carries a markdown
# injection attempt, to prove untrusted text is cleaned.
ARGS = (f"nmap -sT -sV --version-light -T3 --top-ports 1000 -n --unprivileged "
        f"-oX raw/scan-2026-01-01.xml {TEST_SCOPE}")
RUN_INFO = ('<scaninfo type="connect" protocol="tcp" numservices="1000" services="1-1000"/>')
RUN_END = '<runstats><finished time="0" exit="success"/><hosts up="3" down="1" total="4"/></runstats>'
CONFIRM_END = '<runstats><finished time="0" exit="success"/><hosts up="1" down="0" total="1"/></runstats>'
# Documentation-only addresses (RFC 5737) for "outside the scope" cases; the share gate
# allows documentation addresses only under tests/.
OUTSIDE = "203.0.113.5"
OTHER = "192.0.2.8"
PUBLIC_NET = ".".join(["8", "8", "8", "0"]) + "/24"     # a public network, built at runtime
FAKE_XML = f"""<?xml version="1.0"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="{ARGS}" startstr="Thu Jan  1 10:00:00 2026" version="7.98">
  {RUN_INFO}
  <host><status state="up"/><address addr="{NET}.20" addrtype="ipv4"/>
    <hostnames><hostname name="smart-plug.lan"/></hostnames>
    <ports><port protocol="tcp" portid="23"><state state="open"/>
      <service name="telnet" product="BusyBox telnetd" method="probed"/></port></ports></host>
  <host><status state="up"/><address addr="{NET}.30" addrtype="ipv4"/>
    <hostnames><hostname name="ipcam-c1.lan"/></hostnames>
    <ports><port protocol="tcp" portid="554"><state state="open"/>
      <service name="rtsp" product="Generic rtspd" method="probed"/></port></ports></host>
  <host><status state="up"/><address addr="{NET}.40" addrtype="ipv4"/>
    <hostnames><hostname name="living-tv|[click](http://x)"/></hostnames>
    <ports><port protocol="tcp" portid="8080"><state state="open"/>
      <service name="http" product="Mongoose httpd" method="probed"/></port></ports></host>
  <host><status state="down"/><address addr="{NET}.99" addrtype="ipv4"/></host>
  {RUN_END}
</nmaprun>
"""


class ParserTests(unittest.TestCase):
    """Parse the fake XML once into a temp project folder."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name)
        xml = cls.root / "raw" / "scan-2026-01-01.xml"
        xml.parent.mkdir()
        xml.write_text(FAKE_XML)
        cls.xml = xml
        cls.f = analyze.parse_xml(xml, {})
        cls.by_ip = {h["ip"]: h for h in cls.f["hosts"]}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    # --- the three required risk levels ---
    def test_telnet_is_high(self):
        self.assertEqual(self.by_ip[f"{NET}.20"]["ports"][0]["risk"], "High")

    def test_rtsp_is_medium(self):
        self.assertEqual(self.by_ip[f"{NET}.30"]["ports"][0]["risk"], "Medium")

    def test_plain_http_web_ui_is_medium(self):
        self.assertEqual(self.by_ip[f"{NET}.40"]["ports"][0]["risk"], "Medium")

    def test_plain_http_admin_login_is_high(self):
        port = {"port": 80, "service": "http", "product": "nginx",
                "extrainfo": "admin login", "tunnel": "", "method": "probed"}
        self.assertEqual(analyze.classify(port, "Device")[0], "High")

    def test_https_web_ui_is_low(self):
        port = {"port": 443, "service": "http", "product": "nginx",
                "extrainfo": "", "tunnel": "ssl", "method": "probed"}
        self.assertEqual(analyze.classify(port, "Camera")[0], "Low")

    # --- parsing details ---
    def test_down_host_ignored_and_counts(self):
        self.assertNotIn(f"{NET}.99", self.by_ip)
        self.assertEqual(self.f["summary"],
                         {"hosts_up": 3, "open_ports": 3, "high": 1, "medium": 2, "low": 0,
                          "tool": {"high": 1, "medium": 2, "low": 0}})

    def test_untrusted_hostname_cleaned(self):
        name = self.by_ip[f"{NET}.40"]["hostname"]
        for bad in "|[]":
            self.assertNotIn(bad, name)

    def test_entity_xml_refused(self):
        bad = self.root / "raw" / "scan-bad.xml"
        bad.write_text('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><nmaprun/>')
        with self.assertRaises(ValueError):
            analyze.parse_xml(bad, {})

    def test_out_of_scope_host_skipped(self):
        xml = self.root / "raw" / "scan-oos.xml"
        xml.write_text(FAKE_XML.replace(f"{NET}.20", OUTSIDE))
        f = analyze.parse_xml(xml, {})
        self.assertEqual(f["skipped_out_of_scope"], [OUTSIDE])

    # --- diff mode ---
    def test_diff_new_host_and_port(self):
        old = json.loads(json.dumps(self.f))
        old["hosts"] = [h for h in old["hosts"] if h["ip"] != f"{NET}.30"]
        old["hosts"][0]["ports"] = []          # .20 had no open ports before
        d = analyze.diff(old, self.f)
        self.assertEqual(d["new_hosts"], [f"{NET}.30"])
        self.assertEqual(len(d["new_ports"]), 1)
        self.assertTrue(d["new_ports"][0].startswith(f"{NET}.20:23"))

    # --- public report has no leaks (Check 5 logic) ---
    def test_public_report_has_zero_leaks(self):
        public = analyze.render_report(self.f, True, "2026-01-01")
        self.assertEqual(leak_check.scan(public, self.f), [])

    def test_owner_names_private_only(self):
        # Open question 2: real router/VPN/camera names in the private report, generic in public.
        private = analyze.render_report(self.f, False, "2026-01-01")
        public = analyze.render_report(self.f, True, "2026-01-01")
        for word in ("AcmeVPN", "AcmeCam"):
            self.assertIn(word, private)
            self.assertNotIn(word, public)
        self.assertIn("VPN overlay with no open ports", public)
        self.assertIn("consumer router", public)
        # the top-risk fix advice (Telnet here) uses the generic router wording in public
        self.assertIn("in the router firewall", public)
        self.assertIn("in the AcmeRouter X1 firewall", private)

    def test_public_report_has_no_product_names(self):
        # Open question 5: public view shows generic service names only.
        public = analyze.render_report(self.f, True, "2026-01-01")
        private = analyze.render_report(self.f, False, "2026-01-01")
        self.assertIn("BusyBox", private)
        for product in ("BusyBox", "Generic rtspd", "Mongoose"):
            self.assertNotIn(product, public)
        self.assertIn("| 23 telnet |", public)

    def test_known_port_from_devices_is_low(self):
        # Owner-confirmed + pinned service that matches: analyst Low, tool rating kept.
        devices = {f"{NET}.40": {"known_ports": {"8080": PIN}}}
        f = analyze.parse_xml(self.xml, devices)
        port = {h["ip"]: h for h in f["hosts"]}[f"{NET}.40"]["ports"][0]
        self.assertEqual((port["risk"], port["rule"], port["tool_risk"]), ("Low", "known", "Medium"))
        self.assertIn("Example app", port["why"])
        telnet = {h["ip"]: h for h in f["hosts"]}[f"{NET}.20"]["ports"][0]
        self.assertEqual(telnet["risk"], "High")

    def test_known_port_service_changed_or_unpinned_is_not_low(self):
        # A different service on an owner-confirmed port, or an entry with no pinned
        # service, falls back to the normal rules and says why (fail closed).
        for entry, reason in ((dict(PIN, service="ssh"), "the service changed"),
                              ("Example app", "no expected service is pinned")):
            f = analyze.parse_xml(self.xml, {f"{NET}.40": {"known_ports": {"8080": entry}}})
            port = {h["ip"]: h for h in f["hosts"]}[f"{NET}.40"]["ports"][0]
            self.assertEqual(port["risk"], "Medium", entry)
            self.assertNotEqual(port["rule"], "known")
            self.assertIn(reason, port["evidence"])
            public = analyze.render_report(f, True, "2026-01-01")
            self.assertIn("is listed as owner-confirmed, but", public)

    def test_inferred_admin_http_analyst_medium_tool_high(self):
        xml = FAKE_XML.replace('<service name="http" product="Mongoose httpd" method="probed"/>',
                               '<service name="http" product="Mongoose httpd" extrainfo="admin login" method="probed"/>')
        path = self.root / "raw" / "scan-admin.xml"
        path.write_text(xml)
        f = analyze.parse_xml(path, {})
        port = {h["ip"]: h for h in f["hosts"]}[f"{NET}.40"]["ports"][0]
        self.assertEqual((port["tool_risk"], port["risk"]), ("High", "Medium"))
        self.assertEqual(port["evidence"], "inferred: banner keyword")
        self.assertEqual(f["summary"]["tool"]["high"], 2)
        self.assertEqual(f["summary"]["high"], 1)
        public = analyze.render_report(f, True, "2026-01-01")
        self.assertIn("Medium (tool: High)", public)
        self.assertIn("The tool's own rules rated them 2 High", public)
        tops = analyze.top_risks(f)                 # tool-High Medium ranks above other Mediums
        self.assertEqual([p["port"] for _, p in tops[:2]], [23, 8080])

    def test_leak_check_catches_leaks(self):
        private = analyze.render_report(self.f, False, "2026-01-01")
        kinds = {k for _, k in leak_check.scan(private, self.f)}
        self.assertIn("IPv4", kinds)
        self.assertIn("name from findings", kinds)

    # --- scope checker (Check 1 logic) ---
    # --- private site settings (scope source for every script) ---
    def test_site_config_reads_one_fixed_path(self):
        import inspect
        self.assertEqual(str(site_config.SITE_FILE), "/etc/iot-assessment/site.json")
        self.assertEqual(list(inspect.signature(site_config.load).parameters), [])  # no path argument

    def test_site_config_file_rules(self):
        import stat as st
        mk = lambda mode, uid=0, kind=st.S_IFREG: SimpleNamespace(st_mode=kind | mode, st_uid=uid)
        for ok_mode in (0o640, 0o600, 0o400):                                  # accepted
            site_config.check_file_stat(mk(ok_mode))
        refusals = {
            "not owned by root": mk(0o640, uid=1001),
            "group-writable": mk(0o660),
            "others-writable": mk(0o642),
            "others-readable": mk(0o644),
            "symlink": mk(0o777, kind=st.S_IFLNK),
            "not a regular file": mk(0o640, kind=st.S_IFDIR),
        }
        for why, fake in refusals.items():
            with self.assertRaises(site_config.SiteError, msg=why):
                site_config.check_file_stat(fake)

    def test_site_config_folder_rules(self):
        import stat as st
        mk = lambda mode, uid=0, kind=st.S_IFDIR: SimpleNamespace(st_mode=kind | mode, st_uid=uid)
        for ok_mode in (0o750, 0o755, 0o700):                                  # accepted
            site_config.check_dir_stat(mk(ok_mode))
        refusals = {
            "not owned by root": mk(0o750, uid=1001),
            "group-writable": mk(0o770),
            "others-writable": mk(0o757),
            "symlink": mk(0o777, kind=st.S_IFLNK),
            "not a directory": mk(0o750, kind=st.S_IFREG),
        }
        for why, fake in refusals.items():
            with self.assertRaises(site_config.SiteError, msg=why):
                site_config.check_dir_stat(fake)

    def test_site_config_content_rules(self):
        lan = ipaddress.ip_network((0x0A000000, 24))       # RFC 1918, built from integers
        good = {"scope": str(lan), "gateway": str(lan[1]), "names": FAKE_NAMES}
        self.assertEqual(site_config.parse(good)["scope"], lan)
        for bad in (dict(good, scope=PUBLIC_NET),                          # public network
                    dict(good, scope=str(lan.supernet(new_prefix=16))),      # bigger than /24
                    dict(good, gateway=OTHER),                          # gateway outside scope
                    dict(good, names={"router": "x"}),                       # names missing
                    ["not", "an", "object"]):
            with self.assertRaises(site_config.SiteError, msg=str(bad)):
                site_config.parse(bad)

    def test_parse_refuses_without_scope(self):
        saved = analyze.SCOPE
        analyze.SCOPE = None
        try:
            with self.assertRaises(RuntimeError):
                analyze.parse_xml(self.xml, {})
        finally:
            analyze.SCOPE = saved

    def test_scope_pass(self):
        self.assertTrue(all(ok for ok, _ in verify_scope.check(self.xml)))

    def _scope_ok(self, xml_text: str, name: str = "scan-2026-01-01.xml", sub: str = "x") -> bool:
        """Write xml_text to <tmp>/<sub>/raw/<name> and run Check 1 on it."""
        d = self.root / sub / "raw"
        d.mkdir(parents=True, exist_ok=True)
        (d / name).write_text(xml_text)
        return all(ok for ok, _ in verify_scope.check(d / name))

    def test_scope_fail_wrong_target_flags_or_evidence(self):
        old_profile = ARGS.replace(" -n --unprivileged", "")     # command as run 2026-12-17
        dated = old_profile.replace("scan-2026-01-01", "scan-2026-12-17")
        self.assertTrue(self._scope_ok(FAKE_XML.replace(ARGS, dated), "scan-2026-12-17.xml", "old"))
        self.assertFalse(self._scope_ok(FAKE_XML.replace(ARGS, old_profile), sub="old-other-date"))
        bad = {
            "wider target": FAKE_XML.replace(ARGS, ARGS.replace(TEST_SCOPE, f"{NET.rsplit('.', 1)[0]}.0.0/16")),
            "SYN scan": FAKE_XML.replace(ARGS, ARGS.replace("-sT", "-sS")),
            "combined -sTC": FAKE_XML.replace(ARGS, ARGS.replace("-sT ", "-sTC ")),
            "extra target": FAKE_XML.replace(ARGS, ARGS + " " + OTHER),
            "extra option": FAKE_XML.replace(ARGS, ARGS.replace("-T3", "-T3 --script=vuln")),
            "missing option": FAKE_XML.replace(ARGS, ARGS.replace(" -n", "")),
            "fewer ports": FAKE_XML.replace(ARGS, ARGS.replace("1000", "100")),
            "-oX other file": FAKE_XML.replace(ARGS, ARGS.replace("scan-2026-01-01", "scan-other")),
            "not finished": FAKE_XML.replace(RUN_END, ""),
            "UDP scaninfo": FAKE_XML.replace('protocol="tcp" numservices', 'protocol="udp" numservices'),
            "IPv6 host": FAKE_XML.replace(f'addr="{NET}.30" addrtype="ipv4"',
                                          'addr="' + ":".join(["2001", "db8:", "30"]) + '" addrtype="ipv6"'),
            "MAC (root data)": FAKE_XML.replace(f'<address addr="{NET}.30" addrtype="ipv4"/>',
                                                f'<address addr="{NET}.30" addrtype="ipv4"/><address addr="x" addrtype="mac"/>'),
            "host out of scope": FAKE_XML.replace(f"{NET}.20", OUTSIDE),
            "truncated XML": FAKE_XML[:-20],
        }
        for i, (why, text) in enumerate(bad.items()):
            self.assertFalse(self._scope_ok(text, sub=f"bad{i}"), why)

    def test_scope_confirm_profiles(self):
        def confirm_xml(args, port="80", host=f"{NET}.20"):
            return (f'<?xml version="1.0"?><nmaprun scanner="nmap" args="{args}">'
                    f'<scaninfo type="connect" protocol="tcp" numservices="1" services="{port}"/>'
                    f'<host><status state="up"/><address addr="{host}" addrtype="ipv4"/></host>'
                    f'{CONFIRM_END}</nmaprun>')
        name = f"confirm-2026-01-01-{NET}.20-80.xml"
        new = f"nmap -sT -sV --version-light -n --unprivileged -p 80 {NET}.20 -oX raw/{name}"
        old = f"nmap -sT -sV -p 80 -oX raw/{name} {NET}.20"             # as recorded 2026-12-17
        self.assertTrue(self._scope_ok(confirm_xml(new), name, "c-new"))
        dated = name.replace("2026-01-01", "2026-12-17")
        self.assertTrue(self._scope_ok(confirm_xml(old.replace(name, dated)), dated, "c-old"))
        self.assertFalse(self._scope_ok(confirm_xml(old), name, "c-old-other-date"))
        for i, text in enumerate([
                confirm_xml(new.replace(f"{NET}.20", OTHER)),            # target out of scope
                confirm_xml(new.replace("-p 80", "-p 80,443")),              # more than one port
                confirm_xml(new, port="443"),                                # scaninfo port differs
                confirm_xml(new, host=f"{NET}.21"),                          # other host reported
                confirm_xml(new + f" {NET}.21")]):                           # second target
            self.assertFalse(self._scope_ok(text, name, f"c-bad{i}"), i)


    # --- review fixes: key finding, evidence, owner-confirmed disclosure, tie-break ---
    def test_report_leads_with_iot_on_main_lan(self):
        for public in (True, False):
            r = analyze.render_report(self.f, public, "2026-01-01")
            first_section = r.split("\n## ")[1]
            self.assertTrue(first_section.startswith("Key finding: IoT segmentation is not finished"))
            self.assertIn("Camera", first_section)
            self.assertIn("segmentation is not finished (see Key finding)", r)

    def test_inferred_findings_are_marked(self):
        port = {"port": 80, "proto": "tcp", "service": "http", "product": "nginx",
                "extrainfo": "admin login", "tunnel": "", "method": "probed", "devicetype": ""}
        port["risk"], port["rule"], port["why"] = analyze.classify(port, "Device")
        self.assertEqual(analyze.evidence(port, "Device", "inferred"), "inferred: banner keyword")
        router = dict(port, extrainfo="")
        router["risk"], router["rule"], router["why"] = analyze.classify(router, "Router")
        self.assertEqual(analyze.evidence(router, "Router", "gateway (owner config)"),
                         "inferred: router role")
        table_only = {"port": 5000, "proto": "tcp", "service": "upnp", "product": "",
                      "extrainfo": "", "tunnel": "", "method": "table", "devicetype": ""}
        table_only["risk"], table_only["rule"], table_only["why"] = analyze.classify(table_only, "Device")
        self.assertEqual(analyze.evidence(table_only, "Device", "inferred"), "inferred: port number")
        public = analyze.render_report(self.f, True, "2026-01-01")
        self.assertIn("| Evidence |", public)
        self.assertIn("(inferred)", public)          # guessed device types are marked

    def test_owner_confirmed_ports_disclosed(self):
        devices = {f"{NET}.40": {"known_ports": {"8080": PIN}}}
        f = analyze.parse_xml(self.xml, devices)
        public = analyze.render_report(f, True, "2026-01-01")
        private = analyze.render_report(f, False, "2026-01-01")
        self.assertIn("## Owner-confirmed services", public)
        self.assertIn("port(s) 8080 rated Low because the owner confirmed", public)
        self.assertNotIn("Example app", public)      # app names stay private
        self.assertIn("8080 (Example app)", private)
        self.assertIn("1 of the Low ratings is an owner-confirmed service", public)
        two = json.loads(json.dumps(f))
        two["hosts"][0]["ports"][0]["rule"] = "known"
        self.assertIn("2 of the Low ratings are owner-confirmed services",
                      analyze.render_report(two, True, "2026-01-01"))

    def test_top_risks_tie_break_by_rule_not_ip(self):
        # Two Medium findings: router SSH (lower IP) and camera RTSP. RTSP must rank first.
        f = json.loads(json.dumps(self.f))
        f["hosts"][0]["ports"] = [{"port": 22, "proto": "tcp", "service": "ssh", "risk": "Medium",
                                   "rule": "ssh_iot", "why": "", "evidence": "probed"}]
        tops = analyze.top_risks(f, n=1)
        self.assertEqual(tops[0][1]["rule"], "rtsp")

    # --- leak checks: private terms, IPv6, dotted MAC, every shared file, fail closed ---
    def test_leak_check_private_terms_ipv6_dotted_mac(self):
        # synthetic fixtures, built at runtime so the share gate never sees an address literal
        v6 = ":".join(["fe80:", "1ff", "fe23", "4567", "890a"])
        mac = ".".join(["aabb", "ccdd", "eeff"])
        text = f"uses AcmeVPN\n{v6}\n{mac}\nclean line"
        kinds = {k for _, k in leak_check.scan_text(text, private_terms=["acmevpn"])}
        self.assertEqual(kinds, {"private term #1", "IPv6", "MAC"})
        self.assertEqual(leak_check.scan_text("19:03:00 and x[1:2]", ipv4=False), [])

    def test_review_leak_check_scans_everything_and_fails_closed(self):
        share = self.root / "share"
        (share / "reviews").mkdir(parents=True)
        (share / "README.md").write_text("clean\n")
        terms = write_private(self.root / "terms.txt", "AcmeCanary\n")
        load = review_leak_check.leak_check.load_private_terms
        self.assertEqual(review_leak_check.check_folder(share, load(terms))[0], [])
        # a canary only inside reviews/ must fail
        (share / "reviews" / "r.md").write_text("saw acmecanary here\n")
        probs = review_leak_check.check_folder(share, load(terms))[0]
        self.assertTrue(any("reviews/r.md:1: private term" in p for p in probs), probs)
        (share / "reviews" / "r.md").write_text("ok\n")
        # home-network address in any form, symlink, forbidden path, binary
        (share / "a.md").write_text("subnet " + "192" + ".168.4.0/24\n")
        (share / "link.md").symlink_to(share / "README.md")
        (share / "findings").mkdir()
        (share / "b.bin").write_bytes(b"\x00\x01")
        probs = " | ".join(review_leak_check.check_folder(share, load(terms))[0])
        for want in ("home-network address", "SYMLINK", "FORBIDDEN findings", "BINARY"):
            self.assertIn(want, probs)
        # missing or group-readable terms file: fail closed
        with self.assertRaises(review_leak_check.leak_check.LeakCheckError):
            load(self.root / "missing.txt")
        os.chmod(terms, 0o644)
        with self.assertRaises(review_leak_check.leak_check.LeakCheckError):
            load(terms)


# --- Before/after and F-01: internally consistent runs built as real raw scans ---
verify_report = load("verify_report")
CAM, SRV = f"{NET}.30", f"{NET}.50"
OLD, NEW = "2026-01-01", "2026-01-02"
PROOF = {"source": "owner", "observed_on": NEW, "tcp_ports": [554, 2020],
         "recorder_receiving": True, "recorder": "AcmeRecorder"}


def host(ip, *ports):
    """One up host; ports are (number, service) pairs."""
    inner = "".join(f'<port protocol="tcp" portid="{n}"><state state="open"/>'
                    f'<service name="{s}" method="probed"/></port>' for n, s in ports)
    return (f'<host><status state="up"/><address addr="{ip}" addrtype="ipv4"/>'
            f'<ports>{inner}</ports></host>')


CAM_HOST = host(CAM, (443, "https"), (554, "rtsp"))
SERVER = host(SRV, (22, "ssh"))


class ComparisonTests(unittest.TestCase):
    """Each test gets its own temporary project folder."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        for d in ("raw", "findings", "reports", "config"):
            (self.root / d).mkdir(mode=0o700)

    def scan(self, tag, hosts, day=None, ports="1000"):
        day = day or {OLD: "Thu Jan  1", NEW: "Fri Jan  2"}[tag]
        args = ARGS.replace("2026-01-01", tag).replace("--top-ports 1000", f"--top-ports {ports}")
        xml = (f'<?xml version="1.0"?><nmaprun scanner="nmap" args="{args}" startstr="{day} 10:00:00 2026">'
               f'{RUN_INFO.replace("1000", ports, 1)}{"".join(hosts)}{RUN_END}</nmaprun>')
        path = self.root / "raw" / f"scan-{tag}.xml"
        path.write_text(xml)
        return json.loads(json.dumps(analyze.parse_xml(path, {})))

    def pair(self, after_hosts):
        return self.scan(OLD, [CAM_HOST, SERVER]), self.scan(NEW, after_hosts)

    def test_remediated_needs_absence_and_evidence(self):
        before, after = self.pair([SERVER])
        for public in (False, True):
            self.assertIn("REMEDIATED", analyze.render_report(after, public, NEW, before, PROOF))
        self.assertNotIn("AcmeRecorder", analyze.render_report(after, True, NEW, before, PROOF))
        for proof in (None, dict(PROOF, observed_on=OLD), dict(PROOF, tcp_ports=[554]),
                      dict(PROOF, recorder_receiving=False)):
            report = analyze.render_report(after, True, NEW, before, proof)
            self.assertIn("not present on subnet (cause unverified)", report)
            self.assertNotIn("REMEDIATED", report)
        self.assertIn("| Open ports | 3 | 1 |", report)

    def test_each_camera_indicator_alone_blocks_remediation(self):
        other = f"{NET}.77"
        for hosts, state in (([SERVER, CAM_HOST], "open"), ([SERVER, host(other, (554, "x"))], "open"),
                             ([SERVER, host(other, (2020, "x"))], "open"),
                             ([SERVER, host(other, (8554, "rtsp"))], "open"),
                             ([SERVER, host(CAM, (80, "http"))], "inconclusive")):
            before, after = self.pair(hosts)
            self.assertEqual(analyze.f01_state(before, after, PROOF), state, hosts)
            self.assertNotIn("REMEDIATED", analyze.render_report(after, True, NEW, before, PROOF))
        before, after = self.pair([SERVER, host(other, (80, "http"))])
        after["hosts"][-1]["device_type"] = "Camera"
        self.assertEqual(analyze.f01_state(before, after, PROOF), "open")

    def test_reversed_stale_and_unequal_pairs_refused(self):
        before, after = self.pair([SERVER])
        same_time = dict(after, scan_start=before["scan_start"])
        narrow = dict(after, scan_args=after["scan_args"].replace("1000", "100"))
        skipped = dict(after, skipped_out_of_scope=[OUTSIDE])
        for old, new in ((after, before), (before, before), (before, same_time),
                         (before, narrow), (before, skipped)):
            with self.assertRaises(ValueError):
                analyze.render_report(new, True, NEW, old)

    def write_reports(self, before, after):
        for tag, f in ((OLD, before), (NEW, after)):
            write_private(self.root / "findings" / f"findings-{tag}.json", json.dumps(f))
        for public in (False, True):
            name = f"IoT-Assessment-{NEW}{'-public' if public else ''}.md"
            write_private(self.root / "reports" / name,
                          analyze.render_report(after, public, NEW, before))

    def run_check4(self, old=OLD, new=NEW):
        f = self.root / "findings"
        try:
            res = verify_report.check(f / f"findings-{new}.json", devices={}, base=self.root,
                                      before_path=f / f"findings-{old}.json")
        except (ValueError, OSError) as e:
            res = [(False, str(e))]
        return all(ok for ok, _ in res), " ".join(m for _, m in res)

    def test_check4_binding_order_and_exact_bytes(self):
        verify_report.analyze.use_site({"scope": ipaddress.ip_network(TEST_SCOPE),
                                        "gateway": f"{NET}.1", "names": FAKE_NAMES})
        before, after = self.pair([SERVER])
        self.write_reports(before, after)
        ok, msg = self.run_check4()
        self.assertTrue(ok, msg)
        self.assertFalse(self.run_check4(old=NEW, new=OLD)[0])
        self.assertFalse(self.run_check4(old=NEW)[0])
        report = self.root / "reports" / f"IoT-Assessment-{NEW}.md"
        good = report.read_bytes()
        report.write_bytes(good.replace(b"\n", b"\r\n"))
        self.assertFalse(self.run_check4()[0])
        report.write_bytes(good + b"SECRET-LINE\n")
        ok, msg = self.run_check4()
        self.assertFalse(ok)
        self.assertNotIn("SECRET-LINE", msg)
        report.write_bytes(good)
        old_path = self.root / "findings" / f"findings-{OLD}.json"
        for bad in ("null", json.dumps(after)):          # null baseline, stale copy under old name
            write_private(old_path, bad)
            self.assertFalse(self.run_check4()[0])
        old_path.unlink()
        old_path.symlink_to(self.root / "findings" / f"findings-{NEW}.json")
        self.assertFalse(self.run_check4()[0])

    def test_check4_rejects_unapproved_coverage(self):
        f = self.scan(NEW, [SERVER], ports="100")
        self.assertTrue(analyze.check_inventory(f, NEW, self.root))

    def test_review_rating_and_input_fixes(self):
        f = self.scan(NEW, [host(SRV, (23, "telnet"), (5000, "http"))])
        by_port = {p["port"]: p for p in f["hosts"][0]["ports"]}
        self.assertEqual(by_port[5000]["evidence"], "inferred: port number")
        pins = {SRV: {"known_ports": {"23": {"name": "x", "service": "telnet", "tunnel": ""},
                                      "5000": {"name": "y", "service": "secretsvc", "tunnel": ""}}}}
        g = analyze.parse_xml(self.root / "raw" / f"scan-{NEW}.xml", pins)
        self.assertEqual(g["hosts"][0]["ports"][0]["risk"], "High")
        self.assertNotIn("secretsvc", analyze.render_report(g, True, NEW))
        self.assertIn("secretsvc", analyze.render_report(g, False, NEW))
        self.assertNotIn("www.", analyze.clean("see www.example.test now"))
        fifo = self.root / "config" / "devices.json"
        os.mkfifo(fifo, 0o600)
        with self.assertRaises(ValueError):
            analyze.load_devices(fifo, explicit=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
