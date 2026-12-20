# VERIFY.md: checks and results

A step is only "done" when its check shows PASS here. This file is shared with reviewers, so it
holds no addresses, hostnames, brand or model names, or personal names: the home subnet is written
`<home-subnet>` and the project path `<project>`. Redacted command output is marked **[redacted]**.

## Current status (final, code frozen after the second change review)

| Check | Status (2026-12-19 data, baseline 2026-12-17) |
|---|---|
| 1 Scope (strict) | **PASS** on all 14 raw files (2 scans, 12 single-port re-scans) |
| 2 Parser | **PASS** 37/37 |
| 3 High re-scan | **PASS**: 4/4 answered again (rerun after the fixes; reachability only) |
| 4 Report regeneration | **PASS** for both dates; now also enforces scope, coverage, command profile and scan order |
| 5 Public leak check | **PASS**: 0 hits for both dates |

Totals: 4 hosts up, 16 open ports. **Analyst ratings 0 High / 8 Medium / 8 Low** (tool rules:
4 High / 4 Medium / 8 Low). Baseline (2026-12-17): 4 hosts, 19 ports, 0 / 13 / 6.

**F-01 (camera on the main LAN): REMEDIATED**, on two things together:
- **Scan:** the camera is not present on the scanned subnet.
- **Owner-supplied evidence, not tested by any scan:** on 2026-12-19 the server's connection test to
  the camera's IoT network address succeeded on TCP 554 and 2020, and the video recorder was
  recording from it. It is held in a private mode-600 file. Without it the report says
  "not present on subnet (cause unverified)". Check 4 cannot test whether the statement is true.

The owner-set device types (a phone and a switch) changed device labels only. Raw scans are unchanged.

### Fixes from the second change review (15 findings)

All 3 High applied. Medium/Low applied, except these parts, which were **skipped**:
- **Pins:** a High rating is now never lowered by a pin, but device and application identity are not
  established independently (a non-root scan has no hardware address).
- **Device text:** bare web names are broken up; fields are not rendered as inline code.
- **File reads:** the findings, reports, devices and evidence files read by the analyzer and Check 4
  refuse symlinked files and parent folders, not every ancestor folder. Checks 3 and 5 still use
  plain reads of those files.
- **Devices file mode:** group/other access is refused; an exact 0600 is not required.

Judgement call: the 2026-12-17 and 2026-12-19 command profiles differ (`-n --unprivileged` was added)
but count as the same coverage: same scope, 1000 ports, TCP connect and version detection.

Applied in the last code change (owner approved):
- **2.2:** the 2026-12-17 command profiles are accepted only for files dated 2026-12-17.
- **5.1 / 2.1:** nmap runs as `/usr/bin/nmap` with `NMAPDIR` and `NMAP_PRIVILEGED` removed. `-sV` is
  kept; the scope allows nmap's version-category scripts only, and Check 1 rejects any other script output.
- **4.1:** scope and gateway must be strings, the scope RFC 1918, the gateway a usable address in it.
- **4.2:** the site settings file must be mode 0640, 0600, 0440 or 0400.
- The reports state F-01 and its planned remediation. Some tests were updated for the new rules.
- Fix needed for a check to pass: the share gate flagged the documentation ranges written in its own
  source. They are now built from integers; the rule is unchanged.

Open items:
- **8.4:** extra regression tests (including for the rules above) are deferred.
- **8.3:** risk-rule refinements were skipped.
- **`--diff` lists only new hosts and new ports.** It does not report ones that disappeared; use the
  "Before and after" section (`--report --before`) for that.

## Round 3 (code review, 2026-12-17 ~21:30)

Applied: 1.1-1.6 (leak checks: IPv6 forms, all non-documentation IPv4, digit-aware edges, path names,
empty folder, case-insensitive forbidden paths, wrapped terms, product words, safe terms loading);
2.1 (single scaninfo/finished, scanner, no OS/traceroute output, TCP-only ports, host total) and 2.3
(bounded strict XML reader `xml_util.py`, -oX bound by resolved path, re-scan name matches target/port);
3.1-3.3 (Check 4: hosts in scope, no trust in scan_args, labels/buckets/worst risk recomputed, findings
must equal a fresh parse of the raw scan); 4.1 names check only; 4.2 dir_fd open and full read only;
5.2, 5.3 (re-scan validates all targets first, binds result to host/TCP/port/finished run, bad XML =
error); 6.1 (`private_io.py` atomic 600 writes in verified 700 folders, unique names; scan.sh refuses a
symlinked raw/ and never reuses names; nmap command unchanged); 6.2, 7.1, 7.2, 8.1, 8.2; test literals
moved to documentation addresses. Result: Checks 1, 2 (31/31), 4, 5 PASS. Totals now analyst 0 High /
13 Medium / 6 Low (tool 4/9/6): one port pin was only a port-table guess, so 7.1 rates it by the
normal rules again. Not applied (owner said skip): 8.3 risk-rule refinements. Not done yet: the new
regression tests from 8.4 (usage limit).

## Status before the 20:3x update (2026-12-17, after review fixes)

| Check | What it proves | Status |
|---|---|---|
| Scan | real discovery scan of `<home-subnet>` | **Done** 19:03: 256 addresses, 4 hosts up, 70.7 s. `raw/` 700, XML 600 |
| 1 Scope | the recorded nmap args target exactly the private scope; no root-only flags; all hosts in scope | **PASS** (rerun after the scope moved to private config) |
| 2 Parser | rules, rendering and leak checks on a fake XML (TEST-NET-2, invented names) | **PASS**: 25/25 |
| 3 High re-scan | each High port answered again on a single-port re-scan | **PASS**: 4/4 answered. Proves reachability only, not a login page |
| 4 Report regeneration | each report is an exact regeneration of findings.json; summary counts match a per-port recount | **PASS** (exact equality since the review fix) |
| 5 Public leak check | public report: no IPv4/IPv6/MAC, no private term, no name/product from findings | **PASS**: 0 hits |
| 6 After reviews | rerun 2, 4, 5 after reviewer fixes | **PASS** (outputs below) |
| Share gate | every file in the shared folder, reviews included (`review_leak_check.py`) | **PASS** before and after the copy |

Totals: 4 hosts up, 19 open ports, **4 High / 8 Medium / 7 Low**, plus one host-level key finding
(an IoT-type device on the main LAN). 2 of the Low ratings are owner-confirmed services.

What Check 4 does **not** prove: that the risk rules or the renderer are right, or that findings.json
matches the raw scan. A renderer mistake would appear in both copies. Owner statements ("Already in
place", owner-confirmed services) are labelled as such in the report and are not scan evidence.

## Outputs from review round 1 (2026-12-17, superseded)

### Check 1 [redacted: subnet and path]
```
$ python3 -I scripts/verify_scope.py raw/scan-2026-12-17.xml
PASS: args line: nmap -sT -sV --version-light -T3 --top-ports 1000 -oX <project>/raw/scan-2026-12-17.xml <home-subnet>
PASS: targets = ['<home-subnet>'] (expected ['<home-subnet>'])
PASS: sudo-only/extra flags found: none
PASS: TCP connect scan (-sT) present
PASS: hosts outside <home-subnet>: none
CHECK 1 RESULT: PASS
```

### Check 3 [redacted: addresses replaced by report labels]
```
$ python3 -I scripts/confirm_high.py findings/findings-2026-12-17.json
Router-1:80    http_admin  confirmed
Router-1:3000  http_admin  confirmed
Router-1:8080  http_admin  confirmed
Device-1:80    http_admin  confirmed
High findings checked: 4, confirmed: 4
```
"confirmed" here means only that the port answered again. All four High ratings are inferred
(router role or banner keyword); no page was opened. The report says so in its Evidence column.

### Checks 2, 4, 5 (Check 6 run after review fixes)
```
$ scripts/run_checks.sh 2026-12-17
=== Check 2: parser tests ===
Ran 25 tests ... OK
=== Check 4: report accuracy ===
PASS: IoT-Assessment-2026-12-17.md is an exact regeneration of findings.json
PASS: IoT-Assessment-2026-12-17-public.md is an exact regeneration of findings.json
PASS: IPs in report not in findings: none
PASS: summary counts {'hosts_up': 4, 'open_ports': 19, 'high': 4, 'medium': 8, 'low': 7} recomputed from ports
CHECK 4 RESULT: PASS
=== Check 5: leak check ===
Checked <project>/reports/IoT-Assessment-2026-12-17-public.md for IPv4, IPv6, MAC, 27 private terms and 26 names from findings
Leaks found: 0
CHECK 5 RESULT: PASS
=== 3/3 checks passed ===
```
Tamper test for the Check 4 fix: a line `++ planted claim` appended to a scratch copy of the public
report now gives `CHECK 4 RESULT: FAIL` (the old filtered diff would have passed it).

## Review fixes applied (three reviews from two reviewers; 2026-12-17)

Owner priorities, in order:
1. **Leaks outside the public report.** Scope, gateway and the real router/VPN/camera wording moved
   from shared code to private site settings (now `/etc/iot-assessment/site.json`, validated by `scripts/site_config.py`,
   fails closed). `scan.sh`, `verify_scope.py`, `confirm_high.py` and `analyze.py` load the scope
   from it; the router is now the owner-set gateway, not "first address". Brand keywords removed from
   `analyze.py`; brand terms removed from `leak_check.py` (now read from the private terms file).
   Tests use TEST-NET-2 and invented "Acme" names. This file and the other docs were rewritten
   without identifiers.
   New `scripts/review_leak_check.py`: scans every shared file **including reviews/**; fails on any
   `192.168.x`, IPv6, MAC (incl. dotted form), private terms (owner name, brands, models, subnet,
   gateway, hostnames), forbidden paths, symlinks, binary/non-UTF-8 or unreadable files; a missing
   or non-600 terms file is a FAIL. Output shows path:line + kind only, never the matched text.
   `leak_check.py` (Check 5) gained IPv6, dotted MAC, vendor/product/extrainfo and owner-confirmed
   service names, and the same fail-closed terms loading.
2. **Report leads with segmentation.** New first section "Key finding: IoT segmentation is not
   finished", generated from findings.json (IoT-type devices found on the main LAN), with the fix.
   The "Already in place" line now says segmentation is not finished. Top-risk ties are broken by
   rule priority instead of IP order, so the camera's RTSP stream is no longer pushed out by router SSH.
3. **Inferred and owner-confirmed findings disclosed.** Every port records its evidence (`probed`,
   `inferred: router role`, `inferred: banner keyword`, `inferred: port number`, `probed; device
   role inferred`, `unidentified`, `owner-confirmed`), shown in the report's Evidence column.
   Guessed device types show "(inferred)". The plain-HTTP wording is now "Possible admin page".
   New "Owner-confirmed services" section lists those ports (app names in the private report only)
   and says they were not verified. The summary states how many Low ratings are owner-confirmed.

Also fixed (both reviewers, High): **Check 4 false PASS**. The decision is now exact equality; the
diff only explains a mismatch. Limits now say how admin pages are inferred, that unprivileged host
discovery checks only TCP 80/443 (device count is a minimum), and what Check 3 proves.

New tests (Check 2, 18 -> 25): site settings validation and fail-closed loading; parse refuses
without a scope; report leads with the key finding; evidence marking; owner-confirmed disclosure;
rule-priority tie-break; private terms + IPv6 + dotted MAC; share gate scans reviews/, catches
symlinks, forbidden paths, binaries and home-network addresses, and fails closed on a bad terms file.

## Review items listed after round 1 (superseded by the current status above)

- **Version-category scripts:** decide whether version detection may run them (open).
- **Re-scan robustness:** validate all targets before the first nmap call; bind a confirmation to host,
  protocol and run; treat invalid XML as an error, not "not reproduced"; unique run file names.
- **Risk rules:** port-number-first rules (5000, 5555), TLS on Telnet/FTP, SMB on computers and port 139
  on the server, plain HTTP on other ports falling to Low, rules for ONVIF/VNC/RDP/Docker/Redis,
  router vs IoT SSH, short-keyword prefix matching in device typing.
- **Rendering hardening:** device text as inline code (bare URLs), protocol field validation,
  bounded XML reads, atomic private writes and output-folder checks.
- **Public report fingerprinting:** exact port lists and IP-ordered rows hint at device families.
- **Fix advice:** enforce HTTPS / disable HTTP management, block management ports from the IoT
  network, identify Device-1 first.
- **Check 4 independence:** cross-check findings.json against the raw XML.

## History (dated, superseded by the sections above)

- 2026-12-17 18:2x: scripts written and tested on fake data only; nmap missing (root proposal written).
- 2026-12-17 18:5x: review-prep fixes (tests moved to TEST-NET-2; gateway derived from scope); Check 2 15/15.
- 2026-12-17 19:0x: nmap installed by the owner; real scan; Checks 1-5 PASS; owner names generic in the
  public report; Check 2 16/16.
- 2026-12-17 19:1x: public report drops product names; two owner-confirmed services rated Low; Check 2 18/18;
  totals moved from 4/9/6 to 4/8/7.
- 2026-12-17 19:3x-19:5x: reviewer fixes above; Check 2 25/25; Checks 1, 4, 5 PASS.
