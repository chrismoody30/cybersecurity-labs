# Home IoT security assessment

Finds devices on a home LAN and the risky services they expose (Telnet, RTSP, plain-HTTP admin
pages, UPnP, SMB and so on), then writes a short report with a fix for each. Python standard library
and nmap only.

**All data here is sanitized.** Devices have generic labels, tests use made-up data on documentation
address ranges, and no raw scan results or private settings are included.

**Status (verification scan 2026-12-19):** 4 devices, 16 open ports, 0 High / 8 Medium / 8 Low
(analyst ratings). **F-01 (a camera on the main LAN) is remediated:** the camera is not present on the
scanned subnet, and the owner supplied evidence that it is alive on the IoT network (not tested by a
scan). See the latest report.

## How to run it

Only scan a network you own or have written permission to test.

1. Install nmap at `/usr/bin/nmap`.
2. As root, create `/etc/iot-assessment/site.json` (file 0640, folder 0750, owned by root, group set
   to the user who scans):

       {"scope": "<home-subnet>", "gateway": "<router-address>",
        "names": {"router": "...", "vpn": "...", "camera_line": "...", "vpn_line": "..."}}

3. Create `config/private-terms.txt` (mode 600) listing the words that must never be published.
4. As a normal user:

       scripts/scan.sh
       python3 -I scripts/verify_scope.py raw/scan-<date>.xml
       python3 -I scripts/analyze.py raw/scan-<date>.xml
       python3 -I scripts/confirm_high.py findings/findings-<date>.json
       python3 -I scripts/analyze.py --report findings/findings-<date>.json
       scripts/run_checks.sh <date>

To verify a fix, add a "Before and after" section by comparing with an earlier scan:

       python3 -I scripts/analyze.py --report findings/findings-<new>.json --before findings/findings-<old>.json
       scripts/run_checks.sh <new> <old>

Tests alone (no network, no settings needed): `python3 -I tests/test_analyze.py`

A finding is marked remediated only with positive evidence that the device is alive elsewhere.
Put it in `config/f01-evidence.json` (mode 600), dated the same day as the newer scan:

    {"source": "owner", "observed_on": "YYYY-MM-DD", "tcp_ports": [554, 2020],
     "recorder_receiving": true, "recorder": "<name>"}

Without it the report says "not present on subnet (cause unverified)".

`--diff OLD NEW` lists only new hosts and new ports. To show that something is gone, use the
"Before and after" section.

The report text for F-01 (including its ports) and the "Already in place" lines describe the author's
own network and plan. Change them for yours.

## Known limitations

The code is frozen. The final fixes (after the second change review) were **not re-reviewed**.

Items from that review that were skipped or only partly applied:

- **Owner-confirmed ports:** a High rating is never lowered by an owner pin, but device and application
  identity are not established independently (a non-root scan has no hardware address), so a
  different device at the same address with the same service could inherit a Low rating.
- **Device-supplied text:** bare web names are broken up, but fields are not rendered as inline code.
- **Safe file reads:** the analyzer and Check 4 refuse symlinked files and parent folders, not every
  ancestor folder. Checks 3 and 5 still use plain reads of their input files.
- **Devices file mode:** group and other access are refused, but an exact mode 600 is not required.

Other limits:

- **Remediation evidence is owner-supplied.** Check 4 can show that a report matches its data. It cannot
  show that the evidence (a connection test and a recorder) is true.
- **"Gone" means not seen from the scanned subnet.** The IoT network and its firewall rules are not
  scanned or tested.
- **Different scan commands count as the same coverage** if scope, port count, TCP connect and version
  detection match, even though one run added `-n --unprivileged`.
- **Rows in "Before and after" are addresses.** The same address does not prove the same device.
- Earlier limits still apply: TCP only, discovery checks only TCP 80 and 443, and device types are
  guesses unless set by the owner.

## Safety controls

- Discovery only: TCP connect scan of the top 1000 ports. No sudo, logins or exploitation. The only
  nmap scripts are the version-category ones that `-sV` runs.
- The scope comes only from a root-owned file and must be a private network of /24 or smaller.
- A scope check rejects any result whose command, target or output differs from what was approved.
- Device-supplied text is cleaned before it is written and is never acted on.
- Raw results, findings and private reports stay in mode-700 folders with mode-600 files.
- Leak checks fail closed before anything is shared.

## Contents

`scripts/`, `tests/`, the sanitized report in `reports/`, and `VERIFY.md` (checks, results and open
items). `VERIFY.md` also mentions reviewer files that are not part of this package.
