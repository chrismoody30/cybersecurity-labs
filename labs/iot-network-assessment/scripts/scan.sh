#!/usr/bin/env bash
# scan.sh: discovery-only scan of the home LAN for the IoT assessment.
# Runs as a normal user (no sudo): TCP connect scan plus light service detection.
# Never logs in to, changes, or exploits anything: it only connects to ports and reads banners.
# Output: raw/scan-<YYYY-MM-DD>.xml (folder mode 700, file mode 600).

set -euo pipefail   # stop on errors, unset variables, and failed pipes

# --- Settings: the target comes from the root-owned /etc/iot-assessment/site.json, never from arguments ---
BASE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"    # project root (~/iot-assessment)
# site_config.py validates it (private IPv4, /24 or smaller, file mode 600) and fails closed.
TARGET="$(python3 -I "$BASE/scripts/site_config.py" --scope)" || {
  echo "Could not load a valid scan scope from /etc/iot-assessment/site.json; not scanning." >&2; exit 3; }
RAW="$BASE/raw"                                            # where raw XML results go
DATE="$(date +%F)"                                         # today's date, e.g. 2026-12-17
OUT="$RAW/scan-$DATE.xml"                                  # output file for this run

# --- Safety: refuse to run as root (scope says no sudo) ---
if [[ "$EUID" -eq 0 ]]; then
  echo "Refusing to run as root. Run scan.sh as your normal user." >&2
  exit 1
fi

# --- Safety: nmap must already be installed; this script never installs anything ---
NMAP=/usr/bin/nmap              # fixed path: a different nmap earlier in PATH is never used
if [[ ! -x "$NMAP" ]]; then
  echo "nmap is not installed. See proposals/2026-12-17-install-nmap.sh" >&2
  exit 2
fi

# --- Private output: new files readable only by this user ---
umask 077                       # files created from here on are 600, folders 700
if [[ -L "$RAW" ]]; then        # never write through a symlinked raw/ folder
  echo "raw/ is a symlink; refusing to scan." >&2; exit 4
fi
mkdir -p "$RAW"                 # create raw/ if missing (700 because of umask)
# raw/ must be a real folder owned by this user with no group/other access (not silently fixed)
if [[ ! -d "$RAW" || -L "$RAW" || ! -O "$RAW" || "$(stat -c %a "$RAW")" != "700" ]]; then
  echo "raw/ must be a real folder owned by you with mode 700; refusing to scan." >&2; exit 4
fi

# --- Never overwrite an earlier scan: pick a name that does not exist (not even as a link) ---
if [[ -e "$OUT" || -L "$OUT" ]]; then
  STAMP="$(date +%H%M%S)"
  OUT="$RAW/scan-$DATE-$STAMP.xml"            # add a time suffix instead
  N=1
  while [[ -e "$OUT" || -L "$OUT" ]]; do      # same second: add a counter
    OUT="$RAW/scan-$DATE-$STAMP-$N.xml"; N=$((N+1))
  done
fi

# --- The scan: exactly the agreed command, nothing added ---
#   -sT              TCP connect scan (works without root)
#   -sV --version-light  identify service versions with the lightest probes
#   -T3              normal timing, polite to small IoT devices
#   --top-ports 1000 the 1000 most common TCP ports
#   -n               no reverse DNS: nothing is sent to a resolver outside the scope
#   --unprivileged   never use raw packets, even if nmap were ever given capabilities
#   -oX              write XML results
# (Approved 2026-12-17; Check 1 accepts exactly this option set.)
echo "Scanning the private scope -> $OUT"
# env -u: NMAPDIR (other script/data folder) and NMAP_PRIVILEGED (raw sockets) are removed
env -u NMAPDIR -u NMAP_PRIVILEGED "$NMAP" -sT -sV --version-light -T3 --top-ports 1000 -n --unprivileged -oX "$OUT" "$TARGET"

# --- Lock down the result file ---
if [[ -L "$OUT" || ! -f "$OUT" ]]; then   # the result must be a real file nmap wrote
  echo "Scan output is not a regular file; check $OUT" >&2; exit 5
fi
chmod 600 "$OUT"                # owner read/write only
echo "Done: $OUT"
ls -l "$OUT"                    # show the permissions for the record
