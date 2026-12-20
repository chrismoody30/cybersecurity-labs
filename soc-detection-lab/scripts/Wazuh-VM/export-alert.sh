#!/usr/bin/env bash
# export-alert.sh - Copy the newest alert(s) for one rule + one agent out of today's Wazuh
# alerts.json into an owner-only evidence folder, so they can be fetched with scp (no sudo).
#
# READ-ONLY on Wazuh: it only reads alerts.json. The only thing it writes is the export file in
# ~/rules-deploy/evidence/ (folder mode 700, file mode 600, owned by the sudo-ing user).
#
# Usage (one interactive sudo prompt, typed by the user):
#   ssh -t ... socadmin@10.10.10.10 'sudo bash ~/rules-deploy/export-alert.sh 100100 001 3'
# Arguments: RULE_ID (required)  [AGENT_ID] (default 001)  [COUNT] newest alerts to keep (default 3)
#
# Alert JSON can contain lab hostnames, the lab VM user and full command lines: review and
# sanitize it before any of it goes into docs or GitHub.

set -euo pipefail

RULE="${1:-}"
ID="${2:-001}"
COUNT="${3:-3}"
# Digits only for every argument; nothing else reaches a command line or a file name.
if [[ ! "$RULE" =~ ^[0-9]{3,6}$ || ! "$ID" =~ ^[0-9]{3,}$ || ! "$COUNT" =~ ^[0-9]{1,2}$ ]]; then
    echo "Usage: sudo bash export-alert.sh RULE_ID [AGENT_ID] [COUNT]   (digits only)" >&2
    exit 1
fi

OWNER="${SUDO_USER:-}"
if [[ -z "$OWNER" || "$EUID" -ne 0 ]]; then
    echo "Run with sudo from the socadmin account." >&2
    exit 1
fi
HOME_DIR="$(getent passwd "$OWNER" | cut -d: -f6)"
DIR="$HOME_DIR/rules-deploy/evidence"
ALERTS=/var/ossec/logs/alerts/alerts.json
OUT="$DIR/alert-$RULE-agent$ID-$(date -u +%Y%m%dT%H%M%SZ).json"

# Owner-only evidence folder.
install -d -m 700 -o "$OWNER" -g "$OWNER" "$DIR"

# Keep the newest COUNT alerts that match both the rule id and the agent id (JSON lines).
# Sources: yesterday's rotated file (Wazuh rotates alerts.json at 00:00 UTC into
# logs/alerts/YYYY/Mon/ossec-alerts-DD.json, later gzipped), then the live alerts.json,
# so a test that spans midnight UTC is still found.
python3 - "$RULE" "$ID" "$COUNT" "$ALERTS" "$OUT" <<'PY'
import datetime, gzip, json, os, sys
rule, agent, count, src, dst = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5]
y = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
rotated = os.path.join(os.path.dirname(src), y.strftime("%Y"), y.strftime("%b"),
                       "ossec-alerts-" + y.strftime("%d") + ".json")
sources = [p for p in (rotated + ".gz", rotated) if os.path.exists(p)][:1] + [src]
hits = []
for path in sources:
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                a = json.loads(line)
            except ValueError:
                continue
            if a.get("rule", {}).get("id") == rule and a.get("agent", {}).get("id") == agent:
                hits.append(line if line.endswith("\n") else line + "\n")
print("sources: " + ", ".join(sources))
with open(dst, "w", encoding="utf-8") as out:
    out.writelines(hits[-count:])
print(f"matched {len(hits)} alert(s) for rule {rule} / agent {agent}; kept newest {min(count, len(hits))}")
PY

chown "$OWNER:$OWNER" "$OUT"
chmod 600 "$OUT"
echo "export: $OUT"
