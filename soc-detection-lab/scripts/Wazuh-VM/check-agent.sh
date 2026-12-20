#!/usr/bin/env bash
# check-agent.sh - READ-ONLY health check for one Wazuh agent, run on the Wazuh manager VM.
#
# Shows the agent's status from agent_control and summarises that agent's alerts in today's
# alerts.json (total, last 15 minutes, newest timestamp, top rules). Changes nothing.
#
# Needs root (agent_control and alerts.json are not readable by socadmin), so it is copied to
# ~/rules-deploy/ and run under one interactive sudo prompt that the user types:
#   ssh -t ... socadmin@10.10.10.10 'sudo bash ~/rules-deploy/check-agent.sh 001 10'
#
# Arguments: [AGENT_ID] (default 001)  [WINDOW_MINUTES] (default 15) for the "recent" count.
# Counts ALERTS (events that matched a rule at or above the alert level). Raw events are not
# stored unless logall is enabled, so they cannot be counted here.
#
# Output goes only to the terminal; nothing is logged or written.

set -u

ID="${1:-001}"
MIN="${2:-15}"
# Agent IDs and the window are digits only; refuse anything else before it reaches a command line.
if [[ ! "$ID" =~ ^[0-9]{3,}$ || ! "$MIN" =~ ^[0-9]{1,4}$ ]]; then
    echo "Usage: sudo bash check-agent.sh [AGENT_ID] [WINDOW_MINUTES]   (digits, e.g. 001 10)" >&2
    exit 1
fi

ALERTS=/var/ossec/logs/alerts/alerts.json

echo "=== agent_control -i $ID"
# Keep only the status fields (no keys or config are printed by these lines).
/var/ossec/bin/agent_control -i "$ID" \
    | grep -E 'Agent ID|Agent [Nn]ame|IP address|Agent [Vv]ersion|Status|Last keep alive'

echo
echo "=== manager clock (UTC): $(date -u +%FT%TZ)   booted: $(uptime -s)"
echo "=== alerts for agent $ID in $ALERTS"

# Parse alerts.json (one JSON alert per line) with the system python3; no extra packages.
python3 - "$ID" "$ALERTS" "$MIN" <<'PY'
import collections, datetime, json, sys

agent_id, path, window_min = sys.argv[1], sys.argv[2], int(sys.argv[3])
now = datetime.datetime.now(datetime.timezone.utc)
rows = []  # (timestamp, rule id, level, short description)

with open(path, encoding="utf-8", errors="replace") as f:
    for line in f:
        try:
            a = json.loads(line)
        except ValueError:
            continue  # skip a partially written last line
        if a.get("agent", {}).get("id") != agent_id:
            continue
        try:
            ts = datetime.datetime.strptime(a["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z")
        except (KeyError, ValueError):
            continue
        r = a.get("rule", {})
        rows.append((ts, r.get("id"), r.get("level"), (r.get("description") or "")[:70]))

recent = [x for x in rows if (now - x[0]).total_seconds() <= window_min * 60]
print(f"total in today's file: {len(rows)}   last {window_min} min: {len(recent)}")
if rows:
    newest = max(x[0] for x in rows)
    print(f"newest alert: {newest.isoformat()}  ({int((now - newest).total_seconds())} s ago)")
print(f"top rules, last {window_min} min:")
counts = collections.Counter((x[1], x[2], x[3]) for x in recent)
for (rid, lvl, desc), n in counts.most_common(8):
    print(f"  {n:4d} x rule {rid} (level {lvl})  {desc}")
PY
