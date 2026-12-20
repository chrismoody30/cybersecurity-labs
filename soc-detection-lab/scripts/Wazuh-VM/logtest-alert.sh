#!/usr/bin/env bash
# logtest-alert.sh - Replay one exported Windows alert through wazuh-logtest and explain which rule
# claimed it. READ-ONLY: it changes no rules and restarts nothing; logtest runs against the ruleset
# that is currently loaded. Output goes only to the terminal.
#
# Usage (one interactive sudo prompt, typed by the user):
#   sudo bash ~/rules-deploy/logtest-alert.sh RULE_ID [CHECK_RULE_ID] [FIELD]
#     RULE_ID        rule whose newest export (~/rules-deploy/evidence/alert-RULE_ID-*.json) is replayed
#     CHECK_RULE_ID  custom rule to test against the same event (default 100103)
#     FIELD          eventdata field that CHECK_RULE_ID matches on (default targetObject)
#
# It prints:
#   1. the rule logtest picks for the replayed event (the same decision analysisd makes),
#   2. the rule-evaluation trail if this Wazuh version returns one,
#   3. the definitions (if_sid / fields) of the claiming rule and of CHECK_RULE_ID,
#   4. whether CHECK_RULE_ID's field pattern matches the decoded field ON ITS OWN, so a precedence
#      problem (another rule claimed the event first) can be told apart from a pattern problem.
#
# The event can contain the victim's SID and hostname: never paste this output into docs.

set -euo pipefail

RULE="${1:-}"
CHECK="${2:-100103}"
FIELD="${3:-targetObject}"
if [[ ! "$RULE" =~ ^[0-9]{3,6}$ || ! "$CHECK" =~ ^[0-9]{3,6}$ || ! "$FIELD" =~ ^[A-Za-z]{1,40}$ ]]; then
    echo "Usage: sudo bash logtest-alert.sh RULE_ID [CHECK_RULE_ID] [FIELD]" >&2
    exit 1
fi
OWNER="${SUDO_USER:-}"
if [[ -z "$OWNER" || "$EUID" -ne 0 ]]; then
    echo "Run with sudo from the socadmin account." >&2
    exit 1
fi
HOME_DIR="$(getent passwd "$OWNER" | cut -d: -f6)"
# Newest export for this rule (written by export-alert.sh).
EXPORT="$(ls -1t "$HOME_DIR"/rules-deploy/evidence/alert-"$RULE"-agent*-*.json 2>/dev/null | head -n 1 || true)"
if [[ -z "$EXPORT" ]]; then
    echo "No export found for rule $RULE; run export-alert.sh first." >&2
    exit 1
fi
echo "=== replaying the newest alert in $EXPORT"

python3 - "$EXPORT" "$CHECK" "$FIELD" <<'PY'
import glob, json, re, socket, struct, sys

export, check_id, field = sys.argv[1], sys.argv[2], sys.argv[3]
lines = [l for l in open(export, encoding="utf-8") if l.strip()]
alert = json.loads(lines[-1])

def raw_json(o):
    # alerts.json keeps no full_log for eventchannel events. Rebuild the raw event text from the
    # decoded "win" object. Wazuh stores eventchannel string values WITH their JSON escape sequences
    # (that is why paths show doubled backslashes), so strings are emitted verbatim, not re-escaped.
    if isinstance(o, dict):
        return "{" + ",".join('"%s":%s' % (k, raw_json(v)) for k, v in o.items()) + "}"
    if isinstance(o, str):
        return '"' + o + '"'
    return json.dumps(o)

full_log = alert.get("full_log") or raw_json({"win": alert["data"]["win"]})
decoded = alert.get("data", {}).get("win", {}).get("eventdata", {}).get(field)
print(f"original alert: rule {alert['rule']['id']} (level {alert['rule']['level']}) at {alert['timestamp']}")
print(f"decoded {field}: {decoded}")

# --- 1/2. logtest over its local socket (4-byte little-endian length header + JSON) -------------
def ask(sock_path, payload):
    data = json.dumps(payload).encode()
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sock_path)
    s.sendall(struct.pack("<I", len(data)) + data)
    size = struct.unpack("<I", s.recv(4))[0]
    buf = b""
    while len(buf) < size:
        chunk = s.recv(size - len(buf))
        if not chunk:
            break
        buf += chunk
    s.close()
    return json.loads(buf)

SOCK = "/var/ossec/queue/sockets/logtest"
req = {"version": 1, "origin": {"name": "logtest-alert.sh", "module": "wazuh-logtest"},
       "command": "log_processing",
       "parameters": {"location": "EventChannel", "log_format": "eventchannel",
                      "event": full_log, "options": {"rules_debug": True}}}
resp = ask(SOCK, req)
if resp.get("error"):
    print("logtest error:", resp.get("message"))
data = resp.get("data", {})
out = data.get("output", {})
rule = out.get("rule", {})
print(f"\n=== logtest decision: rule {rule.get('id')} (level {rule.get('level')}) {rule.get('description', '')[:90]}")
print(f"    decoder: {out.get('decoder', {}).get('name')}   alert: {data.get('alert')}")
trail = data.get("rules_debug")
if trail:
    print("=== rule trail (as returned by logtest):")
    for line in trail[:60]:
        print("   ", line)
else:
    print("=== no rule trail returned by this Wazuh version")
token = data.get("token")
if token:  # close the logtest session
    try:
        ask(SOCK, {"version": 1, "origin": {"name": "logtest-alert.sh", "module": "wazuh-logtest"},
                   "command": "remove_session", "parameters": {"token": token}})
    except Exception:
        pass

# --- 3. rule definitions (built-in + local), condensed ------------------------------------------
def find_rule(rid):
    for path in sorted(glob.glob("/var/ossec/ruleset/rules/*.xml")) + ["/var/ossec/etc/rules/local_rules.xml"]:
        text = open(path, encoding="utf-8", errors="replace").read()
        m = re.search(r'<rule id="%s"[^>]*>.*?</rule>' % rid, text, re.S)
        if m:
            return path, m.group(0)
    return None, None

# If logtest made no decision (e.g. the event was not decoded as Windows), fall back to the rule
# that claimed the ORIGINAL alert, so the definitions below still answer the precedence question.
claimed = rule.get("id") or alert["rule"]["id"]
if not rule.get("id"):
    print(f"    (no logtest decision; showing definitions for the original alert's rule {claimed})")
    for dpath in sorted(glob.glob("/var/ossec/ruleset/decoders/*.xml")):
        dtext = open(dpath, encoding="utf-8", errors="replace").read()
        dm = re.search(r'<decoder name="windows_eventchannel">.*?</decoder>', dtext, re.S)
        if dm:
            print(f"=== decoder windows_eventchannel in {dpath}:")
            for l in dm.group(0).splitlines():
                print("   ", l.strip())
    print("=== rebuilt event starts with:", full_log[:60].replace(alert["data"]["win"]["system"].get("computer", "-"), "<host>"))
# Also show the claiming rule's parents (if_sid), so the fix can hang off the right rule.
_, cblock = find_rule(claimed) if claimed else (None, None)
parents = re.findall(r"\d+", " ".join(re.findall(r"<if_sid>(.*?)</if_sid>", cblock or "")))
for rid in [claimed, check_id] + parents:
    if not rid:
        continue
    path, block = find_rule(rid)
    print(f"\n=== rule {rid} in {path}:")
    if block:
        for l in block.splitlines():
            if re.search(r"<rule |if_sid|if_group|if_matched|<field|<match|<regex|overwrite", l):
                print("   ", l.strip())

# --- 4. does CHECK_RULE_ID's own field pattern match the decoded value? --------------------------
path, block = find_rule(check_id)
pats = re.findall(r'<field name="win\.eventdata\.%s"[^>]*>(.*?)</field>' % field, block or "", re.S)
print(f"\n=== rule {check_id} pattern vs decoded {field} (evaluated alone, no precedence):")
if not pats or decoded is None:
    print("    (no pattern for this field, or field missing in the event)")
for p in pats:
    # Wazuh pcre2 '(?i)' is supported by Python re as well; the pattern here uses only literals,
    # groups and '?', so Python re gives the same answer as PCRE2.
    try:
        hit = re.search(p, decoded) is not None
    except re.error as e:
        hit = f"cannot evaluate in Python ({e})"
    print(f"    pattern: {p}")
    print(f"    matches: {hit}")
PY
