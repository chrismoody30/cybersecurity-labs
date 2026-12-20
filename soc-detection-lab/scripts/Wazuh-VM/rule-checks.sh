#!/usr/bin/env bash
# rule-checks.sh - READ-ONLY rule checks against the ruleset that is loaded right now.
# Changes no rules, restarts nothing, writes nothing; output goes only to the terminal.
#
# Usage (one interactive sudo prompt, typed by the user):
#   sudo bash ~/rules-deploy/rule-checks.sh [--children ID,ID,...] [CASE ...]
#     --children IDS   list every rule (built-in + local) whose <if_sid> names one of IDS, i.e. the
#                      siblings a new child rule competes with.
#     CASE             EXPORT_RULE:PICK:EXPECT_RULE:EXPECT_LEVEL
#                      EXPORT_RULE   rule whose newest export (~/rules-deploy/evidence/alert-<id>-*.json,
#                                    written by export-alert.sh) holds the sample event
#                      PICK          text that must appear in the chosen alert (e.g. powershell.exe,
#                                    sdiagnhost.exe); '-' = newest alert in the export
#                      EXPECT_RULE / EXPECT_LEVEL  what logtest must decide, for a PASS
#
# Why the event is rebuilt as XML: for log_format "eventchannel", analysisd's Windows decoder expects the
# agent's raw message, {"Message": ..., "Event": "<Event ...>...</Event>"}, and builds win.system /
# win.eventdata itself. Feeding it the already-decoded {"win": ...} JSON falls through to the generic
# json decoder (seen on 2026-12-15), so no Windows rule can match. This script turns the exported alert
# back into that XML form. Decoded values carry doubled backslashes (JSON escapes), so they are halved.
#
# Sample events contain the victim's hostname, user and possibly SIDs: never paste this output into docs.

set -euo pipefail

OWNER="${SUDO_USER:-}"
if [[ -z "$OWNER" || "$EUID" -ne 0 ]]; then
    echo "Run with sudo from the socadmin account." >&2
    exit 1
fi
HOME_DIR="$(getent passwd "$OWNER" | cut -d: -f6)"

CHILDREN=""
CASES=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --children) CHILDREN="${2:-}"; shift 2 ;;
        *) CASES+=("$1"); shift ;;
    esac
done
# Strict argument checks: digits, commas, and a short PICK of safe characters only.
if [[ -n "$CHILDREN" && ! "$CHILDREN" =~ ^[0-9]{3,6}(,[0-9]{3,6})*$ ]]; then
    echo "--children takes rule IDs separated by commas." >&2; exit 1
fi
for c in "${CASES[@]}"; do
    if [[ ! "$c" =~ ^[0-9]{3,6}:[A-Za-z0-9._-]{1,40}:[0-9]{3,6}:[0-9]{1,2}$ ]]; then
        echo "Bad case '$c' (want EXPORT_RULE:PICK:EXPECT_RULE:EXPECT_LEVEL)." >&2; exit 1
    fi
done

python3 - "$HOME_DIR/rules-deploy/evidence" "$CHILDREN" "${CASES[@]}" <<'PY'
import glob, json, os, re, socket, struct, sys
from xml.sax.saxutils import escape, quoteattr

evidence, children, cases = sys.argv[1], sys.argv[2], sys.argv[3:]
RULE_FILES = sorted(glob.glob("/var/ossec/ruleset/rules/*.xml")) + ["/var/ossec/etc/rules/local_rules.xml"]

# --- sibling listing ------------------------------------------------------------------------------
if children:
    want = set(children.split(","))
    for path in RULE_FILES:
        text = open(path, encoding="utf-8", errors="replace").read()
        for m in re.finditer(r'<rule id="(\d+)" level="(\d+)"[^>]*>(.*?)</rule>', text, re.S):
            sids = re.findall(r"\d+", " ".join(re.findall(r"<if_sid>(.*?)</if_sid>", m.group(3))))
            hit = want.intersection(sids)
            if hit:
                d = re.search(r"<description>(.*?)</description>", m.group(3), re.S)
                print(f"child of {','.join(sorted(hit))}: rule {m.group(1)} level {m.group(2)} "
                      f"({os.path.basename(path)}) {(d.group(1) if d else '')[:80]}")

# --- logtest over its local socket (4-byte little-endian length header + JSON) --------------------
SOCK = "/var/ossec/queue/sockets/logtest"
def ask(payload):
    data = json.dumps(payload).encode()
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(SOCK)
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

def un(v):
    # Decoded eventchannel strings keep JSON escapes: halve backslashes, turn \" back into ".
    return v.replace("\\\\", "\\").replace('\\"', '"') if isinstance(v, str) else str(v)

def to_raw(win):
    # Rebuild the agent's raw eventchannel message from the decoded win.system / win.eventdata.
    s = win.get("system", {})
    x = ["<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"]
    x.append("<Provider Name=%s Guid=%s/>" % (quoteattr(un(s.get("providerName", ""))), quoteattr(un(s.get("providerGuid", "")))))
    for tag, key in (("EventID", "eventID"), ("Version", "version"), ("Level", "level"), ("Task", "task"),
                     ("Opcode", "opcode"), ("Keywords", "keywords")):
        if key in s:
            x.append("<%s>%s</%s>" % (tag, escape(un(s[key])), tag))
    if "systemTime" in s:
        x.append("<TimeCreated SystemTime=%s/>" % quoteattr(un(s["systemTime"])))
    if "eventRecordID" in s:
        x.append("<EventRecordID>%s</EventRecordID>" % escape(un(s["eventRecordID"])))
    x.append("<Execution ProcessID=%s ThreadID=%s/>" % (quoteattr(un(s.get("processID", "0"))), quoteattr(un(s.get("threadID", "0")))))
    x.append("<Channel>%s</Channel><Computer>%s</Computer><Security/></System>" % (escape(un(s.get("channel", ""))), escape(un(s.get("computer", "")))))
    data = win.get("eventdata")
    if isinstance(data, dict):
        x.append("<EventData>")
        for k, v in data.items():
            x.append("<Data Name=%s>%s</Data>" % (quoteattr(k[:1].upper() + k[1:]), escape(un(v))))
        x.append("</EventData>")
    else:
        # Events such as 104 (log cleared) carry UserData instead of EventData, e.g. win.logFileCleared.
        for k, v in win.items():
            if k in ("system", "eventdata") or not isinstance(v, dict):
                continue
            name = k[:1].upper() + k[1:]
            inner = "".join("<%s>%s</%s>" % (ik[:1].upper() + ik[1:], escape(un(iv)), ik[:1].upper() + ik[1:]) for ik, iv in v.items())
            x.append("<UserData><%s>%s</%s></UserData>" % (name, inner, name))
    x.append("</Event>")
    return json.dumps({"Message": un(s.get("message", "")), "Event": "".join(x)})

fails = 0
for case in cases:
    rid, pick, exp_rule, exp_level = case.split(":")
    files = sorted(glob.glob(os.path.join(evidence, f"alert-{rid}-agent*-*.json")), key=os.path.getmtime)
    if not files:
        print(f"\n[{case}] no export for rule {rid}"); fails += 1; continue
    alerts = [json.loads(l) for l in open(files[-1], encoding="utf-8") if l.strip()]
    if pick != "-":
        alerts = [a for a in alerts if pick.lower() in json.dumps(a).lower()]
    if not alerts:
        print(f"\n[{case}] no alert containing '{pick}' in {os.path.basename(files[-1])}"); fails += 1; continue
    alert = alerts[-1]
    win = alert["data"]["win"]
    resp = ask({"version": 1, "origin": {"name": "rule-checks.sh", "module": "wazuh-logtest"},
                "command": "log_processing",
                "parameters": {"location": "EventChannel", "log_format": "eventchannel",
                               "event": to_raw(win), "options": {"rules_debug": True}}})
    data = resp.get("data", {})
    out = data.get("output", {})
    rule = out.get("rule", {})
    got_rule, got_level = str(rule.get("id")), str(rule.get("level"))
    ok = got_rule == exp_rule and got_level == exp_level
    fails += 0 if ok else 1
    ed = win.get("eventdata", {})
    print(f"\n[{case}] {'PASS' if ok else 'FAIL'}: sample = rule {alert['rule']['id']} L{alert['rule']['level']} "
          f"at {alert['timestamp']} (EID {win.get('system', {}).get('eventID')}, image {ed.get('image', '-')})")
    print(f"    decoder: {out.get('decoder', {}).get('name')}   logtest decision: rule {got_rule} level {got_level} "
          f"- {str(rule.get('description', ''))[:90]}   (expected {exp_rule} L{exp_level})")
    if resp.get("error"):
        print("    logtest message:", resp.get("message"))
    # Only the rules that matched on the way down (the full trail lists hundreds of tried rules).
    matched = [l for l in (data.get("rules_debug") or []) if "matched" in l.lower()]
    if matched:
        print("    matched chain: " + " -> ".join(re.sub(r"\D", "", l) or l for l in matched))
    if data.get("token"):
        try:
            ask({"version": 1, "origin": {"name": "rule-checks.sh", "module": "wazuh-logtest"},
                 "command": "remove_session", "parameters": {"token": data["token"]}})
        except Exception:
            pass
print(f"\n=== {len(cases)} case(s), {fails} failed")
sys.exit(1 if fails else 0)
PY
