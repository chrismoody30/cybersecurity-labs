#!/usr/bin/env bash
# deploy-rules.sh - runs ON the Wazuh VM as root, started by Build-WazuhVM.ps1 -Step Rules with:
#     ssh -t socadmin@10.10.10.10 'sudo bash ~/rules-deploy/deploy-rules.sh'
# The user types socadmin's sudo password at the prompt; it is never stored or logged.
#
# Deploys ~/rules-deploy/local_rules.xml (built on the host) to /var/ossec/etc/rules/local_rules.xml:
#   1. checks every parent rule ID (if_sid / if_matched_sid) exists in the installed ruleset
#   2. backs up the CURRENT local_rules.xml with a timestamp (and checks the copy is identical)
#   3. installs the new file with the current file's owner, group and mode
#   4. validates with "wazuh-analysisd -t" BEFORE any restart
#        - fails: restores the backup, re-validates it, does NOT restart, exits 2
#   5. restarts wazuh-manager only after validation passed
#        - restart fails: restores the backup and restarts again, exits 3
#   6. proves the marker rule 100000 fires in wazuh-logtest
#   7. prints agent status (agent_control -l) so the user can see Win11-Victim
# Output is also written to ~/rules-deploy/deploy-rules.log (owned by the invoking user, no secrets).

set -u          # unset variables are errors; individual failures are handled explicitly below
umask 077

# ---- Paths ----------------------------------------------------------------------------------
SRC_DIR="$(cd "$(dirname "$0")" && pwd)"          # /home/socadmin/rules-deploy
NEW="$SRC_DIR/local_rules.xml"                    # file built by Build-WazuhVM.ps1
DST=/var/ossec/etc/rules/local_rules.xml          # live custom rules file
TS=$(date -u +%Y%m%d-%H%M%SZ)
BAK="$DST.bak-$TS"                                # timestamped backup of the live file
LOG="$SRC_DIR/deploy-rules.log"
BIN=/var/ossec/bin

# ---- Must be root (via sudo); copy all output to the log --------------------------------------
if [ "$(id -u)" -ne 0 ]; then echo "Run with sudo."; exit 1; fi
exec > >(tee "$LOG") 2>&1
# Give the log back to the invoking user so the host can read it over key-only SSH (no sudo).
trap '[ -n "${SUDO_USER:-}" ] && chown "$SUDO_USER": "$LOG"' EXIT

echo "== deploy-rules.sh $TS (UTC)"
[ -s "$NEW" ] || { echo "FAIL: $NEW missing or empty"; exit 1; }
[ -f "$DST" ] || { echo "FAIL: $DST not found"; exit 1; }

# ---- 1. Parent rule IDs must exist (installed ruleset, other rule files, or the new file) -----
echo "== 1. parent rule check"
parents=$(grep -oP '<if_(?:matched_)?sid>\s*\K[0-9, ]+' "$NEW" | tr ', ' '\n\n' | grep -E '^[0-9]+$' | sort -u)
missing=""
for p in $parents; do
  if grep -rqsE "rule id=\"$p\"" /var/ossec/ruleset/rules "$NEW" \
       $(find /var/ossec/etc/rules -name '*.xml' ! -name 'local_rules.xml' 2>/dev/null); then
    echo "   parent $p ok"
  else
    missing="$missing $p"
  fi
done
[ -z "$missing" ] || { echo "FAIL: parent rule IDs not found:$missing (nothing changed)"; exit 1; }

# ---- 2. Back up the current live file ----------------------------------------------------------
echo "== 2. backup"
cp -p "$DST" "$BAK" && cmp -s "$DST" "$BAK" || { echo "FAIL: backup to $BAK failed (nothing changed)"; exit 1; }
echo "   $BAK  sha256 $(sha256sum "$BAK" | cut -c1-16)..."

# ---- 3. Install the new file, keeping the live file's owner/group/mode -------------------------
echo "== 3. install"
OWN=$(stat -c %U "$DST"); GRP=$(stat -c %G "$DST"); MODE=$(stat -c %a "$DST")
install -m "$MODE" -o "$OWN" -g "$GRP" "$NEW" "$DST" || { cp -p "$BAK" "$DST"; echo "FAIL: install failed, backup restored"; exit 1; }
echo "   installed ($OWN:$GRP $MODE)  sha256 $(sha256sum "$DST" | cut -c1-16)..."

# ---- 4. Validate BEFORE restarting -----------------------------------------------------------
echo "== 4. wazuh-analysisd -t"
if ! "$BIN/wazuh-analysisd" -t; then
  echo "FAIL: validation rejected the new rules -> restoring backup, NOT restarting"
  cp -p "$BAK" "$DST"
  if "$BIN/wazuh-analysisd" -t; then echo "   backup restored and validates; manager untouched"
  else echo "   WARNING: restored backup does not validate either - check manually"; fi
  exit 2
fi
echo "   validation passed"

# ---- 5. Restart the manager (only reached after validation passed) ------------------------------
echo "== 5. restart wazuh-manager"
if ! systemctl restart wazuh-manager || ! systemctl is-active --quiet wazuh-manager; then
  echo "FAIL: restart failed -> restoring backup and restarting again"
  cp -p "$BAK" "$DST"
  systemctl restart wazuh-manager; systemctl is-active wazuh-manager
  exit 3
fi
echo "   wazuh-manager $(systemctl is-active wazuh-manager)"

# ---- 6. Marker rule 100000 must fire (logtest socket may need a few seconds after restart) ------
echo "== 6. wazuh-logtest marker"
ok=0
for i in 1 2 3 4 5 6; do
  out=$(printf 'Dec  2 16:00:00 wazuh soclab: SOCLAB-RULETEST\n' | "$BIN/wazuh-logtest" 2>&1)
  if echo "$out" | grep -q "id: '100000'"; then ok=1; break; fi
  sleep 5
done
echo "$out" | grep -E "id:|level:|description:" | sed 's/^/   /'
[ "$ok" -eq 1 ] || { echo "FAIL: rule 100000 did not fire (rules ARE deployed; manager running)"; exit 4; }

# ---- 7. Agent status ---------------------------------------------------------------------------
echo "== 7. agents"
"$BIN/agent_control" -l 2>&1 | sed 's/^/   /'

echo "== RESULT: OK - $(grep -c '<rule id=' "$DST") rules live, backup at $BAK"
exit 0
