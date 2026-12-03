#!/usr/bin/env bash
# ======================================================================================
# install-wazuh.sh - Wazuh 4.14 all-in-one (manager + indexer + dashboard) on the Wazuh VM.
# Runs ON THE VM as root. Build-WazuhVM.ps1 -Step InstallWazuh copies it to /root and starts
# it with systemd-run, so the install survives an SSH disconnect.
#
# Official method (documentation.wazuh.com/current/quickstart.html):
#   curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh && sudo bash ./wazuh-install.sh -a
# Differences here: the installer is checked against Wazuh's published .sha512 first, all
# output goes to a root-only log (it contains the generated admin password), and the Wazuh
# APT repo is disabled afterwards, as the quickstart recommends, to avoid surprise upgrades.
#
# SECRETS: wazuh-install-files.tar and wazuh-install.log contain generated passwords.
# They stay in /root/wazuh-install (mode 700/600). This script never prints them.
# ======================================================================================
set -euo pipefail
umask 077                                   # everything created here: root-only

WAZUH_MINOR="4.14"
BASE="https://packages.wazuh.com/${WAZUH_MINOR}"
WORK="/root/wazuh-install"
LOG="${WORK}/wazuh-install.log"
DONE_FLAG="${WORK}/DONE"

mkdir -p "${WORK}"
chmod 700 "${WORK}"
cd "${WORK}"
rm -f "${DONE_FLAG}"

# ---- Refuse to run twice (the assistant would fail on an existing install anyway) -----
if systemctl list-unit-files wazuh-manager.service >/dev/null 2>&1 && \
   systemctl is-enabled wazuh-manager >/dev/null 2>&1; then
  echo "wazuh-manager already installed - nothing to do."
  exit 0
fi

# ---- 1. Download installer + checksum over HTTPS only ---------------------------------
curl -fsS --proto '=https' -o wazuh-install.sh        "${BASE}/wazuh-install.sh"
curl -fsS --proto '=https' -o wazuh-install.sh.sha512 "${BASE}/wazuh-install.sh.sha512"

# ---- 2. Verify: published file is "<sha512>  <build path>", so compare the hash field --
expected="$(awk '{print $1}' wazuh-install.sh.sha512)"
actual="$(sha512sum wazuh-install.sh | awk '{print $1}')"
if [[ "${expected}" != "${actual}" ]]; then
  echo "CHECKSUM MISMATCH - not running the installer." >&2
  exit 1
fi
echo "Installer SHA-512 verified (${actual:0:16}...)."

# ---- 3. All-in-one install. -a = indexer + server + dashboard on this host -------------
# Full output to the root-only log; the summary at the end includes the admin password.
echo "Running wazuh-install.sh -a (10-20 minutes). Log: ${LOG}"
bash ./wazuh-install.sh -a >"${LOG}" 2>&1
chmod 600 "${LOG}" wazuh-install-files.tar 2>/dev/null || true

# ---- 4. Disable the Wazuh APT repository (official post-install recommendation) -------
if [[ -f /etc/apt/sources.list.d/wazuh.list ]]; then
  sed -i "s/^deb /#deb /" /etc/apt/sources.list.d/wazuh.list
  apt-get update -qq || true
fi

# ---- 5. Safe summary: version + service states, NO passwords ---------------------------
grep -E "INFO: (Installation finished|.*Wazuh .* installation finished)" "${LOG}" \
  | grep -viE "password|user:" || true
for svc in wazuh-indexer wazuh-manager filebeat wazuh-dashboard; do
  printf '%-16s %s\n' "${svc}" "$(systemctl is-active "${svc}" 2>/dev/null || true)"
done
/var/ossec/bin/wazuh-control info 2>/dev/null | grep -E "WAZUH_VERSION|WAZUH_TYPE" || true

touch "${DONE_FLAG}"
echo "Done. Retrieve the dashboard admin password yourself on the VM with:"
echo "  sudo tar -O -xf ${WORK}/wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt"
