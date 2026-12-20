# Test 08 — Repeated Failed Network Logons from Kali (Brute-Force Burst)

> **Safety reminder:** Run strictly from `Kali` (`10.10.10.50`) against `Win11-Victim` (`10.10.10.20`) over isolated `VMnet10`. Never run attack simulations on the host PC.

---

## 1. Technique & MITRE ATT&CK ID
- **Test #:** `08`
- **Technique:** Brute Force: Password Guessing
- **MITRE ATT&CK ID:** `T1110.001`
- **Tactic:** Credential Access
- **Status:** `Pending`
- **Date Tested:** ``

---

## 2. Goal
Validate time-windowed correlation in Wazuh (custom rule `100112`, 5+ Windows Security `4625` logon failures from the same source IP within 120 seconds) and confirm `<same_field>win.eventdata.ipAddress</same_field>` correlates properly on Wazuh 4.14.11.

---

## 3. Command & Where It Runs
- **Executed on:** `Kali` (`10.10.10.50`) targeting `Win11-Victim` (`10.10.10.20`)
- **Privilege level:** Standard user on Kali
- **Preconditions:**
  - Clean `win11-agent-installed` and `kali-clean-baseline` snapshots.
  - **Important note:** SMB (`445`) and RDP (`3389`) are currently **disabled** on `Win11-Victim` by default. Before running this test, temporarily allow SMB (`TCP 445`) on the LabNet interface inside `Win11-Victim` (and revert via snapshot afterward), OR test failed logons via an enabled local logon path and document the choice.
- **Planned test commands (run inside Kali VM only, once SMB is temporarily enabled on Win11):**
  ```bash
  # 1. Confirm TCP 445 visibility on LabNet
  nmap -sT -Pn -p 135,139,445,3389 10.10.10.20

  # 2. Send 6 failed SMB auth attempts against a non-existent test username (avoids locking real accounts)
  for i in 1 2 3 4 5 6; do
    smbclient -L //10.10.10.20 -U "soclab_nonexistent%WrongPass${i}!" -m SMB3 --timeout=5 >/dev/null 2>&1
  done
  ```

---

## 4. Expected Telemetry
- **Sysmon Event ID(s) & key fields:**
  - None required (Windows authentication failures are logged in the Security event log).
- **Windows Event ID(s) & channels:**
  - **Security 4625 (Logon Failure):** 6 events with `LogonType: 3` (Network), `TargetUserName: soclab_nonexistent`, `IpAddress: 10.10.10.50`.
- **Expected Wazuh rule(s):**
  - Built-in: `60122` (Windows logon failure — Event `4625`) on each attempt
  - Custom (`local_rules.xml`): **`100112`** (Level 10 — 5+ failed Windows logons from same `win.eventdata.ipAddress` within 120s)

---

## 5. Wazuh Alert & Screenshot
- **Result:** ``
- **Timestamp (UTC / local):** ``
- **Agent:** ``
- **Rule ID & Level:** ``
- **Rule Description:** ``
- **Key Event Fields Captured:**
  ```text
  ```
- **Screenshot:** ``

---

## 6. Tuning
- **False positives observed:** ``
- **Rule / allowlist adjustments made:** ``
- **Re-test confirmation:** ``

---

## 7. Rollback
- **In-guest cleanup command(s):**
  ```text
  None required on Kali (non-existent username used). If SMB/firewall rules were temporarily opened on Win11-Victim, revert Win11-Victim to win11-agent-installed.
  ```
- **VMware snapshot rollback:** Revert `Win11-Victim` to `win11-agent-installed` so SMB/RDP remain disabled on the baseline
- **Post-rollback check:** ``

---

## 8. Lessons Learned
- ``
