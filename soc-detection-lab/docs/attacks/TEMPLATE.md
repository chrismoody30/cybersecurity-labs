# Attack Write-up Template

> **Safety reminder:** Run every test strictly inside the isolated LabNet VMs (`Win11-Victim` `10.10.10.20` and/or `Kali` `10.10.10.50`). Never run attack tools or payloads on the host PC, and never record passwords, hashes, keys, MAC addresses, or real hostnames in write-ups or screenshots.

---

## 1. Technique & MITRE ATT&CK ID
- **Test #:** `<01..08>`
- **Technique:** `<Technique name>`
- **MITRE ATT&CK ID:** `<Txxxx or Txxxx.xxx>`
- **Tactic:** `<Tactic>`
- **Status:** `Pending`
- **Date Tested:** ``

---

## 2. Goal
`<One-to-two sentences describing why adversaries use this technique and what SOC detection capability this test validates.>`

---

## 3. Command & Where It Runs
- **Executed on:** `<Win11-Victim (10.10.10.20) | Kali (10.10.10.50) | Both>`
- **Privilege level:** `<Standard user | Elevated Administrator | sudo>`
- **Preconditions:** `<Clean snapshot name, required Windows audit policy or service state>`
- **Planned test command (run inside VM only):**
  ```text
  <Atomic Red Team test ID or safe lab command>
  ```

---

## 4. Expected Telemetry
- **Sysmon Event ID(s) & key fields:**
  - `<Event ID + fields>`
- **Windows Event ID(s) & channels:**
  - `<Channel + Event ID>`
- **Expected Wazuh rule(s):**
  - Built-in: `<Parent / built-in rule ID(s)>`
  - Custom (`local_rules.xml`): `<Custom rule ID(s) & level>`

---

## 5. Wazuh Alert & Screenshot
- **Result:** `` *(Fired / Missed / Partial)*
- **Timestamp (UTC / local):** ``
- **Agent:** ``
- **Rule ID & Level:** ``
- **Rule Description:** ``
- **Key Event Fields Captured:**
  ```text
  ```
- **Screenshot:** `../screenshots/<filename>.png` *(redact any sensitive data before publishing)*

---

## 6. Tuning
- **False positives observed:** ``
- **Rule / allowlist adjustments made:** ``
- **Re-test confirmation:** ``

---

## 7. Rollback
- **In-guest cleanup command(s):**
  ```text
  <Cleanup command or "None required">
  ```
- **VMware snapshot rollback:** `<e.g. Revert Win11-Victim to win11-agent-installed>`
- **Post-rollback check:** `<Confirm agent Active and clean baseline restored>`

---

## 8. Lessons Learned
- ``
