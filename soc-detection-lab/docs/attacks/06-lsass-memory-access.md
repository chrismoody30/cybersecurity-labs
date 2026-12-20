# Test 06 — LSASS Process Access Validation

> **Safety reminder:** Run **last**, strictly inside `Win11-Victim` (`10.10.10.20`) from a clean snapshot, and revert immediately afterward. Never run attack simulations or disable AV on the host PC.

---

## 1. Technique & MITRE ATT&CK ID
- **Test #:** `06`
- **Technique:** OS Credential Dumping: LSASS Memory
- **MITRE ATT&CK ID:** `T1003.001`
- **Tactic:** Credential Access
- **Status:** `Pending`
- **Date Tested:** ``

---

## 2. Goal
Validate detection of unauthorized handle access to `lsass.exe` (Sysmon Event ID 10, custom rule `100109`) and `rundll32.exe` invoking `comsvcs.dll` (Sysmon Event ID 1, custom rule `100108`), while confirming that the doubled-backslash (`\\\\`) allowlist in rule `100109` suppresses benign Windows system / Defender / VMware Tools processes.

---

## 3. Command & Where It Runs
- **Executed on:** `Win11-Victim` (`10.10.10.20`)
- **Privilege level:** Elevated PowerShell inside the VM
- **Preconditions:** Clean `win11-agent-installed` snapshot; run last; note that Windows Defender inside the VM will likely block this test (generating Defender `1116`/`1117` plus Sysmon `1`/`10` telemetry) unless temporarily paused inside the disposable VM only
- **Planned test command (run inside Win11 VM only):**
  - Atomic Red Team reference:
    ```powershell
    Invoke-AtomicTest T1003.001 -TestNumbers 2
    ```

---

## 4. Expected Telemetry
- **Sysmon Event ID(s) & key fields:**
  - **Event ID 1 (Process Creation):** `rundll32.exe` invoking `comsvcs.dll` `MiniDump`.
  - **Event ID 10 (ProcessAccess):** `TargetImage` ending in `\lsass.exe` with a memory-read `GrantedAccess` mask (e.g., `0x1010`, `0x1410`, `0x1438`, `0x143a`, `0x1fffff`) from a non-allowlisted `SourceImage`.
- **Windows Event ID(s) & channels:**
  - **Security 4688:** Process creation for `rundll32.exe` *(if audited)*.
  - **Microsoft-Windows-Windows Defender/Operational 1116 / 1117:** Detection and remediation *(if Defender intercepts)*.
- **Expected Wazuh rule(s):**
  - Built-in: `61603` (Sysmon Event 1), `61612` (Sysmon Event 10)
  - Custom (`local_rules.xml`): **`100108`** (Level 12 — `rundll32.exe` + `comsvcs.dll` MiniDump) and **`100109`** (Level 10 — Non-allowlisted `lsass.exe` ProcessAccess)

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
  ```powershell
  Invoke-AtomicTest T1003.001 -TestNumbers 2 -Cleanup
  ```
  *(Confirm any temporary `.dmp` file in `%TEMP%` is immediately removed.)*
- **VMware snapshot rollback:** Revert `Win11-Victim` to `win11-agent-installed` immediately after capturing evidence
- **Post-rollback check:** ``

---

## 8. Lessons Learned
- ``
