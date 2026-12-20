# Test 07 — Ingress Tool Transfer via `certutil.exe` (Victim -> Kali HTTP)

> **Safety reminder:** Run strictly inside `Kali` (`10.10.10.50`) and `Win11-Victim` (`10.10.10.20`) over isolated `VMnet10`. Never run attack simulations on the host PC.

---

## 1. Technique & MITRE ATT&CK ID
- **Test #:** `07`
- **Technique:** Ingress Tool Transfer (LOLBin Download via `certutil.exe`)
- **MITRE ATT&CK ID:** `T1105`
- **Tactic:** Command and Control
- **Status:** `Pending`
- **Date Tested:** ``

---

## 2. Goal
Validate detection of Living-off-the-Land remote file retrieval initiated from `Win11-Victim` (`10.10.10.20`) to a Kali lab HTTP server (`10.10.10.50:8000`) using both Sysmon Process Creation (rule `100110`) and Sysmon Network Connection (rule `100111`).

---

## 3. Command & Where It Runs
- **Executed on:** `Kali` (`10.10.10.50`, HTTP server) and `Win11-Victim` (`10.10.10.20`, initiates outbound HTTP TCP `8000` fetch)
- **Privilege level:** Standard user on both VMs
- **Preconditions:** Clean `win11-agent-installed` and `kali-clean-baseline` snapshots; both VMs isolated on `VMnet10`
- **Planned test commands (run inside VMs only):**
  1. **On Kali (`10.10.10.50`):** Serve a harmless text file bound only to LabNet:
     ```bash
     mkdir -p /tmp/lab-http && echo "soc-lab-benign-test" > /tmp/lab-http/test.txt
     python3 -m http.server 8000 --bind 10.10.10.50 --directory /tmp/lab-http
     ```
  2. **On Win11 (`10.10.10.20`):** Mirrors Atomic Red Team `T1105` Test #7 (victim initiates TCP `8000` -> Kali `10.10.10.50`):
     ```powershell
     New-Item -ItemType Directory -Force C:\Temp | Out-Null
     certutil.exe -urlcache -split -f http://10.10.10.50:8000/test.txt C:\Temp\test.txt
     ```

---

## 4. Expected Telemetry
- **Sysmon Event ID(s) & key fields:**
  - **Event ID 1 (Process Creation):** `Image` ending in `\certutil.exe` with `-urlcache` / `-split` and `http://10.10.10.50:8000/...`.
  - **Event ID 3 (NetworkConnect):** `Image` ending in `\certutil.exe`, `DestinationIp: 10.10.10.50`, `DestinationPort: 8000`.
  - **Event ID 11 (FileCreate):** `TargetFilename: C:\Temp\test.txt`.
- **Windows Event ID(s) & channels:**
  - **Security 4688:** Process creation for `certutil.exe` *(if audited)*.
- **Expected Wazuh rule(s):**
  - Built-in: `61603` (Sysmon Event 1), `61605` (Sysmon Event 3)
  - Custom (`local_rules.xml`): **`100110`** (Level 9 — `certutil.exe` remote download flags) and **`100111`** (Level 8 — Outbound network connection by `certutil.exe`)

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
  - On Kali: stop `python3 -m http.server` (`Ctrl+C`) and remove `/tmp/lab-http`.
  - On Win11:
    ```powershell
    Remove-Item -Force C:\Temp\test.txt
    certutil.exe -urlcache -f http://10.10.10.50:8000/test.txt delete
    ```
- **VMware snapshot rollback:** Revert `Win11-Victim` to `win11-agent-installed` if needed
- **Post-rollback check:** ``

---

## 8. Lessons Learned
- ``
