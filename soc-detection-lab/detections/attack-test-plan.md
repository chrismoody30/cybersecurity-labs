# SOC Lab Attack & Detection Test Plan

> **Lab Safety Rules (from `AGENTS.md`):**
> - **Never install or run Atomic Red Team or attack tools on the Windows 11 host PC.** All tests below run exclusively inside the isolated **Win11 Victim VM (`10.10.10.20`)** or from the **Kali Linux VM (`10.10.10.50`)** over **VMnet10 ("LabNet")**.
> - Take a clean VMware snapshot of the Win11 Victim VM before running any tests, and run the cleanup step after each test.
> - Confirm the Wazuh VM's temporary NAT adapter (`VMnet8`) is disconnected before beginning simulations.

---

## Prerequisites on the Windows 11 Victim VM (`10.10.10.20`)

Before running the 8 validation tests, verify the following telemetry sources are active and forwarding to Wazuh (`10.10.10.10`):

1. **Sysmon 15.22** installed with `sysmon-modular_sysmonconfig.xml` (or `swiftonsecurity_sysmonconfig-export.xml`), logging to `Microsoft-Windows-Sysmon/Operational`.
2. **Wazuh Agent** enrolled to `10.10.10.10` with `localfile` entries for `Security`, `System`, `Application`, `Microsoft-Windows-Sysmon/Operational`, and `Microsoft-Windows-PowerShell/Operational`.
3. **Windows Advanced Audit Policy** enabled for:
   - Process Creation (`4688`) with command-line auditing
   - Other Object Access Events (`4698` — Scheduled Task Creation)
   - User Account Management (`4720`)
   - Logon Failures (`4625`)
   - PowerShell Script Block Logging (`4104`)

---

## Summary Matrix

| # | Test Scenario | Source | MITRE ATT&CK | Expected Sysmon IDs | Expected Windows IDs | Draft Wazuh Rule(s) |
|---|---|---|---|---|---|---|
| 1 | Encoded PowerShell Execution | Win11 (Atomic) | `T1059.001` | `1` | `4104`, `4688` | `100100` |
| 2 | Scheduled Task Persistence | Win11 (Atomic) | `T1053.005` | `1`, `11` | `4698`, `106` | `100101`, `100102` |
| 3 | Registry Run Key Persistence | Win11 (Atomic) | `T1547.001` | `1`, `13` | `4657` *(if audited)* | `100103` |
| 4 | Local User Account Creation | Win11 (Atomic) | `T1136.001` | `1` | `4720`, `4722` | `100104`, `100105` |
| 5 | Windows Event Log Clearing | Win11 (Atomic) | `T1070.001` | `1` | `1102`, `104` | `100106`, `100107` |
| 6 | LSASS Process Access Validation | Win11 (Atomic) | `T1003.001` | `1`, `10` | `4688`, `1116`/`1117` | `100108`, `100109` |
| 7 | LOLBin Download via `certutil.exe` | Kali + Win11 | `T1105` | `1`, `3`, `11` | `4688` | `100110`, `100111` |
| 8 | Repeated Failed SMB Logons | Kali -> Win11 | `T1110.001` | *(none required)* | `4625` | `100112` |

---

## Test Details

### Test 1 — Encoded PowerShell Execution
- **MITRE ATT&CK:** `T1059.001` (Execution — Command and Scripting Interpreter: PowerShell)
- **Why test it:** Adversaries routinely pass Base64-encoded commands (`-EncodedCommand` / `-enc`) to hide scripts from casual inspection.
- **How to run (inside Win11 VM):**
  - **Atomic Red Team:** `Invoke-AtomicTest T1059.001 -TestNumbers 1` *(or run a harmless encoded `whoami` directly in PowerShell)*:
    ```powershell
    powershell.exe -NoProfile -EncodedCommand dwBoAG8AYQBtAGkA
    ```
  - **Cleanup:** None needed (read-only command).
- **Expected Sysmon Events:**
  - **Event ID 1 (Process Creation):** `Image` ending in `\powershell.exe` (or `\pwsh.exe`), `CommandLine` containing `-EncodedCommand` / `-enc`.
- **Expected Windows Events:**
  - **PowerShell/Operational 4104:** Decoded script block (`whoami`).
  - **Security 4688:** New process `powershell.exe` with encoded arguments.
- **What Wazuh should alert on:**
  - Built-in Sysmon process creation (`61603`) triggering **Draft Rule `100100`** (Level 8 — Encoded PowerShell execution detected).
- **Result:** `[PENDING]`

---

### Test 2 — Scheduled Task Persistence (`schtasks.exe`)
- **MITRE ATT&CK:** `T1053.005` (Persistence — Scheduled Task/Job: Scheduled Task)
- **Why test it:** Creating scheduled tasks via `schtasks.exe /create` is one of the most common persistence techniques on Windows.
- **How to run (inside Win11 VM):**
  - **Atomic Red Team:**
    ```powershell
    Invoke-AtomicTest T1053.005 -TestNumbers 1
    ```
  - **Cleanup:**
    ```powershell
    Invoke-AtomicTest T1053.005 -TestNumbers 1 -Cleanup
    ```
- **Expected Sysmon Events:**
  - **Event ID 1 (Process Creation):** `Image` ending in `\schtasks.exe`, `CommandLine` containing `/create`.
  - **Event ID 11 (FileCreate):** New task XML created under `C:\Windows\System32\Tasks\`.
- **Expected Windows Events:**
  - **Security 4698:** A scheduled task was created (includes `TaskName` and `TaskContent`).
  - **TaskScheduler/Operational 106:** User registered a scheduled task.
- **What Wazuh should alert on:**
  - **Draft Rule `100101`** (Level 7 — Scheduled task creation via `schtasks.exe`, Sysmon Event 1).
  - **Draft Rule `100102`** (Level 7 — Windows Security Event `4698` scheduled task created).
- **Result:** `[PENDING]`

---

### Test 3 — Registry Run Key Persistence
- **MITRE ATT&CK:** `T1547.001` (Persistence — Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder)
- **Why test it:** Writing a value under `...\CurrentVersion\Run` or `RunOnce` causes a binary to execute automatically at user logon.
- **How to run (inside Win11 VM):**
  - **Atomic Red Team:**
    ```powershell
    Invoke-AtomicTest T1547.001 -TestNumbers 1
    ```
  - **Cleanup:**
    ```powershell
    Invoke-AtomicTest T1547.001 -TestNumbers 1 -Cleanup
    ```
- **Expected Sysmon Events:**
  - **Event ID 13 (RegistryEvent Value Set):** `TargetObject` matching `\Software\Microsoft\Windows\CurrentVersion\Run\` (or `RunOnce`).
  - **Event ID 1 (Process Creation):** `reg.exe` or `powershell.exe` modifying the registry key.
- **Expected Windows Events:**
  - **Security 4657:** A registry value was modified *(only if SACL auditing is configured on the key)*.
- **What Wazuh should alert on:**
  - Built-in Sysmon Registry Value Set (`61615`) triggering **Draft Rule `100103`** (Level 8 — Persistence attempt via Windows Run/RunOnce registry key).
- **Result:** `[PENDING]`

---

### Test 4 — Local User Account Creation (`net user /add`)
- **MITRE ATT&CK:** `T1136.001` (Persistence — Create Account: Local Account)
- **Why test it:** Attackers often create backup local accounts to maintain access after initial compromise.
- **How to run (inside Win11 VM, elevated PowerShell):**
  - **Atomic Red Team:**
    ```powershell
    Invoke-AtomicTest T1136.001 -TestNumbers 1
    ```
  - **Cleanup:**
    ```powershell
    Invoke-AtomicTest T1136.001 -TestNumbers 1 -Cleanup
    ```
- **Expected Sysmon Events:**
  - **Event ID 1 (Process Creation):** `Image` ending in `\net.exe` or `\net1.exe`, `CommandLine` containing `user` and `/add`.
- **Expected Windows Events:**
  - **Security 4720:** A user account was created (`TargetUserName`, `SubjectUserName`).
  - **Security 4722:** A user account was enabled.
- **What Wazuh should alert on:**
  - **Draft Rule `100104`** (Level 8 — Local account creation command via `net.exe`/`net1.exe`, Sysmon Event 1).
  - **Draft Rule `100105`** (Level 8 — High-priority lab alert chaining off built-in Wazuh Event `4720` rule `60109`).
- **Result:** `[PENDING]`

---

### Test 5 — Windows Event Log Clearing (`wevtutil`)
- **MITRE ATT&CK:** `T1070.001` (Defense Evasion — Indicator Removal: Clear Windows Event Logs)
- **Why test it:** Clearing event logs is a high-signal defense evasion indicator that should always generate an immediate high-severity SIEM alert.
- **How to run (inside Win11 VM, elevated PowerShell):**
  - **Atomic Red Team:**
    ```powershell
    Invoke-AtomicTest T1070.001 -TestNumbers 1
    ```
    *(Tip: Target a low-impact channel such as `Setup` or `Application` rather than `Sysmon` so detection telemetry keeps flowing.)*
  - **Cleanup:** None required; verify Sysmon and Wazuh agent services remain running.
- **Expected Sysmon Events:**
  - **Event ID 1 (Process Creation):** `Image` ending in `\wevtutil.exe`, `CommandLine` containing `cl` or `clear-log`.
- **Expected Windows Events:**
  - **Security 1102:** The audit log was cleared (when Security log is cleared).
  - **System 104:** The log file was cleared (when System/Application/Setup logs are cleared).
- **What Wazuh should alert on:**
  - **Draft Rule `100106`** (Level 10 — Event log clearing via `wevtutil.exe`, Sysmon Event 1).
  - **Draft Rule `100107`** (Level 10 — Windows Event `1102` or `104` confirming log clearance).
- **Result:** `[PENDING]`

---

### Test 6 — LSASS Process Access Detection Test
- **MITRE ATT&CK:** `T1003.001` (Credential Access — OS Credential Dumping: LSASS Memory)
- **Why test it:** Monitoring unauthorized processes opening handles to `lsass.exe` is one of the highest-value Sysmon detections in a Windows SOC.
- **How to run (inside Win11 VM, elevated PowerShell):**
  - **Atomic Red Team:** Use the official Atomic Red Team test for `comsvcs.dll` MiniDump validation:
    ```powershell
    Invoke-AtomicTest T1003.001 -TestNumbers 2
    ```
    *(Note: Windows Defender will likely block this test on Windows 11—that is expected and still produces valuable Sysmon Event 1/10 and Defender 1116/1117 telemetry.)*
  - **Cleanup:**
    ```powershell
    Invoke-AtomicTest T1003.001 -TestNumbers 2 -Cleanup
    ```
    *(Confirm any temporary `.dmp` file created in `%TEMP%` is immediately deleted.)*
- **Expected Sysmon Events:**
  - **Event ID 1 (Process Creation):** `rundll32.exe` invoking `comsvcs.dll` with `MiniDump`.
  - **Event ID 10 (ProcessAccess):** `TargetImage` ending in `\lsass.exe` with a high-privilege `GrantedAccess` mask (for example `0x1010`, `0x1410`, `0x143a`, or `0x1fffff`) from a non-system `SourceImage`.
- **Expected Windows Events:**
  - **Security 4688:** Process creation for `rundll32.exe` (if enabled).
  - **Windows Defender/Operational 1116 / 1117:** Malware/behavior detected and action taken (if Defender intercepts).
- **What Wazuh should alert on:**
  - **Draft Rule `100108`** (Level 12 — `rundll32.exe` invoking `comsvcs.dll` `MiniDump`, Sysmon Event 1).
  - **Draft Rule `100109`** (Level 10 — Suspicious process handle access to `lsass.exe`, Sysmon Event 10).
- **Result:** `[PENDING]`

---

### Test 7 — LOLBin File Transfer from Kali (`certutil.exe`)
- **MITRE ATT&CK:** `T1105` (Command and Control — Ingress Tool Transfer)
- **Why test it:** Built-in signed Windows utilities ("Living off the Land" binaries) like `certutil.exe` are frequently abused to download second-stage payloads across the network.
- **How to run (Kali `10.10.10.50` + Win11 `10.10.10.20`):**
  1. **On Kali (`10.10.10.50`):** Serve a harmless text file over HTTP on LabNet:
     ```bash
     mkdir -p /tmp/lab-http && echo "soc-lab-benign-test" > /tmp/lab-http/test.txt
     python3 -m http.server 8000 --bind 10.10.10.50 --directory /tmp/lab-http
     ```
  2. **On Win11 (`10.10.10.20`):** Mirrors Atomic Red Team `T1105` Test #7 (`certutil` download):
     ```powershell
     New-Item -ItemType Directory -Force C:\Temp | Out-Null
     certutil.exe -urlcache -split -f http://10.10.10.50:8000/test.txt C:\Temp\test.txt
     ```
  3. **Cleanup:** Stop the Kali HTTP server (`Ctrl+C`), then on Win11 remove `C:\Temp\test.txt` and clear the certutil cache (`certutil.exe -urlcache -f http://10.10.10.50:8000/test.txt delete`).
- **Expected Sysmon Events:**
  - **Event ID 1 (Process Creation):** `Image` ending in `\certutil.exe` with `-urlcache` / `-split`.
  - **Event ID 3 (NetworkConnect):** `Image` ending in `\certutil.exe` connecting to `DestinationIp: 10.10.10.50`, `DestinationPort: 8000`.
  - **Event ID 11 (FileCreate):** `TargetFilename: C:\Temp\test.txt`.
- **Expected Windows Events:**
  - **Security 4688:** Process creation for `certutil.exe`.
- **What Wazuh should alert on:**
  - **Draft Rule `100110`** (Level 9 — `certutil.exe` invoked with remote URL download flags, Sysmon Event 1).
  - **Draft Rule `100111`** (Level 8 — Outbound network connection initiated by `certutil.exe`, Sysmon Event 3).
- **Result:** `[PENDING]`

---

### Test 8 — Repeated Failed SMB Logons from Kali (Brute-Force Burst)
- **MITRE ATT&CK:** `T1110.001` (Credential Access — Brute Force: Password Guessing)
- **Why test it:** Detecting rapid authentication failures from a single host is a foundational SOC correlation rule.
- **How to run (from Kali `10.10.10.50` -> Win11 `10.10.10.20`):**
  - First, confirm TCP 445 visibility on LabNet:
    ```bash
    nmap -sT -Pn -p 135,139,445,3389 10.10.10.20
    ```
  - Then send 6 failed SMB logon attempts against a **non-existent test username** (`soclab_nonexistent`) so real local accounts are never locked out:
    ```bash
    for i in 1 2 3 4 5 6; do
      smbclient -L //10.10.10.20 -U "soclab_nonexistent%WrongPass${i}!" -m SMB3 --timeout=5 >/dev/null 2>&1
    done
    ```
  - **Cleanup:** None required (non-existent account; no state changed on Win11).
- **Expected Sysmon Events:**
  - None required (Windows authentication failures are logged in the Security channel rather than Sysmon).
- **Expected Windows Events:**
  - **Security 4625 (Logon Failure):** 6 events with `LogonType: 3` (Network), `TargetUserName: soclab_nonexistent`, `IpAddress: 10.10.10.50`.
- **What Wazuh should alert on:**
  - Built-in Wazuh Windows logon failure (`60122`) on each individual attempt.
  - **Draft Rule `100112`** (Level 10 — Correlated alert when 5 or more Windows logon failures occur from the same source IP within 120 seconds).
- **Result:** `[PENDING]`
