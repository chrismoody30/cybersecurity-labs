# Win11-Victim | Detection checks 2–5

## Done

Test 1 (T1059.001) passed on 2026-12-15. Rule 100100 alerted about one second after the event.

## Evidence protocol

Use native Windows tools inside the offline victim. Claude Code controls all VM operations. Record each test window separately. In Wazuh Threat Hunting, capture timestamp, agent.id, rule.id, data.win.system.channel and data.win.system.eventID plus the fields listed below. Crop personal identifiers. Record local event creation and custom alert matches separately. Mark missing positive evidence pending. A query alone cannot generate a positive result.

## Audit policy pre-check

Use an elevated guest console to read effective policy. Look for Success on the relevant rows. These checks make no policy changes.

~~~powershell
# All tests: optional process evidence, Security 4688.
auditpol /get /subcategory:"Process Creation"
# Test 2: Security 4698.
auditpol /get /subcategory:"Other Object Access Events"
# Test 3: Security 4657 also requires a matching Set Value SACL.
auditpol /get /subcategory:"Registry"
# Test 4: Security 4720.
auditpol /get /subcategory:"User Account Management"
# Test 5: inventory only. Security 1102 is generated independently of this switch.
auditpol /get /subcategory:"Other System Events"
~~~

4688 command-line text needs the separate process command-line policy. Sysmon uses its own filters. Confirm channel collection and manager receipt independently. For each positive event compare the local timestamp to the dashboard. Search by agent and event ID first, since other built-in rules may win.

## 2. T1053.005 | Scheduled task

Admin required for the proposed SYSTEM task. Evidence review only. Positive creation step omitted.

- Sysmon 1 for schtasks.exe with a creation command line → 100101. Search `agent.id:"001" AND rule.id:100101`.
- Security 4698 with successful Other Object Access Events auditing → 100102. Search `agent.id:"001" AND rule.id:100102`. Optional Security 4688 corroborates process launch.
- Screenshot the process image and sanitized command line, then the task name on 4698. A launch alone cannot confirm registration.
- Expect missing Sysmon registry events 12/13 for matching svchost.exe writes beneath TaskCache\Tasks, including Actions. The exclusion overrides the include. TaskCache\Tree has separate coverage. Neither creation alert depends on these registry events.
- Cleanup after evidence capture — Claude Code reverts to `win11-agent-installed`.

## 3. T1547.001 | Current-user Run value

Admin required — no. Positive write step omitted. For a real Run value set, expect Sysmon 13 → 100103. Search `agent.id:"001" AND rule.id:100103`. Screenshot data.win.eventdata.targetObject, image and sanitized details. Security 4657 depends on Registry auditing and a matching SACL.

### NEGATIVE CONTROL

Use a separate time window. This value is outside the startup path. Expect zero 100103 matches for this marker. Local Sysmon 13 depends on inclusion. Without a source event the control cannot establish rule selectivity.

~~~powershell
# Write inert data outside startup locations.
New-Item -Path HKCU:\Software\LabAuditCheck -Force | Out-Null
New-ItemProperty -Path HKCU:\Software\LabAuditCheck -Name Marker -Value LabCheck -PropertyType String -Force
~~~

Cleanup after evidence capture — Claude Code reverts to `win11-agent-installed`.

## 4. T1136.001 | Standard local account

Admin required — yes. Confirm the disposable name is unused. Enter a unique temporary value at the hidden prompts only. Leave the account unprivileged.

~~~powershell
# Create a standard local test account interactively.
net user LabAudit25 * /add
~~~

- Security 4720 → 100105 with successful User Account Management auditing. Search `agent.id:"001" AND rule.id:100105`. Screenshot the test account targetUserName and event ID.
- Sysmon 1 for net.exe or net1.exe → 100104. Search `agent.id:"001" AND rule.id:100104`. Capture image and sanitized command line. Security 4688 is supplementary. Verify successful creation independently of process launch.
- Cleanup after evidence capture — Claude Code reverts to `win11-agent-installed`.

## 5. T1070.001 | Log-clear evidence — last in batch

Admin required — yes. Preserve earlier evidence first. Positive clearing step omitted.

- Sysmon 1 for a qualifying wevtutil process → 100106. Search `agent.id:"001" AND rule.id:100106`. Capture image and sanitized command line. Security 4688 is optional.
- Application log clearing produces System 104. Security 1102 concerns clearing the Security log only. Search `agent.id:"001" AND rule.id:100107`. Capture providerName, source channel and affected log name. Distinguish the System event channel from the affected Application log.
- Cleanup after evidence capture — Claude Code reverts to `win11-agent-installed`.