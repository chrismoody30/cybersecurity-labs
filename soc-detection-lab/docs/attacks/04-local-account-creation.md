# 04 · Local account creation (T1136.001)

**Passed.** One local account creation produced two process alerts and one confirmation in Security. All timestamps below are UTC on 16 December 2026.

| Source time | Evidence | Alert time and rule |
|---|---|---|
| 01:25:45.157 | Elevated PowerShell launched net.exe, Sysmon 1 | 01:25:46.356 · **100104**, level 8 |
| 01:25:45.180 | net.exe launched net1.exe, Sysmon 1 | 01:25:46.371 · **100104**, level 8 |
| 01:25:55.093 | Security 4720 confirmed the new account | 01:25:55.743 · **100105**, level 8 |

The interactive prompt explains the roughly ten-second gap. Matching Sysmon `logonId` to Security `subjectLogonId` tied all three events to the same operator session. The parent-child sequence and creation event support counting one action. Group the two process alerts during triage.

Sysmon tagged the processes T1018 (Remote System Discovery). Security 4720 confirms account creation and supports Wazuh’s T1136.001 classification. Built-ins 60109, 60110, 60160 and 60170 also appeared.

Reverting to `win11-agent-installed-nosleep` discarded the temporary account. Agent 001 was Active at 01:34:54 UTC. Evidence comes from the alert review. No published screenshot name was mapped.