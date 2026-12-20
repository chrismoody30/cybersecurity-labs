# 02 · Scheduled task registration (T1053.005)

**Both custom rules fired, in different trials.** The tests changed both the registration method and audit policy. The comparison shows the dependencies of each detector. It cannot isolate the effect of either change alone.

| Trial and UTC time | Source evidence | Wazuh result |
|---|---|---|
| T2a · Dec 15, 23:54:07.109 | Elevated schtasks.exe creation, Sysmon 1. Other Object Access Events showed No Auditing. | **100101**, level 7 within about a second. Security 4698 was absent, leaving **100102** without input. |
| T2b · Dec 16, 00:03:03 | Register-ScheduledTask registered the task through the provider host. Success auditing produced Security 4698. | **100102**, level 7 within about a second. **100101 missed** because the process named in its condition never ran. |

Security 4698 records registration independently of the client executable. Its coverage depends on enabling successful **Other Object Access Events** auditing, which was off on the baseline. Check effective policy again after rollback.

Built-in 92154 saw taskschd.dll load in schtasks.exe in T2a and WmiPrvSE.exe in T2b. The module load supplies context. It also occurs during normal maintenance. The Sysmon configuration excludes matching svchost.exe writes under TaskCache’s Tasks branch, so registry events 12/13 there are unreliable corroboration. Neither custom detector depends on them.

**Screenshot map, publication pending**

- Logic — `02-T1053-rule-100101-detail-and-related-rules.png`
- T2a — `02a-T1053-auditpol-no-auditing.png`, `02a-T1053-alert-sysmon-fields.png`, `02a-T1053-alert-rule-fields.png`, `02a-T1053-hits-only-100101.png`
- T2b — `02b-T1053-4698-alert-fields.png`, `02b-T1053-4698-alert-rule-fields.png`, `02b-T1053-results-table-100101-vs-100102.png`

After rollback, guest sleep interrupted monitoring. The [build log](../../BUILD-LOG.md) records the replacement baseline.