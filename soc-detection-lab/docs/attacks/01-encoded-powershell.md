# 01 · Encoded PowerShell (T1059.001)

**Passed on 15 December 2026.** Agent 001 on Win11-Victim reported a harmless encoded PowerShell invocation. The decoded command printed “lab test”. The parent was PowerShell and the child ran at medium integrity.

| UTC | Evidence |
|---|---|
| 23:39:42.519 | Sysmon process creation, event 1. The child image and encoded command line matched the process rule. |
| 23:39:43.510 | Wazuh parent 61603 led to custom rule **100100**, level 8. |

The interval was **991 ms** from source event to alert. This measures one event, not dashboard refresh latency. The result confirms process telemetry through the manager and indexer to the dashboard. Script Block Logging event 4104 was outside the evidence for this pass.

**Screenshot map** · `01-T1059-alert-sysmon-fields.png` shows process context. `01-T1059-alert-rule-fields.png` shows the rule and timestamps. Publication pending.