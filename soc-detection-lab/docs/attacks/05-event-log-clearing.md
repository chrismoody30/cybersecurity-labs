# 05 · Windows event log clearing (T1070.001)

**Pass after fix (re-run 20 December 2026).** On the first run, 100106 passed twice and 100107 missed twice. After 100107 was re-parented, a live re-run fired **both rules at level 10** twice. Each time, the operator cleared the Application log from an elevated PowerShell session, and the Windows System channel recorded the result.

| UTC | Process evidence (Sysmon 1, wevtutil.exe) | Outcome evidence (System 104) |
|---|---|---|
| 16 Dec, 01:33:49 | **100106**, level 10, about 1 s later | **Miss:** built-in **63104**, level 5; no 100107 |
| 16 Dec, 01:37:45 | **100106**, level 10, about 1 s later | **Miss:** **63104**, level 5; no 100107 |
| 20 Dec, 20:56:42 | **100106**, level 10, at 20:56:43 | **Pass:** **100107**, level 10, channel Application |
| 20 Dec, 20:58:14 | **100106**, level 10, at 20:58:15 | **Pass:** **100107**, level 10, channel Application |

For each run, the process event’s `data.win.eventdata.processId` matched `data.win.logFileCleared.clientProcessId` on event 104. On the re-run, that was a different process ID each time, linking each 100106 alert to its own 100107 alert. The `channel` field identified Application as the affected log. On the re-run, 63104 did not fire, because 100107 now replaces it as the final alert.

## Why 100107 missed, and the fix

The manager followed 60000 → 60007 → 63100 → 63104. That branch took precedence over 100107 under 60000. The decoder detail also matters: event 104 stores the affected channel and client fields under `win.logFileCleared.*`. This event has no `win.eventdata` object.

The fix moved 100107 under 63104 (`if_sid` 63104) and dropped its own event ID and provider checks, which 63104 already makes. The description now reads the channel from `win.logFileCleared.channel`. Offline `wazuh-logtest` replay cannot reproduce Windows events here, so the live re-run is the validation. Security 1102 remains untested.

The SIEM retained indexed alerts after the local clear. Wazuh stores alerts by default. Retaining all received raw events requires archives to be enabled. This evidence cannot reconstruct the erased Application log.

Rollback used `win11-agent-installed-nosleep` after each run. Agent 001 was Active at 01:44:31 UTC on 16 December and at 21:00:46 UTC on 20 December. Evidence comes from exported alerts.

**Screenshot:** [second re-run: 100106 and 100107 at level 10](../../screenshots/05-T1070-retest-100106-100107.png). Times are shown in MST (UTC−7).