# 03 · Registry Run value (T1547.001)

**Pass after fix (re-run 20 December 2026).** The first run missed: custom rule 100103 did not fire and built-in 92302 reported the change at level 6. After the rule was re-parented, a live re-run produced **100103 at level 8**. The evidence establishes the write only. Execution at a subsequent sign-in was outside this test.

| Run (UTC) | Sysmon event | Result |
|---|---|---|
| 16 Dec, about 01:05 | 13, reg.exe sets LabTest in the current user’s Run key | **Miss:** built-in 92302, level 6; no 100103 |
| 20 Dec, 20:52:25 | 13, reg.exe SetValue on the same Run value | **Pass:** 100103, level 8, under a second after the event; 92302 did not fire |

## Why the first run missed, and the fix

The decoder expressed the user hive under HKU. An isolated pattern check matched the Software portion of the decoded path, including its doubled separators. The cause was rule precedence. Built-in 92300 matched the Run path and its child 92302 matched the writer before the later custom branch under 61615 could run.

The fix moved 100103 under the built-in branch: `if_sid` 92300 and 92302. The level-12 siblings 92301 and 92303 were left out on purpose, so they are not downgraded. As a result, 100103 now replaces 92302 as the final alert for this event.

Offline replay could not prove the fix. `wazuh-logtest` decoded the reconstructed Windows events as generic JSON, including a known-good control. The live re-run is the validation.

The same action still produced the separate [92041 false positive](tuning-false-positives.md) on process creation. During the re-run, tuning rule [100120](tuning-false-positives.md) also fired at level 3 for PowerShell’s policy-test file, and 92213 raised no level-15 alerts. After rollback to `win11-agent-installed-nosleep`, agent 001 was Active at 21:00:46 UTC on 20 December. Evidence comes from exported alerts.

**Screenshot:** [re-run alert list: 100103, 92041 and 100120](../../screenshots/03-T1547-retest-100103-100120.png). Times are shown in MST (UTC−7). The description column is cropped before the registry path, so the user SID is left out.