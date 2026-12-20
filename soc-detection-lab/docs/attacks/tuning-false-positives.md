# Tuning false positives · 15 December 2026

These four cases illustrate how a true observation can lead to an incorrect conclusion. One proposal (100120) was validated live on 20 December 2026. The others await validation.

## 92154 · Task Scheduler library loads

Sysmon 7 recorded taskschd.dll in routine MoUsoCoreWorker and svchost activity. The same level-4 rule also caught both [scheduled task trials](02-scheduled-task-persistence.md), including the provider-host path missed by 100101. Preserve coverage for schtasks.exe and WmiPrvSE.exe. Compare repeat maintenance events by image, parent and time before reducing noise. A library load alone cannot establish registration.

## 92910 · OneDrive process access

A level-12 alert identified OneDrive.exe accessing Explorer from a user-writable AppData installation. The reviewed activity was consistent with the sync client. Sysmon 10 carries no image hash or signature. Correlate process creation (1) and image load (7) to verify the relevant binary and signer before considering an exception. A trusted-looking path alone is insufficient.

Mapped capture pending publication — `triage-92910-onedrive-fp.png`.

## 92041 · Registry command mistaken for Base64

During [Test 3](03-registry-run-key.md), the level-10 heuristic flagged the plain reg add command line on Sysmon 1. The data was a calculator executable path. The encoding inference was false even though the registry change was real. Identify the matching substring before adjusting the heuristic. Keep the separate registry detection in scope.

## 92213 · PowerShell policy probes

Sysmon 11 observed temporary files beginning with `__PSScriptPolicyTest` during normal PowerShell startup. The parent rule raised level 15. Child rule **100120** keeps a level-3 alert, and drops the level-15 one, only when all three conditions match:

- the image is exactly `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`;
- the file is directly in a user’s `AppData\Local\Temp` directory;
- the filename matches `__PSScriptPolicyTest_` plus the exact random-name pattern.

**Validated live on 20 December 2026.** The rule was deployed, and during the [Test 3](03-registry-run-key.md) re-run it fired twice at level 3, at 20:52:19 and 20:56:15 UTC. Both alerts were for powershell.exe. On that day, 92213 raised no level-15 alerts, so nothing else was suppressed. Before deployment, a host-side pattern check matched all four PowerShell samples and did not match the recorded sdiagnhost.exe event. The sdiagnhost.exe case has not been re-tested live, because `wazuh-logtest` could not replay Windows events here.

The same naming pattern appeared under sdiagnhost.exe. It intentionally stays at 92213 level 15, because that host ran the payload in the Follina execution chain (CVE-2022-30190, msdt → sdiagnhost). A matching filename alone cannot establish the creator’s intent. 100120 must stay limited to powershell.exe.

**Screenshot:** [100120 at level 3 in the Test 3 re-run](../../screenshots/03-T1547-retest-100103-100120.png).