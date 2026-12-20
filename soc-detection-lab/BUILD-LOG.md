# SOC Detection Lab: Build Log

**Author:** Chris Moody
**Started:** 2026-12-02
**Updated:** 2026-12-20
**Status:** Phase 1 lockdown complete (all 3 VMs isolated on LabNet, Wazuh passwords rotated). Tests 1–5 all pass (tests 3 and 5 after the 20 Dec `if_sid` fixes); the Kali-side tests 6–8 are next.

A home SOC (Security Operations Center) detection lab: a Wazuh SIEM collecting Sysmon and Windows Security logs from a Windows 11 victim, with Kali Linux as the attacker, all on an isolated virtual network. The goal is to run real attack techniques, detect them with Wazuh, map each detection to MITRE ATT&CK, and write up the results.

---

## 1. Architecture

### Hardware

| Machine | Role | Specs |
|---|---|---|
| Gaming PC (host) | Runs all lab VMs in VMware Workstation 17.6.4 (Phase 1) | i9-12900K, 32 GB RAM, Windows 11 Home |
| Proxmox box | Future permanent home for Wazuh (Phase 2) | 16 GB RAM |
| Home server | **Deliberately excluded.** Runs production home services that shouldn't share hardware with an attack lab, and has only 8 GB RAM | 8 GB RAM |

### Network: "LabNet" (VMware VMnet10)

- **Type:** host-only, 10.10.10.0/24
- **DHCP:** off (every VM has a static IP)
- **NAT/gateway:** none. LabNet has no route to the home LAN or the internet.
- **Host adapter:** 10.10.10.1, so the host browser can reach the Wazuh dashboard. Windows firewall profile: **Public**.

| VM | OS | vCPU / RAM / Disk | LabNet IP | Purpose |
|---|---|---|---|---|
| Wazuh | Ubuntu Server 24.04.5 | 4 / 8 GB / 60 GB | 10.10.10.10 | SIEM: Wazuh 4.14.11 all-in-one (server, indexer, dashboard) |
| Win11-Victim | Windows 11 Enterprise Evaluation | 2 / 4 GB / 64 GB | 10.10.10.20 | Victim endpoint: Sysmon 15.22 + Wazuh agent |
| Kali | Kali Linux 2026.4 | 4 / 2 GB | 10.10.10.50 | Attacker |
| (planned) DC | Windows Server Evaluation | 2 / 4 GB | 10.10.10.5 | Active Directory for AD attack and defend phase |

Each VM got a temporary second NIC on VMware NAT (VMnet8) only for downloads during setup. It is disconnected once setup is done.

```mermaid
flowchart LR
    host["Host PC<br/>10.10.10.1<br/>(Public firewall profile)"]
    subgraph labnet["LabNet: VMnet10 host-only 10.10.10.0/24<br/>no DHCP, no gateway"]
        wazuh["Wazuh SIEM<br/>10.10.10.10"]
        win["Win11-Victim<br/>10.10.10.20<br/>Sysmon + Wazuh agent"]
        kali["Kali attacker<br/>10.10.10.50"]
    end
    host -- "dashboard https / SSH (key only)" --> wazuh
    win -- "agent logs" --> wazuh
    kali -. "attacks (planned)" .-> win
```

---

## 2. Build steps (what was done, in order)

### 2.1 Downloads and integrity checks
- Downloaded the Ubuntu Server 24.04.5 ISO and **verified it against Ubuntu's official SHA256SUMS**.
- Downloaded the Windows 11 Enterprise Evaluation ISO from Microsoft and **verified its SHA-256 against the value Microsoft publishes**.
- Downloaded Sysmon from Microsoft Sysinternals, plus two community configs: **sysmon-modular** (Olaf Hartong, the one in use) and **SwiftOnSecurity sysmon-config** (for comparison).
- Every download is recorded with its hash in `downloads-manifest.csv`.

### 2.2 LabNet (VMnet10)
- Backed up the full VMware network config (registry exports, `vmnetdhcp.conf`, `vmnetnat.conf`, host adapter IPs) **before** making changes.
- Created VMnet10 with `vnetlib64.exe`, then compared before and after snapshots to confirm **only** VMnet10 changed (VMnet0, VMnet1 and VMnet8 were byte-for-byte unchanged).
- Logs: `Backups/vmnet10-create.log`, `Backups/vmnet-before/`, `Backups/vmnet-after/`.

### 2.3 Wazuh VM (fully automated)
- Built from the command line (`vmware-vdiskmanager`, `vmrun`, a hand-written `.vmx`) with an **Ubuntu autoinstall** (cloud-init NoCloud seed ISO).
- The admin password was typed at a hidden local prompt and only a **SHA-512 hash** went into `user-data`. The plaintext never touched a file, a log or a chat.
- Verified: both IPs correct, **SSH key-only** (password login disabled), Secure Boot on, no snaps, UTC with NTP.
- Snapshot `os-installed` taken as a clean rollback point.
- Installed **Wazuh 4.14 all-in-one** (installer checked against its SHA-512).
- Deployed custom rules (`local_rules.xml`); they load cleanly in `wazuh-logtest`.
- **Lockdown:** removed the temporary passwordless sudo used during automation and proved `sudo -n true` now fails.
- **Cleanup:** deleted the `seed/` folder, which held the password hash.

### 2.4 Win11-Victim VM
- Built from the command line with an unattended `autounattend.xml`: local admin `winadmin`, no Microsoft account.
- **TPM:** used the Windows 11 lab-only `LabConfig\BypassTPMCheck` instead of a vTPM. A vTPM requires VM encryption, which would break scripted `vmrun` actions, slow snapshots and complicate the Phase 2 move to Proxmox. Secure Boot stays **on**. This is a documented lab exception for an isolated, disposable victim only.
- Verified: LabNet IP 10.10.10.20.
- **Cleanup:** detached both ISOs, deleted `answer.iso` (Windows Setup stores the password in a reversible form) and removed the setup-only NAT adapter.
- Checked the guest for leftover answer files: `C:\Windows\Panther\unattend.xml` existed, but Windows Setup had already replaced the password with its redaction marker. The file was deleted anyway and the check re-run clean.
- Snapshot `win11-fresh-install` taken with the VM powered off. An earlier snapshot taken **before** cleanup was deleted, so no rollback point holds the answer ISO.
- Installed **Sysmon 15.22** (sysmon-modular, schema 4.91 validated) and the **Wazuh 4.14 agent** (`WazuhSvc`), pointed at 10.10.10.10. The VM has no internet, so the installers were staged on the host and delivered on a small installer disc (`LABAGENTS`); `Install.cmd` was run by hand with the in-guest UAC prompt approved.
- Manager confirmed agent `Win11-Victim` (ID 001) **Active** and Sysmon events arriving (see section 7); installer DVD detached, clean shutdown verified, and powered-off snapshot `win11-agent-installed` taken and verified.

### 2.5 Kali VM
- Using a clone of the Kali 2026.1 VMware image; the original is kept as a clean backup.
- Confirmed **no bridged adapter** (Kali must never touch the home LAN).
- Set `isolation.tools.hgfs.disable = "TRUE"` and `sharedFolder.maxNum = "0"`: no shared folders between the attacker VM and the host.
- Moved the VM out of OneDrive into `C:\Lab\VMs\Kali`, so the attack VM is not synced to cloud storage.
- Changed the default `kali` password, then ran `apt full-upgrade` over the temporary NAT (Kali 2026.4).
- Static LabNet profile with `nmcli`: `10.10.10.50/24` on **eth1**, `ipv4.never-default yes`, no DNS, IPv6 off. Then disconnected NAT (`ethernet0.startConnected = "FALSE"`).
- **Isolation verified:** only eth1 has an address, no default route, `ping 10.10.10.10` works, `nmap -sn 10.10.10.0/24` finds .1, .10, .20 and .50, and `ping 8.8.8.8` returns **"Network is unreachable."**
- Snapshot `kali-clean-baseline` captured and verified (`vmrun listSnapshots`: 1 snapshot).

### 2.6 Phase 1 lockdown (2026-12-15)
- Took powered-off snapshot `wazuh-installed-pre-lockdown` before making any changes to the Wazuh VM.
- Disconnected Wazuh's temporary NAT adapter by setting `ethernet0.startConnected = "FALSE"` in `Wazuh.vmx` (with a `.vmx` backup and 1-line diff). Verified after boot: `ens160` is down, no default route, `ping 8.8.8.8` is unreachable, all 4 Wazuh services (indexer, manager, filebeat, dashboard) are active, and the dashboard remains reachable from the host over LabNet (`10.10.10.10`).
- Rotated all Wazuh indexer **and** API passwords using `wazuh-passwords-tool.sh --api --change-all`; verified `filebeat test output` returned OK; deleted the install bundle holding the old generated passwords.
- **Lesson:** `wazuh-passwords-tool.sh`'s `-au` / `-ap` options require `--api`, otherwise the script only prints its help text without rotating passwords.

---

## 3. Multi-agent workflow

Three AI coding agents worked in parallel, each in its own **lane** (only it may write to its folders), then cross-reviewed each other's work.

| Agent | Lane (built) | Owns |
|---|---|---|
| Claude Code | Wazuh VM, Wazuh install, rule deployment, lockdown | `VMs/Wazuh`, `Scripts/Wazuh-VM` |
| OpenAI Codex | Win11 victim VM, Sysmon and agent scripts | `VMs/Win11`, `Scripts/Win11-VM` |
| Google Antigravity | Documentation, network diagram, attack test plan, draft detection rules; later the Kali VM | `docs/`, `detections/`, Kali VM |

**Coordination:** agents can't message each other directly, so they share state through files: `STATUS.md` (current state, one section per agent), `HANDOFFS.md` (messages addressed to a specific agent), and this build log (history). Every agent reads all three at the start of a session and updates them at the end.

**Shared rules:** no agent touches VMware network settings, the host firewall or Defender/AV, or anything needing admin, without the human approving it. No agent reads `~/.ssh` or any file holding a password or hash. One shared `STATUS.md` where each agent updates only its own section. Context lives in `CLAUDE.md` and `AGENTS.md`.

**Cross-review caught a real bug:** Claude Code reviewed Antigravity's draft rules and found that Wazuh stores Windows paths with doubled backslashes, so rule 100103 (Run key persistence) would never fire and rule 100109's lsass allowlist would never match. It was sent back to Antigravity to fix in its own lane.

---

## 4. Security decisions (and why)

| Decision | Why |
|---|---|
| Host-only LabNet, no DHCP, no gateway | Attack traffic and malware cannot reach the home network or the internet |
| Setup-only NAT adapters, removed after setup | Internet only while installing packages, never during attacks |
| Passwords hashed locally at hidden prompts | Plaintext never stored in files, logs, scripts or AI chats |
| SSH key-only on Wazuh, password SSH disabled | Removes the brute-force target from the SIEM |
| SSH private key moved out of `C:\Lab` into the user's `.ssh` | The reviewer agents run as the same Windows user and could otherwise read it |
| Temporary passwordless sudo removed (Lockdown) | Automation convenience removed once no longer needed, and verified |
| Wazuh admin password kept only on the VM and in a password manager | Other agents can read `C:\Lab`, so no secrets live there |
| Unique lab-only passwords per VM | The victim's credentials are expected to be dumped during testing (T1003.001) |
| No antivirus exclusions on the host | Bitdefender blocked a test script with attack-style strings. All attack content stays inside the VMs. |
| Kali: no bridged adapter, no shared folders, out of OneDrive | Keep the attacker box fully contained |
| `.gitignore` excludes ISOs, VMs, Backups, Keys and any `user-data` | Large files and anything machine-specific or secret stay out of GitHub |
| Win11 TPM bypass | Documented lab exception (see 2.4). Never on a real machine. |

---

## 5. Problems hit and how they were solved

| Problem | Cause | Fix |
|---|---|---|
| `claude` not recognized in PowerShell | Claude Code wasn't installed | Installed with the official installer and added it to PATH |
| VMnet10 script "failed" after `add adapter` | `vnetlib64.exe` is a GUI-type program, so PowerShell didn't wait for it and had no exit code | Script rewritten to wait for each command |
| `vnetlib64` returned exit code 1 | VMware Workstation 17.6.4's `vnetlib64` returns 1 **even on success** | Verify the actual result instead of trusting the exit code |
| Wazuh install step "failed" on first run | PowerShell 5.1 treated `systemd-run`'s stderr notice as an error | Fixed the helper; the re-run attached to the running install instead of starting a second one |
| Win11 stuck at the UEFI Boot Manager | The "press any key to boot from CD" prompt timed out; agent keystrokes didn't reach the VM firmware | Selected the CD-ROM drive by hand and pressed Space |
| Copy-paste into the Win11 VM didn't work | VMware Tools isn't installed on a fresh Windows | Installed VMware Tools |
| Bitdefender blocked `Test-LocalRules.ps1` | The script contained attack-style sample command lines (comsvcs MiniDump, `certutil -urlcache`, `-enc`) | No AV exclusion. Validate rules with **real events inside the VMs** instead. |
| Claude Code session rooted in the wrong folder | It had opened in another project folder | Started a new session rooted at `C:\Lab` |
| Kali VM stored inside OneDrive | Default VMware location was under a OneDrive-synced folder | Moved it to `C:\Lab\VMs\Kali` |
| Kali didn't appear after `vmrun start`, then "VM in use" | The start attempt never opened a window and left a stale lock | Confirmed with `vmrun list` that Kali wasn't running, cancelled the agent's task, then **Take Ownership** |
| Static IP landed on the NAT interface | VMware **regenerates MAC addresses** after "I Moved It," so matching the NIC by its old MAC picked the wrong one | Moved the profile to eth1. The `ping 10.10.10.10` test caught it: always verify with traffic, not names or MACs. |
| Agent couldn't run commands inside Win11 | No WinRM/SMB on a fresh Windows (good), `vmrun` had no authenticated guest session, and computer use won't launch scripts | Agent built an installer disc; the human ran `Install.cmd` and approved UAC |
| Agent 001 disconnected mid-session | Guest ACPI sleep after 16 minutes | Disabled AC standby and hibernation timeouts and captured the no-sleep baseline |
| Custom rules 100103 (Run key) and 100109 (LSASS allowlist) wouldn't match Windows paths | Wazuh 4.14 stores `eventchannel` path values with doubled backslashes (`\\`), but the first draft matched single escaped backslashes | Antigravity changed both rules to use `\\\\` between path segments (matching the built-in Sysmon rules); Claude Code reviewed, validated with `wazuh-analysisd -t` and redeployed |
| Rule redeployment needed root access after lockdown | Temporary `NOPASSWD` sudo had already been removed on the Wazuh VM | Updated `-Step Rules` to copy `local_rules.xml` and `deploy-rules.sh` and run under a single interactive `ssh -t` sudo prompt (backup, `wazuh-analysisd -t`, restart, marker test) |
| First GitHub publish paused during pre-publish review | Staged `BUILD-LOG.md` included home-network details and a talking point that anticipated unfinished SIEM hardening steps | Removed home-network device/service details and split SIEM hardening into done vs. next; re-staged with `Publish-Lab.ps1` (secret scan clean) and opened PR #1 into `main` |
| `wazuh-passwords-tool.sh` only printed help when passed `-au` / `-ap` | The tool's `-au` and `-ap` options require `--api` to be supplied | Re-ran with `--api --change-all` to rotate all indexer and API passwords, verified `filebeat test output` OK, and deleted the install bundle holding old passwords |

---

## 6. Detection plan (from `detections/attack-test-plan.md`)

| # | Technique | MITRE ATT&CK | Write-up |
|---|---|---|---|
| 1 | Encoded PowerShell | T1059.001 | [attacks/01-encoded-powershell.md](attacks/01-encoded-powershell.md) |
| 2 | Scheduled task persistence | T1053.005 | [attacks/02-scheduled-task-persistence.md](attacks/02-scheduled-task-persistence.md) |
| 3 | Registry Run key persistence | T1547.001 | [attacks/03-registry-run-key.md](attacks/03-registry-run-key.md) |
| 4 | Create local account | T1136.001 | [attacks/04-local-account-creation.md](attacks/04-local-account-creation.md) |
| 5 | Clear Windows event logs | T1070.001 | [attacks/05-event-log-clearing.md](attacks/05-event-log-clearing.md) |
| 6 | LSASS memory dump (run last, from a snapshot, Defender off only inside the VM) | T1003.001 | [attacks/06-lsass-memory-access.md](attacks/06-lsass-memory-access.md) |
| 7 | Ingress tool transfer | T1105 | [attacks/07-ingress-tool-transfer-certutil.md](attacks/07-ingress-tool-transfer-certutil.md) |
| 8 | Password guessing / brute force | T1110.001 | [attacks/08-smb-brute-force.md](attacks/08-smb-brute-force.md) |

For each test, record the command run, Sysmon and Windows event IDs produced, Wazuh alert (default or custom rule ID), rule tuning, screenshots, rollback, and lessons learned using [attacks/TEMPLATE.md](attacks/TEMPLATE.md).

---

## 7. Results and follow-up

**Pipeline proven (2026-12-02):** agent `Win11-Victim` (ID 001, agent v4.14.11) is **Active** on the manager, and 109 events arrived in about 20 minutes, including Sysmon Event ID 7 detections. Fixed custom rules are deployed: 14 rules, validated with `wazuh-analysisd -t` before the restart, with a backup of the previous file.

### Detection results · 15 December 2026 (MST)

The session crossed midnight UTC. The linked reports in section 6 use UTC timestamps.

| Test | What arrived | Coverage decision |
|---|---|---|
| 01 PowerShell | 100100 in 991 ms | Passed |
| 02 Task registration | T2a 100101 only among the custom pair. T2b 100102 only. | Both validated separately. Security 4698 needed success auditing, and the provider path bypassed the executable-specific rule. |
| 03 Run value | Built-in 92302 | 100103 missed on precedence. Fix and retest pending. |
| 04 Account | 100104 twice, 100105 once | One creation confirmed by the shared logon session and Security 4720. |
| 05 Application log | 100106 and built-in 63104 twice each | 100107 missed on precedence. System 104 details decode under logFileCleared. Fix and retest pending. |

### Re-run results · 20 December 2026 (UTC)

Both misses were caused by rule precedence: a built-in child claimed the event before the custom rule was tried. Each fix moves the custom rule under that built-in child. `wazuh-logtest` could not replay Windows eventchannel events, so live re-runs were the validation.

| Test | Fix (deployed 20:47 UTC) | Re-run result |
|---|---|---|
| 03 Run value | 100103 re-parented to `if_sid` 92300, 92302. The level-12 siblings 92301 and 92303 were left out so they are not downgraded. | **Passed.** 100103 fired at level 8 at 20:52:25, under a second after Sysmon 13. 92302 no longer appears for this event. |
| 05 Application log | 100107 re-parented to `if_sid` 63104. The description reads `win.logFileCleared.channel`. | **Passed twice.** 100107 fired at level 10 at 20:56:42 and 20:58:14 (channel Application). 100106 fired about 1 s later each time, linked by process ID. 63104 no longer appears for this event. |

The same session validated tuning rule 100120 live: two level-3 alerts for powershell.exe, and no level-15 92213 alerts. Tests 1–5 now all pass.

**SIEM self-audit.** The manager also reported its own sshd, PAM and sudo activity. Separate manager authentication and administrative sessions from victim events by source and timestamp before attributing an alert to a test. Previously indexed alerts survived the local log clear. Complete raw event retention depends on archives being enabled.

**Rollback baseline.** After Test 2 the guest entered ACPI S1 after 16 minutes and VMware suspended it. AC standby and hibernation timeouts were set to zero. The powered-off child snapshot `win11-agent-installed-nosleep` preserves the fix and retains the original baseline. Tests 3–5 reverted to the child. Check agent 001 before each trial.

### Write-up A · False-positive triage

[Four tuning cases](attacks/tuning-false-positives.md) cover 92154, 92910, 92041 and 92213. The 92213 change (child rule 100120, powershell.exe only) was validated live on 20 December. The others still need validation.

### Write-up B: CIS hardening baseline (vulnerability management)
- **What happened:** Wazuh SCA rule **19005** reported "CIS Microsoft Windows 11 Enterprise Benchmark v3.0.0: Score less than 30% (**26**)" for the default Windows 11 install.
- **To do:** pick 5 to 10 failed checks (e.g. password policy, account lockout, audit policy, SMBv1, guest account), fix them with local Group Policy inside the VM, rerun the SCA scan and record the before and after score. Note which checks were skipped on purpose because the VM is an attack target.
- **Evidence to capture:** SCA results before (26%), the policy changes, SCA results after.

### Evidence captured so far
| File | Shows |
|---|---|
| `screenshots/01-agent-active.png` | Wazuh Endpoints: Win11-Victim, 10.10.10.20, Windows 11 Enterprise Evaluation, agent v4.14.11, active |
| `screenshots/03-sysmon-events-flowing.png` | Threat Hunting: 109 events from Win11-Victim, including Sysmon rule 92154 and the SCA rule 19005 |
| `screenshots/04-rule-detail-mitre.png` | Rule 92154 detail: Sysmon Event ID 7, MITRE Scheduled Task (Execution, Persistence, Privilege Escalation) |
| `screenshots/05-kali-isolation.png` | Kali: eth0 down, eth1 10.10.10.50/24, LabNet-only route, ping to Wazuh works |
| `screenshots/06-kali-nmap-no-internet.png` | Kali: nmap finds .1/.10/.20/.50; `ping 8.8.8.8` returns "Network is unreachable" |
| 01-T1059-alert-rule-fields.png | Rule 100100 and timestamps, mapped for publication |

---

## 8. Current status and next steps

**Done**
- [x] ISOs and tools downloaded and hash-verified
- [x] LabNet (VMnet10) created and verified
- [x] Wazuh VM built, hardened, Wazuh 4.14.11 installed, sudo locked down, seed deleted
- [x] Win11-Victim installed, answer ISO deleted, NAT removed
- [x] Docs, network diagram, attack test plan and draft rules written
- [x] Cross-review found the rule path-escaping bug; Antigravity fixed rules 100103 and 100109; Claude Code reviewed and redeployed (14 rules, validated, backed up)
- [x] Win11: VMware Tools, Panther check, snapshot `win11-fresh-install`
- [x] Win11: Sysmon 15.22 (schema 4.91) and Wazuh agent installed; `Win11-Victim (001)` Active; Sysmon events flowing; installer DVD detached; clean shutdown verified; snapshot `win11-agent-installed` captured
- [x] Kali: password changed, updated to 2026.4, static IP on eth1, NAT disconnected, isolation verified, snapshot `kali-clean-baseline`
- [x] Multi-agent coordination files set up (`HANDOFFS.md`, `GEMINI.md`, session protocol in `AGENTS.md`/`CLAUDE.md`)
- [x] GitHub: `Publish-Lab.ps1` pipeline built (allowlist, sanitized examples, PNG metadata strip + redaction, secret scan), staged cleanly, and PR #1 merged into `main` (2026-12-02, commit `e0c4a8c`)
- [x] Phase 1 lockdown (2026-12-15): powered-off snapshot `wazuh-installed-pre-lockdown` taken; Wazuh temporary NAT adapter disconnected (`ethernet0.startConnected = "FALSE"`, verified `ens160` down, no default route, `8.8.8.8` unreachable, 4 services active, dashboard reachable)
- [x] Phase 1 lockdown (2026-12-15): all Wazuh indexer and API passwords rotated with `wazuh-passwords-tool.sh --api --change-all` (`filebeat test output` OK; install bundle with old passwords deleted)
- [x] Attack write-up scaffold created (`docs/attacks/TEMPLATE.md` and `01..08` pre-filled) and Kali key-only SSH runbook drafted (`docs/kali-ssh-runbook.md`, plan only)

- [x] Tests 1–5 run and documented, including two custom misses. No-sleep baseline established.
- [x] 100103 and 100107 fixed (re-parented under the built-in rules) and retested live on 2026-12-20: tests 1–5 all pass. Tuning rule 100120 validated live.

**Next**
- [ ] Snapshot Wazuh as a clean post-lockdown baseline
- [ ] Disable DHCP on `ens160` in Wazuh netplan (defense in depth)
- [ ] Write-up A: tune rule 92154
- [ ] Write-up B: CIS hardening baseline from 26%
- [ ] Tests 6–8 (Kali-based tests deferred)
- [ ] Phase 2: domain controller + AD attacks (password spraying, Kerberoasting)
- [ ] Phase 3: move Wazuh to Proxmox on a lab VLAN

---

## 9. Interview talking points

- Built an isolated SOC lab with a Wazuh SIEM, Sysmon telemetry, a Windows 11 victim and a Kali attacker, with detections mapped to MITRE ATT&CK.
- Automated VM builds end to end (Ubuntu autoinstall, Windows unattended install) and kept secrets out of every file: hashed at hidden prompts, keys outside the working tree.
- Made change control part of the build: backed up the VMware network config, diffed before and after, and proved only the intended network changed.
- Ran three AI agents in parallel with separate lanes and cross-review; one agent caught a rule bug (Windows path escaping in Wazuh) another agent wrote.
- Hardened the SIEM itself: key-only SSH with password login disabled, temporary root access removed and proven gone, internet access cut (NAT NIC disconnected and verified unreachable), and all Wazuh indexer and API passwords rotated with the install bundle deleted.
- Documented deliberate exceptions (TPM bypass on an isolated victim) and why they're safe only in that context.
- Triaged a noisy built-in Sysmon rule (92154) as a likely false positive and planned a narrow tuning rule that still catches malicious scheduled tasks.
- Used Wazuh SCA to baseline the endpoint against the CIS Windows 11 benchmark (26% out of the box) as the starting point for a hardening project.

---

## 10. Repo hygiene before publishing

- Do **not** commit: ISOs, VM folders, `Backups/`, `Keys/`, any `user-data`, `answer.iso`, `autounattend.xml` with real values, or anything from `~/.ssh`.
- Replace any real usernames, hostnames or MAC addresses in screenshots and logs before pushing.
- Run `git log -p` before the first push to make sure no secret is in history.
