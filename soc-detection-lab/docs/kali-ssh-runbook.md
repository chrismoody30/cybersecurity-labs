# Runbook: Key-Only SSH on Kali Bound to `10.10.10.50` Only

> **PLAN ONLY — DO NOT EXECUTE WITHOUT USER APPROVAL.**
> This document is a design and step-by-step plan so Claude Code (or the user) can optionally drive Kali-side LabNet tests over key-only SSH later without passing passwords through `vmrun`. No changes have been applied to the Kali VM.

---

## 1. Objective & Security Guardrails
- Enable OpenSSH (`sshd`) on the Kali VM (`10.10.10.50`) so the host (`10.10.10.1`) can run controlled Kali-side test commands non-interactively over LabNet.
- **Strict network binding:** `sshd` listens **only** on `10.10.10.50:22` (`AddressFamily inet`, never `0.0.0.0` or `::`).
- **Key-only authentication:** Password login, keyboard-interactive auth, and root SSH login are disabled.
- **Separate key outside `C:\Lab`:** Store the dedicated Kali private key in `%USERPROFILE%\.ssh\lab\kali_ed25519` (separate from Wazuh's key; ACL restricted to current user, `SYSTEM`, and `Administrators`). Never place private keys inside `C:\Lab`.
- **No broad passwordless `sudo`:** Keep `kali`'s `sudo` password-protected (use `ssh -t` when elevated commands like `nmap -sn` are needed, or avoid `sudo` for unprivileged tests like `python3 -m http.server` and `smbclient`).
- **Preserve isolation:** Kali's NAT adapter (`ethernet0`) stays disconnected (`startConnected = "FALSE"`). `openssh-server` is already included in Kali VMware images, so no internet access is required.

---

## 2. Prerequisites
1. Confirm `kali-clean-baseline` snapshot exists (remains the SSH-disabled rollback point).
2. Confirm Kali is air-gapped on `VMnet10` (`eth0` DOWN, `eth1` = `10.10.10.50/24`, no default route).
3. Verify `openssh-server` is installed inside Kali (`dpkg -s openssh-server`).

---

## 3. Execution Plan (When Approved)

### Step 1 — Generate a Dedicated Host Key Pair (Host PC, outside `C:\Lab`)
User runs (or approves Claude Code running) in PowerShell on the host:
1. Ensure `%USERPROFILE%\.ssh\lab\` exists with strict ACLs (current user, `SYSTEM`, `Administrators` only).
2. Generate a dedicated ED25519 key pair for Kali:
   - Private key: `%USERPROFILE%\.ssh\lab\kali_ed25519`
   - Public key: `%USERPROFILE%\.ssh\lab\kali_ed25519.pub`
   - Comment: `kali@soc-lab`
3. Verify `icacls` on the private key and directory before continuing.

### Step 2 — Configure Hardened `sshd` Inside Kali (Kali Console — Manual)
Run locally in the Kali console (never pass the Kali password via `vmrun`):

1. **Install the public key** (copy only the single-line `.pub` content into `~/.ssh/authorized_keys`):
   ```bash
   mkdir -p ~/.ssh && chmod 700 ~/.ssh
   # Append the contents of kali_ed25519.pub into ~/.ssh/authorized_keys, then lock permissions:
   chmod 600 ~/.ssh/authorized_keys
   ```
2. **Regenerate SSH host keys** so the VM does not reuse default prebuilt image host keys:
   ```bash
   sudo rm -f /etc/ssh/ssh_host_*
   sudo dpkg-reconfigure openssh-server
   ```
3. **Create a drop-in hardening config** at `/etc/ssh/sshd_config.d/99-labnet-hardening.conf`:
   ```ini
   # SOC Lab: bind strictly to LabNet static IP, key-only auth
   AddressFamily inet
   ListenAddress 10.10.10.50
   PermitRootLogin no
   PubkeyAuthentication yes
   AuthenticationMethods publickey
   PasswordAuthentication no
   KbdInteractiveAuthentication no
   AllowUsers kali
   AllowTcpForwarding no
   X11Forwarding no
   ```
4. **Validate config and start `ssh`:**
   ```bash
   sudo sshd -t
   sudo systemctl enable --now ssh
   ```
5. **(Optional defense in depth)** Restrict TCP `22` via `nftables` or `ufw` inside Kali so only the host LabNet adapter (`10.10.10.1`) can reach `10.10.10.50:22` (blocking `Win11-Victim` `10.10.10.20` from even probing Kali SSH).

---

## 4. Verification Checklist (Before Taking Snapshot)
1. **On Kali — confirm listener binding:**
   ```bash
   sudo ss -tlnp | grep :22
   ```
   Expected: **only** `10.10.10.50:22` (no `0.0.0.0:22`, no `[::]:22`).
2. **From Host (`10.10.10.1`) — confirm key-only login succeeds:**
   ```powershell
   & 'C:\Windows\System32\OpenSSH\ssh.exe' -F NUL `
     -i "$env:USERPROFILE\.ssh\lab\kali_ed25519" `
     -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=10 `
     -o StrictHostKeyChecking=accept-new `
     -o "UserKnownHostsFile=$env:USERPROFILE\.ssh\lab\known_hosts" `
     kali@10.10.10.50 'hostname; ip -br a'
   ```
   Expected: returns `kali` and `eth1 UP 10.10.10.50/24` (with `eth0 DOWN`).
3. **From Host — confirm password auth is rejected:**
   ```powershell
   & 'C:\Windows\System32\OpenSSH\ssh.exe' -F NUL `
     -o PubkeyAuthentication=no -o PreferredAuthentications=password `
     -o BatchMode=yes -o ConnectTimeout=10 `
     -o "UserKnownHostsFile=$env:USERPROFILE\.ssh\lab\known_hosts" `
     kali@10.10.10.50 'id'
   ```
   Expected: fails immediately with `Permission denied (publickey)`.
4. **From Kali — re-confirm LabNet isolation:** `ping -c 2 8.8.8.8` still returns `Network is unreachable`.

---

## 5. Snapshot & Rollback
- **New snapshot (when executed):** Cleanly power off Kali and take a second snapshot `kali-ssh-baseline` (keep `kali-clean-baseline` untouched as the SSH-off fallback).
- **Rollback:** Either revert Kali to `kali-clean-baseline`, or inside Kali run:
  ```bash
  sudo systemctl disable --now ssh
  sudo rm -f /etc/ssh/sshd_config.d/99-labnet-hardening.conf ~/.ssh/authorized_keys
  ```
