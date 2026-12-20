<#
.SYNOPSIS
    Builds the "Wazuh" Ubuntu Server 24.04 VM for the SOC lab entirely from the command line,
    using VMware Workstation 17.6.4 (vmware-vdiskmanager, vmrun) and an Ubuntu autoinstall seed.

.DESCRIPTION
    Run one step at a time, in this order:

      -Step Prepare   Folders, SSH key (C:\Lab\Keys), 60 GB disk, copy Wazuh.vmx into the VM folder.
      -Step Seed      INTERACTIVE. Prompts (hidden) for the admin password twice, makes a SHA-512
                      crypt hash with Git's openssl (password goes over stdin, never to a file,
                      argument or log), renders user-data from the template and builds cidata.iso
                      (volume label CIDATA) with Windows' built-in IMAPI2 - no extra tools.
      -Step Start     Powers on the VM in the Workstation window. Ubuntu asks once on the console:
                      "Continue with autoinstall? (yes|no)" - type yes. Install ends with power-off.
      -Step Finalize  VM must be off. Removes both CD-ROMs (ISOs) from the .vmx and powers it on.
      -Step Verify    Waits for SSH on 10.10.10.10, logs in with the key, runs hostname and ip -br a,
                      and checks both addresses are present.
      -Step Snapshot  VMware snapshot "os-installed" (rollback point before Wazuh).
      -Step InstallWazuh  Copies install-wazuh.sh to the VM and runs it as a transient systemd
                      unit (survives SSH drops); waits for it and prints a password-free summary.
      -Step Rules     INTERACTIVE (run in a terminal). Builds local_rules.xml = local_rules.server.xml +
                      detections\local_rules-draft.xml (read only), checks duplicate IDs, copies it and
                      deploy-rules.sh to the VM, then runs deploy-rules.sh with sudo (you type socadmin's
                      sudo password): parent-ID check, timestamped backup, install, wazuh-analysisd -t,
                      restart only if valid (else restore backup), logtest marker, agent list.
      -Step Lockdown  Removes the temporary NOPASSWD sudoers file and proves "sudo -n true" fails.

    Files used (all under C:\Lab):
      C:\Lab\Scripts\Wazuh-VM\Wazuh.vmx               commented VM config (source of the VM's .vmx)
      C:\Lab\Scripts\Wazuh-VM\user-data.template.yaml autoinstall template (placeholders, no secrets)
      C:\Lab\Scripts\Wazuh-VM\meta-data               NoCloud meta-data
      C:\Lab\VMs\Wazuh\                               the VM (Wazuh.vmx, Wazuh.vmdk, seed\)
      %USERPROFILE%\.ssh\lab\wazuh_ed25519(.pub), known_hosts
                                                      SSH key pair + pinned host key, OUTSIDE C:\Lab,
                                                      ACL limited to your account

    Never stores the plaintext password. The rendered user-data (with the HASH) lives only in
    C:\Lab\VMs\Wazuh\seed\, not in this Scripts folder. No admin rights needed.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Prepare', 'Seed', 'Start', 'Finalize', 'Verify',
                                       'Snapshot', 'InstallWazuh', 'Rules', 'Lockdown')]
    [string]$Step,
    [string]$AdminUser = 'socadmin'
)

$ErrorActionPreference = 'Stop'

# ---- Paths and constants ---------------------------------------------------------------------
$VmwareDir   = 'C:\Program Files (x86)\VMware\VMware Workstation'
$Vmrun       = Join-Path $VmwareDir 'vmrun.exe'
$VDiskMgr    = Join-Path $VmwareDir 'vmware-vdiskmanager.exe'
$OpenSsl     = 'C:\Program Files\Git\mingw64\bin\openssl.exe'
$SshExe      = 'C:\Windows\System32\OpenSSH\ssh.exe'
$SshKeygen   = 'C:\Windows\System32\OpenSSH\ssh-keygen.exe'

$ScriptDir   = $PSScriptRoot                      # C:\Lab\Scripts\Wazuh-VM
$VmDir       = 'C:\Lab\VMs\Wazuh'
$Vmx         = Join-Path $VmDir 'Wazuh.vmx'
$Vmdk        = Join-Path $VmDir 'Wazuh.vmdk'
$SeedDir     = Join-Path $VmDir 'seed'
$SeedContent = Join-Path $SeedDir 'content'       # exactly user-data + meta-data go in the ISO
$SeedIso     = Join-Path $SeedDir 'cidata.iso'
# SSH key pair lives OUTSIDE C:\Lab (in your profile), so tools and agents that are given the
# lab folder never see the private key. ACL: you + SYSTEM (+ Administrators via ssh-keygen).
$KeyDir      = Join-Path $env:USERPROFILE '.ssh\lab'
$KeyFile     = Join-Path $KeyDir 'wazuh_ed25519'
$KnownHosts  = Join-Path $KeyDir 'known_hosts'
$LabIp       = '10.10.10.10'

function Test-VmRunning {
    # vmrun list prints the .vmx path of every running VM.
    $list = & $Vmrun -T ws list
    return [bool]($list | Where-Object { $_.Trim() -ieq $Vmx })
}

# ---- SSH/SCP helpers for steps after Verify (host key already pinned by Verify) --------------
$ScpExe  = 'C:\Windows\System32\OpenSSH\scp.exe'
# BatchMode: never prompt. StrictHostKeyChecking=yes: only the host key pinned during Verify.
# ServerAliveInterval: detect a dead connection instead of hanging.
$SshOpts = @('-i', $KeyFile, '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10',
             '-o', 'StrictHostKeyChecking=yes', '-o', "UserKnownHostsFile=$KnownHosts",
             '-o', 'ServerAliveInterval=15')

function Invoke-Lab([string]$Command, [switch]$AllowFail) {
    # Runs one shell command on the Wazuh VM as socadmin; returns its output lines.
    # Windows PowerShell 5.1 turns a native program's stderr into an error record, which
    # $ErrorActionPreference='Stop' makes fatal (e.g. systemd-run's "Running as unit" notice).
    # So stderr is captured with 'Continue' and success is judged by the exit code only.
    $eap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try     { $out = & $SshExe @SshOpts "$AdminUser@$LabIp" $Command 2>&1 | ForEach-Object { "$_" } }
    finally { $ErrorActionPreference = $eap }
    if ($LASTEXITCODE -ne 0 -and -not $AllowFail) { $out | Write-Host; throw "Remote command failed ($LASTEXITCODE): $Command" }
    return $out
}

function Send-Lab([string]$Local, [string]$Remote) {
    # Copies one local file to the VM over SCP (same key, same pinned host key).
    & $ScpExe @SshOpts -q $Local "${AdminUser}@${LabIp}:$Remote"
    if ($LASTEXITCODE -ne 0) { throw "scp failed ($LASTEXITCODE): $Local" }
}

function Wait-LabSsh([int]$Minutes = 5) {
    # Waits until TCP 22 answers on the LabNet address.
    $deadline = (Get-Date).AddMinutes($Minutes)
    do {
        $up = (Test-NetConnection $LabIp -Port 22 -WarningAction SilentlyContinue).TcpTestSucceeded
        if (-not $up) { Start-Sleep 10 }
    } until ($up -or (Get-Date) -gt $deadline)
    if (-not $up) { throw "No SSH on ${LabIp}:22 after $Minutes minutes." }
}

function Write-Utf8NoBomLf([string]$Path, [string]$Text) {
    # cloud-init needs "#cloud-config" as the very first bytes: no BOM, Unix line endings.
    $Text = $Text -replace "`r`n", "`n"
    [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding($false)))
}

switch ($Step) {

# ==== PREPARE ===================================================================================
'Prepare' {
    if (Test-Path $Vmx) { if (Test-VmRunning) { throw 'Wazuh VM is running - not touching it.' } }
    foreach ($d in $VmDir, $SeedContent, $KeyDir) { New-Item -ItemType Directory -Force -Path $d | Out-Null }

    # -- SSH key pair for key-only login. No passphrase so scripted checks can log in;
    #    protected instead by an ACL that only your Windows account (and SYSTEM) can read.
    if (-not (Test-Path $KeyFile)) {
        # PowerShell 5.1 drops a bare "" argument; '""' reaches ssh-keygen as an empty passphrase.
        & $SshKeygen -q -t ed25519 -N '""' -C "$AdminUser@wazuh-lab" -f $KeyFile
        if ($LASTEXITCODE -ne 0) { throw "ssh-keygen failed ($LASTEXITCODE)" }
    }
    # Remove inherited permissions (C:\ grants Authenticated Users access to new folders) and
    # grant only you + SYSTEM. Windows OpenSSH refuses private keys others can read.
    $me = "$env:USERDOMAIN\$env:USERNAME"
    & icacls.exe $KeyDir /inheritance:r /grant:r "${me}:(OI)(CI)F" "SYSTEM:(OI)(CI)F" | Out-Null
    & icacls.exe $KeyFile /inheritance:r /grant:r "${me}:F" "SYSTEM:F" | Out-Null

    # -- 60 GB virtual disk, single growable file (-t 0). vdiskmanager only knows
    #    ide/buslogic/lsilogic and says to pass lsilogic for other controllers (NVMe here).
    if (-not (Test-Path $Vmdk)) {
        & $VDiskMgr -c -s 60GB -a lsilogic -t 0 $Vmdk
        if ($LASTEXITCODE -ne 0) { throw "vmware-vdiskmanager failed ($LASTEXITCODE)" }
    }

    # -- VM configuration: copy the commented reference .vmx into the VM folder.
    Copy-Item -LiteralPath (Join-Path $ScriptDir 'Wazuh.vmx') -Destination $Vmx -Force
    Write-Host "Prepared: $VmDir (disk, vmx) and key $KeyFile"
}

# ==== SEED (interactive) ========================================================================
'Seed' {
    # -- Self-test: hashing over stdin must give the same result as passing the text as an
    #    argument (catches stray CR/LF bytes). Uses a dummy value, not your password.
    function Get-Sha512Crypt([string]$Plain, [string]$Salt) {
        # Starts openssl with redirected stdin so the password is never a command-line argument
        # (visible in process lists) and never touches disk. "\n" is written explicitly, no CR.
        $psi = New-Object Diagnostics.ProcessStartInfo
        $psi.FileName = $OpenSsl
        $psi.Arguments = 'passwd -6 -stdin' + $(if ($Salt) { " -salt $Salt" } else { '' })
        $psi.UseShellExecute = $false
        $psi.RedirectStandardInput = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $p = [Diagnostics.Process]::Start($psi)
        $p.StandardInput.Write($Plain + "`n")
        $p.StandardInput.Close()
        $out = $p.StandardOutput.ReadToEnd().Trim()
        $p.WaitForExit()
        if ($p.ExitCode -ne 0 -or $out -notmatch '^\$6\$[^$]+\$[./0-9A-Za-z]{86}$') { throw 'openssl passwd failed' }
        return $out
    }
    $viaArg   = (& $OpenSsl passwd -6 -salt 'selftest12' 'dummy-value').Trim()
    $viaStdin = Get-Sha512Crypt 'dummy-value' 'selftest12'
    if ($viaArg -ne $viaStdin) { throw 'Self-test failed: stdin hashing differs from argument hashing.' }

    # -- Ask for the password twice, hidden. Kept as SecureString until the moment of hashing.
    Write-Host "Set the password for '$AdminUser' on the Wazuh VM (min 12 characters)."
    $s1 = Read-Host -AsSecureString 'Password'
    $s2 = Read-Host -AsSecureString 'Repeat password'
    $b1 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s1)
    $b2 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s2)
    try {
        $p1 = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b1)
        $p2 = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b2)
        if ($p1 -cne $p2)         { throw 'Passwords do not match. Nothing written.' }
        if ($p1.Length -lt 12)    { throw 'Password shorter than 12 characters. Nothing written.' }
        if ($p1 -match '[\r\n]')  { throw 'Password contains a line break. Nothing written.' }
        $hash = Get-Sha512Crypt $p1 $null      # random salt chosen by openssl
    }
    finally {
        # Wipe the unmanaged copies and drop the managed strings.
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b1)
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b2)
        Remove-Variable p1, p2 -ErrorAction SilentlyContinue
        $s1.Dispose(); $s2.Dispose()
    }

    # -- Render user-data from the template. String.Replace is literal: the "$" signs in the
    #    hash are not treated as regex substitutions.
    $pub = (Get-Content -LiteralPath "$KeyFile.pub" -Raw).Trim()
    $ud  = (Get-Content -LiteralPath (Join-Path $ScriptDir 'user-data.template.yaml') -Raw)
    $ud  = $ud.Replace('__ADMIN_USER__', $AdminUser).Replace('__PASSWORD_HASH__', $hash).Replace('__SSH_PUBKEY__', $pub)
    if ($ud -match '__[A-Z_]+__') { throw 'Unfilled placeholder left in user-data.' }
    New-Item -ItemType Directory -Force -Path $SeedContent | Out-Null
    Get-ChildItem $SeedContent -File | Remove-Item -Force
    Write-Utf8NoBomLf (Join-Path $SeedContent 'user-data') $ud
    Write-Utf8NoBomLf (Join-Path $SeedContent 'meta-data') (Get-Content (Join-Path $ScriptDir 'meta-data') -Raw)

    # -- Build cidata.iso with IMAPI2 (built into Windows). ISO9660 + Joliet; Linux reads the
    #    Joliet names, so "user-data"/"meta-data" keep their exact spelling. Label CIDATA is how
    #    cloud-init's NoCloud datasource finds the seed.
    if (-not ('IsoStreamWriter' -as [type])) {
        Add-Type -TypeDefinition @'
using System; using System.IO; using System.Runtime.InteropServices.ComTypes;
public static class IsoStreamWriter {
    // Copies the IStream that IMAPI2 returns into a file, block by block.
    public static void Save(object comStream, string path, int blockSize, int totalBlocks) {
        IStream s = (IStream)comStream;
        byte[] buf = new byte[blockSize];
        using (FileStream fs = File.Create(path)) {
            for (int i = 0; i < totalBlocks; i++) { s.Read(buf, blockSize, IntPtr.Zero); fs.Write(buf, 0, blockSize); }
        }
    }
}
'@
    }
    $fsi = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
    $fsi.FileSystemsToCreate = 3          # 1 = ISO9660, 2 = Joliet
    $fsi.VolumeName = 'CIDATA'
    $fsi.Root.AddTree($SeedContent, $false)   # $false = add the folder's contents, not the folder
    $img = $fsi.CreateResultImage()
    [IsoStreamWriter]::Save($img.ImageStream, $SeedIso, $img.BlockSize, $img.TotalBlocks)
    Write-Host "Seed ISO written: $SeedIso"
    Write-Host 'user-data contains only the SHA-512 hash. The password was not stored anywhere.'
}

# ==== START =====================================================================================
'Start' {
    foreach ($f in $Vmx, $Vmdk, $SeedIso) { if (-not (Test-Path $f)) { throw "Missing $f - run Prepare/Seed first." } }
    if (Test-VmRunning) { throw 'Wazuh VM is already running.' }
    # "gui" opens the VM in the Workstation window so the one-time "yes" can be typed.
    & $Vmrun -T ws start $Vmx gui
    if ($LASTEXITCODE -ne 0) { throw "vmrun start failed ($LASTEXITCODE)" }
    Write-Host 'Started. On the VM console, answer "Continue with autoinstall? (yes|no)" with: yes'
    Write-Host 'The VM powers itself off when the install is complete.'
}

# ==== FINALIZE ==================================================================================
'Finalize' {
    if (Test-VmRunning) { throw 'VM still running - wait for the installer to power it off.' }
    # Back up the .vmx, then drop every sata0:0 / sata0:1 line (both CD-ROMs and their ISO paths).
    Copy-Item $Vmx "$Vmx.before-finalize" -Force
    $lines = Get-Content -LiteralPath $Vmx | Where-Object { $_ -notmatch '^\s*sata0:[01]\.' }
    # Write back as UTF-8 WITHOUT a byte-order mark (PS 5.1's -Encoding UTF8 would add one).
    [IO.File]::WriteAllLines($Vmx, [string[]]$lines, (New-Object Text.UTF8Encoding($false)))
    if (Select-String -LiteralPath $Vmx -Pattern '\.iso"' -Quiet) { throw 'An ISO path is still in the .vmx' }
    Write-Host 'Both CD-ROMs removed from the .vmx. Powering on from disk...'
    & $Vmrun -T ws start $Vmx gui
    if ($LASTEXITCODE -ne 0) { throw "vmrun start failed ($LASTEXITCODE)" }
}

# ==== VERIFY ====================================================================================
'Verify' {
    # Wait up to 5 minutes for TCP 22 on the LabNet address.
    $deadline = (Get-Date).AddMinutes(5)
    do {
        $up = (Test-NetConnection $LabIp -Port 22 -WarningAction SilentlyContinue).TcpTestSucceeded
        if (-not $up) { Start-Sleep 10 }
    } until ($up -or (Get-Date) -gt $deadline)
    if (-not $up) { throw "No SSH on ${LabIp}:22 after 5 minutes." }

    # Key-only login. accept-new pins the host key on first contact in ~\.ssh\lab\known_hosts.
    # BatchMode=yes: never fall back to a password prompt.
    $out = & $SshExe -i $KeyFile -o BatchMode=yes -o ConnectTimeout=10 `
        -o StrictHostKeyChecking=accept-new -o "UserKnownHostsFile=$KnownHosts" `
        "$AdminUser@$LabIp" 'hostname; ip -br a'
    if ($LASTEXITCODE -ne 0) { throw "SSH login failed ($LASTEXITCODE)" }
    $out | ForEach-Object { Write-Host $_ }

    # Both addresses must be there: static LabNet and a DHCP address from VMware NAT (VMnet8).
    $hasLab = $out -match '\s10\.10\.10\.10/24'
    $hasNat = $out -match '\s192\.168\.75\.\d+/24'
    if (-not $hasLab) { throw 'ip -br a does not show 10.10.10.10/24' }
    if (-not $hasNat) { throw 'ip -br a does not show a 192.168.75.x (NAT) address' }
    Write-Host 'VERIFIED: SSH with key works and both addresses are present.'
}

# ==== SNAPSHOT ==================================================================================
'Snapshot' {
    # Clean OS rollback point. Taken powered off so no 8 GB memory image is saved.
    if (Test-VmRunning) {
        Invoke-Lab 'sudo systemctl poweroff' -AllowFail | Out-Null
        $deadline = (Get-Date).AddMinutes(3)
        while ((Test-VmRunning) -and (Get-Date) -lt $deadline) { Start-Sleep 5 }
        if (Test-VmRunning) { throw 'VM did not power off within 3 minutes.' }
    }
    & $Vmrun -T ws snapshot $Vmx 'os-installed'
    if ($LASTEXITCODE -ne 0) { throw "vmrun snapshot failed ($LASTEXITCODE)" }
    & $Vmrun -T ws start $Vmx gui
    if ($LASTEXITCODE -ne 0) { throw "vmrun start failed ($LASTEXITCODE)" }
    Wait-LabSsh
    Write-Host "Snapshot 'os-installed' taken; VM running again."
}

# ==== INSTALL WAZUH =============================================================================
'InstallWazuh' {
    # Copy the installer wrapper, make it root-only, strip any CR line endings from Windows,
    # then run it as a transient systemd unit so an SSH drop can't kill a 20-minute install.
    # Re-run safety: attach to an install that is already running or finished, never start a second.
    $state0 = (Invoke-Lab 'systemctl is-active wazuh-aio-install' -AllowFail | Select-Object -First 1)
    $done0  = Invoke-Lab 'sudo test -f /root/wazuh-install/DONE && echo DONE' -AllowFail
    if ($state0 -in 'active', 'activating') {
        Write-Host 'Wazuh install already running on the VM - waiting for it.'
    } elseif ($done0 -contains 'DONE') {
        Write-Host 'Wazuh install already finished earlier.'
    } else {
        Send-Lab (Join-Path $ScriptDir 'install-wazuh.sh') '/tmp/install-wazuh.sh'
        Invoke-Lab ('sudo install -m 700 -o root -g root /tmp/install-wazuh.sh /root/install-wazuh.sh' +
                    ' && rm -f /tmp/install-wazuh.sh && sudo sed -i ''s/\r$//'' /root/install-wazuh.sh') | Out-Null
        Invoke-Lab 'sudo systemd-run --unit=wazuh-aio-install --collect /bin/bash /root/install-wazuh.sh' | Out-Null
        Write-Host 'Wazuh install started on the VM (unit wazuh-aio-install).'
    }
    Write-Host 'Waiting up to 45 minutes...'

    # Poll every 30 s until the unit is gone/inactive.
    $deadline = (Get-Date).AddMinutes(45)
    do {
        Start-Sleep 30
        $state = (Invoke-Lab 'systemctl is-active wazuh-aio-install' -AllowFail | Select-Object -First 1)
    } while ($state -in 'active', 'activating' -and (Get-Date) -lt $deadline)

    # The wrapper prints only a password-free summary; the installer's own output is in a root-only log.
    Invoke-Lab 'sudo journalctl -u wazuh-aio-install --no-pager -o cat' -AllowFail | Write-Host
    $done = Invoke-Lab 'sudo test -f /root/wazuh-install/DONE && echo DONE' -AllowFail
    if ($done -notcontains 'DONE') { throw 'Wazuh install did not finish cleanly - see journal output above.' }
    Write-Host 'Wazuh all-in-one installed.'
}

# ==== RULES =====================================================================================
'Rules' {
    # 1. Assemble local_rules.xml: this lane's rules + Antigravity's draft, read only, unmodified.
    $draftPath = 'C:\Lab\detections\local_rules-draft.xml'
    if (-not (Test-Path $draftPath)) { throw "Missing $draftPath (Antigravity lane)." }
    # Read both sources explicitly as UTF-8: PS 5.1's Get-Content defaults to the ANSI code page for
    # BOM-less files, which turned the em dash in 100112's description into "â€”" (fixed 2026-12-15).
    $server = Get-Content -LiteralPath (Join-Path $ScriptDir 'local_rules.server.xml') -Raw -Encoding UTF8
    $draft  = Get-Content -LiteralPath $draftPath -Raw -Encoding UTF8
    $header = "<!-- GENERATED by Build-WazuhVM.ps1 -Step Rules on $(Get-Date -Format s). Do not edit here:`n" +
              "     edit Scripts\Wazuh-VM\local_rules.server.xml (Claude Code) or detections\local_rules-draft.xml (Antigravity). -->`n"
    $combined  = $header + $server + "`n" + $draft
    $localOut  = Join-Path $ScriptDir 'local_rules.xml'
    Write-Utf8NoBomLf $localOut $combined

    # 2. Duplicate rule IDs would make wazuh-analysisd refuse to start: check before deploying.
    $ids = [regex]::Matches($combined, '<rule\s+id="(\d+)"') | ForEach-Object { $_.Groups[1].Value }
    $dups = $ids | Group-Object | Where-Object Count -gt 1
    if ($dups) { throw "Duplicate rule IDs: $($dups.Name -join ', ')" }

    # 3. Since Lockdown, root on the VM needs socadmin's sudo password. So the root-only work
    #    (parent-ID check, timestamped backup, install, wazuh-analysisd -t, restart only if valid,
    #    restore on failure, logtest marker, agent list) is done by deploy-rules.sh on the VM, under
    #    ONE sudo prompt. Copy both files with key-only SSH into ~/rules-deploy (mode 700) first.
    Invoke-Lab 'install -d -m 700 ~/rules-deploy && rm -f ~/rules-deploy/deploy-rules.log' | Out-Null
    # scp paths without a leading / are relative to the remote home directory.
    Send-Lab $localOut 'rules-deploy/local_rules.xml'
    Send-Lab (Join-Path $ScriptDir 'deploy-rules.sh') 'rules-deploy/deploy-rules.sh'
    # Strip any CRs (Windows line endings would break bash), then a syntax check before sudo.
    Invoke-Lab "sed -i 's/\r$//' ~/rules-deploy/deploy-rules.sh && chmod 700 ~/rules-deploy/deploy-rules.sh && bash -n ~/rules-deploy/deploy-rules.sh" | Out-Null

    # 4. Interactive: -t gives sudo a terminal, so the user types the password on the VM's prompt.
    #    The password goes straight to sudo over the encrypted SSH session; this script never sees it.
    #    Must be run from a real console (a terminal tab), not with captured output.
    Write-Host "`nType socadmin's sudo password when the VM asks for it:`n"
    & $SshExe -t @SshOpts "$AdminUser@$LabIp" 'sudo bash ~/rules-deploy/deploy-rules.sh'
    $rc = $LASTEXITCODE
    switch ($rc) {
        0       { Write-Host "Rules deployed: $($ids.Count) custom rules, validated, manager restarted, marker rule fires." }
        2       { throw 'wazuh-analysisd -t rejected the rules: backup restored, manager NOT restarted.' }
        3       { throw 'Manager restart failed: backup restored and manager restarted on the old rules.' }
        default { throw "deploy-rules.sh failed (exit $rc). Log on the VM: ~/rules-deploy/deploy-rules.log" }
    }
}

# ==== LOCKDOWN ==================================================================================
'Lockdown' {
    # Remove the temporary passwordless sudo added by autoinstall, then prove it is gone.
    Invoke-Lab 'sudo rm -f /etc/sudoers.d/90-lab-bootstrap' | Out-Null
    $r = Invoke-Lab 'sudo -n true 2>&1; echo "rc=$?"' -AllowFail
    if (($r | Select-Object -Last 1) -eq 'rc=0') { throw 'sudo still works without a password!' }
    Write-Host "Lockdown OK: passwordless sudo removed ($(($r | Select-Object -First 1)))."
}
}
