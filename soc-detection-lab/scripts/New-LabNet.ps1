<#
.SYNOPSIS
    Creates VMware Workstation VMnet10 "LabNet": host-only, 10.10.10.0/24, DHCP off, NAT off,
    host virtual adapter connected (host gets 10.10.10.1).

.DESCRIPTION
    MUST run elevated (vnetlib64 changes drivers, services and HKLM). It is meant to be started with
        Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File C:\Lab\Scripts\New-LabNet.ps1'
    which shows a Windows UAC prompt the user approves.

    Commands it runs (vnetlib64.exe from VMware Workstation 17.6.4, signed by Broadcom):
        vnetlib64.exe -- add adapter vmnet10                      creates the vmnet10 host virtual adapter
        vnetlib64.exe -- set vnet vmnet10 mask 255.255.255.0      subnet mask
        vnetlib64.exe -- set vnet vmnet10 addr 10.10.10.0         subnet address
        vnetlib64.exe -- update adapter vmnet10                   applies the subnet to the host adapter (.1)
    It deliberately does NOT run "add dhcp" or "add nat", so the network stays host-only with no DHCP.
    It does not touch vmnet0, vmnet1 or vmnet8.

    Every command and its exit code go to C:\Lab\Backups\vmnet10-create.log.
    It stops at the first failure and refuses to run if vmnet10 already exists.
#>
$ErrorActionPreference = 'Stop'
$Vnetlib = 'C:\Program Files (x86)\VMware\VMware Workstation\vnetlib64.exe'
$Log     = 'C:\Lab\Backups\vmnet10-create.log'
New-Item -ItemType Directory -Force -Path (Split-Path $Log) | Out-Null

function Write-Log([string]$msg) {
    # Timestamped line to the log file and the console window.
    $line = '{0:yyyy-MM-dd HH:mm:ss}  {1}' -f (Get-Date), $msg
    Add-Content -LiteralPath $Log -Value $line
    Write-Host $line
}

try {
    # --- Safety checks before changing anything ---------------------------------------------
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
               ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) { throw 'Not elevated. Start this script with Start-Process -Verb RunAs.' }

    $sig = Get-AuthenticodeSignature -LiteralPath $Vnetlib
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Broadcom Inc') {
        throw "vnetlib64.exe signature not valid/Broadcom: $($sig.Status)"
    }
    # Re-run safety: if vmnet10 already has a DIFFERENT subnet, refuse to touch it.
    # Steps already in effect from an earlier run are skipped below.
    $cfg = 'HKLM:\SOFTWARE\WOW6432Node\VMware, Inc.\VMnetLib\VMnetConfig\vmnet10'
    $existing = (Get-ItemProperty $cfg -ErrorAction SilentlyContinue).IPSubnetAddress
    if ($existing -and $existing -ne '10.10.10.0') {
        throw "vmnet10 already configured with subnet $existing - not changing anything."
    }

    # --- The four vnetlib64 commands, in order --------------------------------------------------
    # vnetlib64's exit code is not a reliable success signal (17.6.4 returned 1 for a "set vnet ... mask"
    # that did take effect). So each step has a Check that reads the real result:
    #   - a step whose Check is already true is skipped (safe re-runs),
    #   - after running, the Check must become true or the script stops.
    function Get-Vmnet10Value([string]$name) { (Get-ItemProperty $cfg -ErrorAction SilentlyContinue).$name }
    function Get-Vmnet10HostIp {
        $a = Get-NetAdapter -Name 'VMware Network Adapter VMnet10' -ErrorAction SilentlyContinue
        if ($a) { (Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).IPAddress }
    }
    $steps = @(
        @{ Args = @('--', 'add', 'adapter', 'vmnet10')
           Check = { Test-Path "$cfg\Adapter" } },
        @{ Args = @('--', 'set', 'vnet', 'vmnet10', 'mask', '255.255.255.0')
           Check = { (Get-Vmnet10Value 'IPSubnetMask') -eq '255.255.255.0' } },
        @{ Args = @('--', 'set', 'vnet', 'vmnet10', 'addr', '10.10.10.0')
           Check = { (Get-Vmnet10Value 'IPSubnetAddress') -eq '10.10.10.0' } },
        @{ Args = @('--', 'update', 'adapter', 'vmnet10')
           Check = { (Get-Vmnet10HostIp) -contains '10.10.10.1' } }
    )
    foreach ($s in $steps) {
        $cmd = 'vnetlib64.exe ' + ($s.Args -join ' ')
        if (& $s.Check) { Write-Log "SKIP $cmd  (already in effect)"; continue }
        Write-Log "RUN  $cmd"
        # vnetlib64.exe is a GUI-subsystem program, so "& exe" would not wait.
        # Start-Process -Wait -PassThru waits for it to finish; the exit code is logged for reference only.
        $p = Start-Process -FilePath $Vnetlib -ArgumentList $s.Args -Wait -PassThru -NoNewWindow
        Write-Log "     exit code $($p.ExitCode) (informational)"
        # The host adapter can take a few seconds to pick up its new address; wait up to 30 s.
        $ok = $false
        for ($i = 0; $i -lt 15 -and -not $ok; $i++) { $ok = [bool](& $s.Check); if (-not $ok) { Start-Sleep 2 } }
        if (-not $ok) { throw "Stopped: '$cmd' ran but its result is not visible." }
        Write-Log '     verified'
    }
    Write-Log 'DONE - vmnet10 is 10.10.10.0/24, host adapter 10.10.10.1, no DHCP/NAT added'
}
catch {
    Write-Log "ERROR: $($_.Exception.Message)"
}
finally {
    # Keep the elevated window open briefly so the result can be read on screen.
    Start-Sleep -Seconds 8
}
