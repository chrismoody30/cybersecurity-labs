<#
.SYNOPSIS
    Read-only snapshot of VMware Workstation's virtual network configuration, for before/after diffs.

.DESCRIPTION
    Saves to C:\Lab\Backups\vmnet-<Label>\ :
      - registry exports (.reg) of the VMnetLib config and the DHCP / NAT / bridge service keys
      - copies of C:\ProgramData\VMware\vmnetdhcp.conf and vmnetnat.conf
      - adapters.txt : every VMware host adapter with status, IPv4 address and prefix
    Needs no admin rights and changes nothing. The .reg files are backups only; importing one
    would need admin and should be done by hand if ever needed.

.EXAMPLE
    .\Get-VmnetSnapshot.ps1 -Label before
#>
param(
    [Parameter(Mandatory)][string]$Label,
    [string]$LabRoot = 'C:\Lab'
)
$ErrorActionPreference = 'Stop'
$out = Join-Path $LabRoot "Backups\vmnet-$Label"
New-Item -ItemType Directory -Force -Path $out | Out-Null

# Registry keys VMware uses for virtual networks (32-bit view for VMnetLib, services in SYSTEM).
$keys = [ordered]@{
    'VMnetLib'   = 'HKLM\SOFTWARE\WOW6432Node\VMware, Inc.\VMnetLib'
    'VMnetDHCP'  = 'HKLM\SYSTEM\CurrentControlSet\Services\VMnetDHCP\Parameters'
    'VMwareNAT'  = 'HKLM\SYSTEM\CurrentControlSet\Services\VMware NAT Service'
    'VMnetBridge'= 'HKLM\SYSTEM\CurrentControlSet\Services\VMnetBridge'
}
foreach ($name in $keys.Keys) {
    # reg.exe export is read-only; /y overwrites an older snapshot file with the same label.
    $file = Join-Path $out "$name.reg"
    & reg.exe export $keys[$name] $file /y 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { "export failed or key missing: $($keys[$name])" | Set-Content (Join-Path $out "$name.missing.txt") }
}

# DHCP and NAT text configs that vmnetdhcp / vmnetnat actually read.
foreach ($f in 'vmnetdhcp.conf', 'vmnetnat.conf') {
    $src = Join-Path 'C:\ProgramData\VMware' $f
    if (Test-Path $src) { Copy-Item -LiteralPath $src -Destination (Join-Path $out $f) -Force }
}

# Host-side virtual adapters (VMnet0 is bridged and has none; VMnet1/8/10 do).
Get-NetAdapter -IncludeHidden | Where-Object InterfaceDescription -match 'VMware' | Sort-Object Name |
    ForEach-Object {
        $ip = Get-NetIPAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
        '{0} | {1} | {2} | {3}/{4} | DHCP={5}' -f $_.Name, $_.InterfaceDescription, $_.Status,
            ($ip.IPAddress -join ','), ($ip.PrefixLength -join ','),
            ((Get-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).Dhcp)
    } | Set-Content (Join-Path $out 'adapters.txt')

Write-Host "Snapshot saved: $out"
Get-ChildItem $out | ForEach-Object { '  {0,-22} {1,8:N0} bytes' -f $_.Name, $_.Length }
