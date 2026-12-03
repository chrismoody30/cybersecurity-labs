#Requires -RunAsAdministrator
# Guest only. Supply an official Wazuh Windows agent MSI compatible with the manager.
param([Parameter(Mandatory)][string]$MsiPath)
$ErrorActionPreference='Stop'
if ($env:COMPUTERNAME -ne 'Win11-Victim') { throw 'Run inside Win11-Victim.' }
if (Get-Service WazuhSvc -ErrorAction SilentlyContinue) { throw 'Review the existing agent before making changes.' }
$msi=Get-Item -LiteralPath $MsiPath
$sig=Get-AuthenticodeSignature -LiteralPath $msi.FullName
if ($msi.Extension -ne '.msi' -or $sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch '(?:^|, )O="?Wazuh,? Inc\.?"?(?:,|$)') { throw 'Expected a valid Wazuh-signed MSI.' }
# Suppress automatic restarts and propagate reboot-required status.
$p=Start-Process msiexec.exe -ArgumentList ('/i "{0}" /qn /norestart WAZUH_MANAGER="10.10.10.10"' -f $msi.FullName) -Wait -PassThru
if ($p.ExitCode -eq 3010) { Write-Warning 'Reboot required. Verify WazuhSvc after reboot.'; exit 3010 }
if ($p.ExitCode -ne 0) { throw "MSI install failed ($($p.ExitCode))." }
Start-Service WazuhSvc
(Get-Service WazuhSvc).WaitForStatus('Running',[TimeSpan]::FromSeconds(30))