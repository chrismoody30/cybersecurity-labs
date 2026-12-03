#Requires -RunAsAdministrator
# Guest only. Stage Sysmon64.exe and configs from C:\Lab\Tools\Sysmon on guest-accessible media.
param([Parameter(Mandatory)][string]$SysmonFolder)
$ErrorActionPreference='Stop'
if ($env:COMPUTERNAME -ne 'Win11-Victim') { throw 'Run inside Win11-Victim.' }
$exe=Join-Path $SysmonFolder 'Sysmon64.exe'
$config=Join-Path $SysmonFolder 'configs\sysmon-modular_sysmonconfig.xml'
if (!(Test-Path -LiteralPath $config -PathType Leaf)) { throw 'Missing sysmon-modular config.' }
$sig=Get-AuthenticodeSignature -LiteralPath $exe
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch '(?:^|, )O=Microsoft Corporation(?:,|$)') { throw 'Invalid Microsoft signature.' }
# Install once. Preserve existing telemetry settings on reruns.
if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) { throw 'Sysmon64 already installed. Review existing configuration.' }
& $exe -accepteula -i $config
if ($LASTEXITCODE -ne 0) { throw "Sysmon install failed ($LASTEXITCODE)." }
if ((Get-Service Sysmon64).Status -ne 'Running') { throw 'Sysmon64 is not running.' }