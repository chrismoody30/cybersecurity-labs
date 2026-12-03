#Requires -RunAsAdministrator
# Copy only inventoried DVD files and verify each copy.
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -ne 'Win11-Victim'){throw 'Victim only'}
foreach($r in Import-Csv "$PSScriptRoot\files.csv"){
 $p=Join-Path C:\Lab\Tools $r.Path
 New-Item -Type Directory -Force (Split-Path $p)|Out-Null
 Copy-Item (Join-Path $PSScriptRoot $r.Path) $p -Force
 if((Get-FileHash $p).Hash -ne $r.Hash){throw 'File copy mismatch'}
}
if(Get-Service WazuhSvc -ErrorAction SilentlyContinue){throw 'Existing enrollment requires review'}
& "$PSScriptRoot\Install-Sysmon.ps1" -SysmonFolder C:\Lab\Tools\Sysmon
Get-WinEvent -ListLog Microsoft-Windows-Sysmon/Operational | Out-Null
# Install offline and register with the lab manager.
$p=Start-Process msiexec.exe -Wait -PassThru -ArgumentList '/i C:\Lab\Tools\Wazuh\wazuh-agent-4.14.11-1.msi /qn /norestart WAZUH_MANAGER="10.10.10.10" WAZUH_REGISTRATION_SERVER="10.10.10.10" WAZUH_AGENT_NAME="Win11-Victim"'
if($p.ExitCode -notin 0,3010){throw "MSI exit $($p.ExitCode)"}
# Add event subscription once; retain original config for rollback.
$f='C:\Program Files (x86)\ossec-agent\ossec.conf'
$t=[IO.File]::ReadAllText($f)
$ch='Microsoft-Windows-Sysmon/Operational'
if(!$t.Contains($ch)){
 $i=$t.LastIndexOf('</ossec_config>')
 if($i -lt 0){throw 'Unexpected configuration'}
 Copy-Item $f "$f.before-sysmon"
 $t=$t.Insert($i,"<localfile><location>$ch</location><log_format>eventchannel</log_format></localfile>")
 [void]([xml]("<root>"+($t -replace '<\?xml[^?]*\?>','')+"</root>"))
 [IO.File]::WriteAllText($f,$t)
}
Restart-Service WazuhSvc
Get-Service WazuhSvc,Sysmon64
