<#
.SYNOPSIS
    Downloads and verifies the host-side files for the SOC detection lab.

.DESCRIPTION
    1. Ubuntu Server 24.04 live-server ISO (newest point release found in SHA256SUMS),
       verified two ways:
         a) SHA256SUMS is GPG-signed by the Ubuntu CD Image signing key (fingerprint pinned below)
         b) the ISO's SHA-256 matches its line in SHA256SUMS
    2. Sysmon.zip from download.sysinternals.com, unzipped, Authenticode signatures checked.
    3. sysmon-modular sysmonconfig.xml and SwiftOnSecurity sysmonconfig-export.xml.
    4. Writes a manifest (URL, size, SHA-256, check result) to C:\Lab\downloads-manifest.csv.

    Writes only under $LabRoot. Needs no admin rights. Installs and runs NOTHING it downloads.
    Safe to re-run: a verified ISO is not downloaded again, a partial one is resumed.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File C:\Lab\Scripts\Get-LabDownloads.ps1
    powershell -ExecutionPolicy Bypass -File C:\Lab\Scripts\Get-LabDownloads.ps1 -SkipIso
#>
[CmdletBinding()]
param(
    [string]$LabRoot = 'C:\Lab',
    [switch]$SkipIso
)

# Stop on any error instead of carrying on with a half-verified download.
$ErrorActionPreference = 'Stop'
# The Windows PowerShell 5.1 progress bar slows large transfers badly; hide it.
$ProgressPreference = 'SilentlyContinue'
# PowerShell 5.1 can default to old TLS versions; require TLS 1.2 for Invoke-WebRequest.
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

# ---- Paths (everything stays inside $LabRoot) -------------------------------------------
$IsoDir    = Join-Path $LabRoot 'ISOs'
$SysmonDir = Join-Path $LabRoot 'Tools\Sysmon'
$ConfigDir = Join-Path $SysmonDir 'configs'
$GpgHome   = Join-Path $LabRoot 'Tools\gnupg-lab'     # private keyring, keeps the user's own keyring untouched
$Manifest  = Join-Path $LabRoot 'downloads-manifest.csv'
foreach ($d in $IsoDir, $SysmonDir, $ConfigDir, $GpgHome) {
    New-Item -ItemType Directory -Force -Path $d | Out-Null
}

# ---- Pinned trust anchors ----------------------------------------------------------------
# Ubuntu CD Image Automatic Signing Key (2012) - signs releases.ubuntu.com SHA256SUMS files.
# Source: https://ubuntu.com/tutorials/how-to-verify-ubuntu
$UbuntuKeyFpr = '843938DF228D22F7B3742BC0D94AA3F0EFE21092'
# Git for Windows ships gpg; used only if present.
$GpgExe = 'C:\Program Files\Git\usr\bin\gpg.exe'

$Results = New-Object System.Collections.Generic.List[object]

function Save-File {
    <# Downloads $Url to $OutFile with the curl.exe built into Windows 10/11.
       -L follow redirects | --fail error on HTTP 4xx/5xx | --proto =https never downgrade to http
       --retry 3 retry transient errors | -C - resume a partial file (used for the big ISO only) #>
    param([string]$Url, [string]$OutFile, [switch]$Resume)
    $curlArgs = @('-L', '--fail', '--proto', '=https', '--retry', '3', '-sS', '-o', $OutFile)
    if ($Resume) { $curlArgs += @('-C', '-') }
    & curl.exe @curlArgs $Url
    if ($LASTEXITCODE -ne 0) { throw "curl exit code $LASTEXITCODE downloading $Url" }
}

function Add-Result {
    # Records one downloaded file in the manifest list.
    param([string]$Path, [string]$Url, [string]$Check)
    $f = Get-Item -LiteralPath $Path
    $Results.Add([pscustomobject]@{
        File    = $f.FullName
        SizeMB  = [math]::Round($f.Length / 1MB, 2)
        SHA256  = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLower()
        Check   = $Check
        Url     = $Url
    })
}

# ==== 1. Ubuntu Server 24.04 ISO ===========================================================
$UbuntuBase = 'https://releases.ubuntu.com/24.04/'
$SumsFile   = Join-Path $IsoDir 'SHA256SUMS'
$SigFile    = Join-Path $IsoDir 'SHA256SUMS.gpg'
Save-File ($UbuntuBase + 'SHA256SUMS')     $SumsFile
Save-File ($UbuntuBase + 'SHA256SUMS.gpg') $SigFile

# 1a. Check the GPG signature on SHA256SUMS before trusting any hash in it.
$SigCheck = 'gpg not available - signature NOT checked'
if (Test-Path $GpgExe) {
    # Fetch the public key over HTTPS from the Ubuntu keyserver into the private lab keyring.
    $KeyFile = Join-Path $GpgHome 'ubuntu-cdimage.asc'
    Save-File "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x$UbuntuKeyFpr" $KeyFile
    # Git's gpg is an MSYS build: it needs /c/Lab/... style paths, not C:\Lab\...
    function ConvertTo-MsysPath([string]$p) { '/' + $p.Substring(0,1).ToLower() + ($p.Substring(2) -replace '\\', '/') }
    $gHome = ConvertTo-MsysPath $GpgHome
    # gpg writes normal progress to stderr; don't let PowerShell treat that as a fatal error.
    $oldEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    & $GpgExe --homedir $gHome --batch --quiet --import (ConvertTo-MsysPath $KeyFile) 2>&1 | Out-Null
    # --status-fd 1 prints machine-readable lines; VALIDSIG carries the full signer fingerprint.
    # Matching it against the pinned value means a swapped key from the keyserver cannot pass.
    $status = & $GpgExe --homedir $gHome --batch --status-fd 1 --verify `
                  (ConvertTo-MsysPath $SigFile) (ConvertTo-MsysPath $SumsFile) 2>$null
    $ErrorActionPreference = $oldEap
    $valid  = $status | Where-Object { $_ -match "^\[GNUPG:\] VALIDSIG $UbuntuKeyFpr " }
    if (-not $valid) { throw "SHA256SUMS signature check FAILED (no valid signature from $UbuntuKeyFpr)" }
    $SigCheck = "GPG signature OK ($UbuntuKeyFpr)"
}
Write-Host "SHA256SUMS: $SigCheck"
Add-Result $SumsFile ($UbuntuBase + 'SHA256SUMS') $SigCheck
Add-Result $SigFile  ($UbuntuBase + 'SHA256SUMS.gpg') 'detached signature'

# 1b. Pick the newest live-server ISO listed in SHA256SUMS (e.g. 24.04.5 beats 24.04.4).
$Isos = Get-Content $SumsFile | ForEach-Object {
    if ($_ -match '^([0-9a-f]{64}) \*(ubuntu-(24\.04(?:\.\d+)*)-live-server-amd64\.iso)$') {
        [pscustomobject]@{ Hash = $Matches[1]; Name = $Matches[2]; Version = [version]$Matches[3] }
    }
}
$Newest = $Isos | Sort-Object Version -Descending | Select-Object -First 1
if (-not $Newest) { throw 'No live-server ISO found in SHA256SUMS' }
Write-Host "Newest live-server ISO: $($Newest.Name)"

if (-not $SkipIso) {
    $IsoPath = Join-Path $IsoDir $Newest.Name
    $IsoUrl  = $UbuntuBase + $Newest.Name
    # Skip the 3 GB download if a verified copy is already on disk.
    $haveGood = (Test-Path $IsoPath) -and
                ((Get-FileHash $IsoPath -Algorithm SHA256).Hash.ToLower() -eq $Newest.Hash)
    if (-not $haveGood) {
        Write-Host "Downloading $IsoUrl ..."
        Save-File $IsoUrl $IsoPath -Resume
    }
    # 1c. Hash the ISO and compare with the (signature-checked) value from SHA256SUMS.
    $actual = (Get-FileHash $IsoPath -Algorithm SHA256).Hash.ToLower()
    if ($actual -ne $Newest.Hash) {
        throw "ISO hash MISMATCH. Expected $($Newest.Hash), got $actual. Delete $IsoPath and re-run."
    }
    Write-Host 'ISO SHA-256 matches SHA256SUMS.'
    Add-Result $IsoPath $IsoUrl 'SHA-256 matches SHA256SUMS'
}

# ==== 2. Sysmon ============================================================================
$SysmonUrl = 'https://download.sysinternals.com/files/Sysmon.zip'
$SysmonZip = Join-Path $SysmonDir 'Sysmon.zip'
Save-File $SysmonUrl $SysmonZip
# Extract into the same folder (overwrites older copies of the same files).
Expand-Archive -LiteralPath $SysmonZip -DestinationPath $SysmonDir -Force
Add-Result $SysmonZip $SysmonUrl 'zip from Microsoft Sysinternals'

# Check each extracted binary carries a valid Microsoft Authenticode signature.
# This only reads the signature; nothing is executed.
Get-ChildItem $SysmonDir -File -Include *.exe, *.dll -Recurse | ForEach-Object {
    $sig = Get-AuthenticodeSignature -LiteralPath $_.FullName
    $isMs = $sig.SignerCertificate.Subject -match 'O=Microsoft Corporation'
    if ($sig.Status -ne 'Valid' -or -not $isMs) {
        throw "Bad signature on $($_.Name): $($sig.Status) / $($sig.SignerCertificate.Subject)"
    }
    Add-Result $_.FullName $SysmonUrl 'Authenticode Valid, Microsoft Corporation'
}
# Keep the EULA and other small files listed too.
Get-ChildItem $SysmonDir -File | Where-Object { $_.Extension -notin '.exe', '.dll', '.zip' } |
    ForEach-Object { Add-Result $_.FullName $SysmonUrl 'from Sysmon.zip' }

# ==== 3. Sysmon configs ====================================================================
# These are XML configs, not executables.
# sysmon-modular no longer keeps a built sysmonconfig.xml in the repo; it publishes it as an asset
# on each GitHub release together with a SHA256SUMS file. "releases/latest/download/<name>" always
# points at the newest release. SwiftOnSecurity still keeps its config in the repo (master branch).
$ModularBase = 'https://github.com/olafhartong/sysmon-modular/releases/latest/download/'
$Configs = @(
    @{ Url  = $ModularBase + 'sysmonconfig.xml'
       Name = 'sysmon-modular_sysmonconfig.xml'
       Sums = $ModularBase + 'SHA256SUMS'; SumsName = 'sysmonconfig.xml' },
    @{ Url  = 'https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml'
       Name = 'swiftonsecurity_sysmonconfig-export.xml'
       Sums = $null }
)
foreach ($c in $Configs) {
    $out = Join-Path $ConfigDir $c.Name
    Save-File $c.Url $out
    # Make sure it parses as XML and has a <Sysmon> root, so an HTML error page cannot slip through.
    [xml]$x = Get-Content -LiteralPath $out -Raw
    if (-not $x.Sysmon) { throw "$($c.Name) is not a Sysmon config (no <Sysmon> root)" }
    $check = "valid XML, Sysmon schemaversion $($x.Sysmon.schemaversion)"
    if ($c.Sums) {
        # Compare against the release's published SHA256SUMS (same release, fetched over HTTPS).
        $sumsOut = Join-Path $ConfigDir 'sysmon-modular_SHA256SUMS'
        Save-File $c.Sums $sumsOut
        $line = Get-Content $sumsOut | Where-Object { $_ -match "^([0-9a-f]{64})\s+\*?$([regex]::Escape($c.SumsName))$" }
        if (-not $line) { throw "$($c.SumsName) not listed in sysmon-modular SHA256SUMS" }
        $expected = $Matches[1]
        if ((Get-FileHash $out -Algorithm SHA256).Hash.ToLower() -ne $expected) {
            throw "$($c.Name) hash does not match the release SHA256SUMS"
        }
        $check += ', SHA-256 matches release SHA256SUMS'
    }
    Add-Result $out $c.Url $check
}

# ==== 4. Manifest ==========================================================================
$Results | Export-Csv -LiteralPath $Manifest -NoTypeInformation -Encoding UTF8
Write-Host "Manifest written: $Manifest"
$Results | Format-Table File, SizeMB, Check -AutoSize | Out-String -Width 250 | Write-Host
