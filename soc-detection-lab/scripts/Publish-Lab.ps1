<#
.SYNOPSIS
    Publishes the shareable parts of the SOC lab (C:\Lab) to GitHub through a pull request.
    Target: chrismoody30/cybersecurity-labs, folder soc-detection-lab\. Never pushes to main.

.DESCRIPTION
    Run in two steps so a human reviews everything before it is committed:

      -Mode Stage -Topic <topic>
          1. Creates branch lab/<YYYY-MM-DD>-<topic> from origin/main (or re-uses it if already on it).
          2. Rebuilds soc-detection-lab\ from an ALLOWLIST of C:\Lab (docs\, detections\, Scripts\,
             docs\screenshots\) and refuses everything on the DENYLIST (VM files, ISOs, keys, backups,
             seeds, STATUS/HANDOFFS, third-party binaries, names with password/hash/token ...).
          3. Writes sanitized EXAMPLES of Wazuh.vmx, user-data and autounattend.xml (placeholder MACs).
          4. Re-encodes every screenshot (strips metadata), blacks out known sensitive areas, and refuses
             any screenshot whose SHA-256 is not in $ReviewedImages (a human must look at it first).
          5. Generates the portfolio README.md, links the lab from the repo's root README.md, stages.
          6. Secret-scans every ADDED line of the staged diff; stops on any match.
          7. Prints the file list and diff stat; writes the full diff to .git\publish-review.diff.
          No commit, no push.

      -Mode Commit [-Summary "..."] [-PrTitle "..."]
          Re-scans the staged diff, commits in conventional-commit groups (docs:/feat:/fix:),
          scans the new commits' history (git log -p), pushes the branch and opens a PR into main.

    Personal values (Windows username, computer name, home LAN range) are NOT stored in this file:
    they are read at run time, because this script is itself published under scripts\.

.NOTES
    Needs Git for Windows and GitHub CLI (signed in with "gh auth login"; token in the keyring).
    Git uses gh as its credential helper for the push only (-c on the command line); no global change.

    REDACTION POLICY (set by the lab owner 2026-12-15; apply the same way on every Stage):
      KEEP   - the lab VM account name "winadmin" and the lab host/agent name "Win11-Victim"
               (both already public in the build log); file hashes of public Microsoft binaries;
               the OneDrive AppData path in the rule 92910 description.
      REDACT - Windows security identifiers (SIDs, e.g. S-1-5-21-...); Sysmon/Windows logon GUIDs;
               process GUIDs (ProcessGuid, ParentProcessGuid). In screenshots: solid black boxes
               listed in $Redactions. In text: the leak scan stops on them (see Get-LeakChecks).
      ALWAYS - everything already scanned for below (hashes of passwords, keys, tokens, MACs, the
               host's own username/computer name, home LAN, Tailscale, personal email).
      Unredacted captures live in C:\Lab\Screenshots\raw\ and are never published; only redacted,
      metadata-stripped copies made at Stage are.
#>
[CmdletBinding()]
param(
    [ValidateSet('Stage', 'Commit')][string]$Mode = 'Stage',
    [string]$Topic,                                     # Stage: short kebab-case topic, e.g. initial-build
    [string]$Date     = (Get-Date -Format 'yyyy-MM-dd'),
    [string]$RepoPath = 'C:\GitHub\cybersecurity-labs',
    [ValidateSet('feat', 'fix')][string]$CodeType = 'feat',   # commit type for detections/scripts groups
    [string]$Summary,                                   # Commit: one paragraph for the PR body
    [string]$PrTitle                                    # Commit: PR title (conventional style)
)

$ErrorActionPreference = 'Stop'

# ---- Constants -------------------------------------------------------------------------------
$LabRoot = 'C:\Lab'
$Repo    = 'chrismoody30/cybersecurity-labs'
$GitExe  = 'C:\Program Files\Git\cmd\git.exe'
$GhExe   = 'C:\Program Files\GitHub CLI\gh.exe'
$LabDir  = 'soc-detection-lab'
$Dest    = Join-Path $RepoPath $LabDir
$Trailer = 'Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>'

# Screenshots a human has reviewed by eye (no usernames, home IPs, tokens; MACs only where redacted
# below). Key = file name, value = SHA-256 of the ORIGINAL file in C:\Lab\docs\screenshots.
# A new or changed screenshot stops the publish until it is reviewed and added here.
$ReviewedImages = @{
    '01-agent-active.png'          = '839EBD52995B63D5CE95248AEF5D51815AB30D04813FB737F3B655B455591EC9'
    '03-sysmon-events-flowing.png' = '60FAC59A00539ACD109F8FB920697333DAE485A65436205107B70568EC049DF9'
    '04-rule-detail-mitre.png'     = '5F7D08E0C4D353FF2DC872C10B1DFFA55A46C127605E3373E4C29E32ED0AC2E5'
    '05-kali-isolation.png'        = '2F16955B67E2FD1A5A686E4825856EA2E02B71D6ECEA78D76E5E3E440D1E43E6'
    '06-kali-nmap-no-internet.png' = '9CFC7EF349355E26F8AE87063001986F6253249FD8510CDCF8FE9376F4FEE2E0'
}
# Black boxes (x, y, width, height in pixels) drawn over the published copy. Only valid for the
# reviewed hash above, which is why a changed file must be reviewed again.
$Redactions = @{
    # nmap output: the three "MAC Address: ..." values (host adapter, Wazuh, Win11)
    '06-kali-nmap-no-internet.png' = @(@(150, 257, 160, 26), @(150, 305, 160, 26), @(150, 353, 160, 26))
}
# Test evidence published by CROP (lab owner's rule, 2026-12-20): no pixel redaction of SIDs/GUIDs.
# Each published image is cut from an unredacted capture in C:\Lab\Screenshots\raw\ (never published
# itself) to the rule/alert rows only; any row or column part showing a SID or GUID is left out.
# Key = published file name. Src = raw file, Sha = SHA-256 of that raw file (reviewed by eye),
# Parts = crop rectangles (x, y, width, height) placed side by side, left to right; all the same height.
$Crops = [ordered]@{
    '01-T1059-rule-100100-fields.png' = @{ Src = '01-T1059-alert-rule-fields.png'
        Sha = '82B9D7949E2A9F2E4BA58A7C17E656BBC2836BBC063A41789A890754EAAE6DDA'; Parts = @(, @(0, 874, 1249, 314)) }                         # rule.* fields only (no message/full_log)
    '02-T1053-alerts-100101-100102.png' = @{ Src = '02b-T1053-results-table-100101-vs-100102.png'
        Sha = '473B6723DC16F217FA5B151F281000EC81EC5C3E650B55FFA12F848E63C49F6A'; Parts = @(, @(0, 455, 2544, 180)) }                         # hit count + both alert rows
    '03-T1547-retest-100103-100120.png' = @{ Src = '03b-T1547-retest-100103-and-100120-fired.png'
        Sha = '82390640AC73884DEE6DC0F89F4FCEA2963C174E215D423324B426EFA63C4249'; Parts = @(@(0, 478, 1014, 152), @(2378, 478, 164, 152)) }   # description cut before "(HKU\<SID>"
    '04-T1136-alerts-100104-100105.png' = @{ Src = '04-T1136-alert-list-highlighted.png'
        Sha = '097DAA0A542A6DEEBF699961F3C71EF3587F1FF980C13AF17BFBEA600AF1F594'; Parts = @(, @(0, 0, 2538, 585)) }                           # alert list, no SID/GUID columns
    '05-T1070-retest-100106-100107.png' = @{ Src = '05b-T1070-retest-100106-and-100107-fired.png'
        Sha = 'A335D98E0A2FDC7B84958DBEA9FCFF46824E902CF1A96A2181A421243AED421E'; Parts = @(, @(0, 470, 2534, 250)) }                         # hit count + rows down to 100107
}

# ---- Helpers ---------------------------------------------------------------------------------
try { [Console]::OutputEncoding = New-Object Text.UTF8Encoding($false) } catch { }  # read git output as UTF-8

function Invoke-Native([string]$Exe, [string[]]$Arguments, [switch]$AllowFail, [switch]$NoStderr) {
    # Windows PowerShell 5.1 turns native stderr (e.g. git's CRLF warnings) into error records that
    # $ErrorActionPreference='Stop' makes fatal. Run with 'Continue' and judge by the exit code.
    $eap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try {
        if ($NoStderr) { $out = & $Exe @Arguments 2>$null | ForEach-Object { "$_" } }
        else           { $out = & $Exe @Arguments 2>&1   | ForEach-Object { "$_" } }
    } finally { $ErrorActionPreference = $eap }
    if ($LASTEXITCODE -ne 0 -and -not $AllowFail) {
        $out | Write-Host
        throw "$(Split-Path $Exe -Leaf) $($Arguments -join ' ') failed (exit $LASTEXITCODE)"
    }
    return $out
}
function G([string[]]$A, [switch]$AllowFail, [switch]$NoStderr) {
    # git in the repo, with stable, non-quoted paths.
    Invoke-Native $GitExe (@('-C', $RepoPath, '-c', 'core.quotepath=off') + $A) -AllowFail:$AllowFail -NoStderr:$NoStderr
}
function Write-Text([string]$Path, [string]$Text) {
    # UTF-8 without BOM, LF line endings (git's autocrlf handles the working copy).
    New-Item -ItemType Directory -Force (Split-Path $Path) | Out-Null
    [IO.File]::WriteAllText($Path, ($Text -replace "`r`n", "`n"), (New-Object Text.UTF8Encoding($false)))
}
function Get-Rel([string]$Full) { $Full.Substring($LabRoot.Length + 1) }

# ---- Secret scan patterns (personal ones built at run time) ------------------------------------
function Get-LeakChecks {
    $c = [ordered]@{}
    $c['SHA-512 crypt hash ($6$)']      = '\$6\$(rounds=\d+\$)?[./0-9A-Za-z]{1,16}\$[./0-9A-Za-z]{20,}'
    # "[ ]" keeps this line from matching itself when the script scans its own published copy.
    $c['private key block']             = '-----BEGIN [A-Z ]*PRIVATE KEY-----|BEGIN[ ]OPENSSH|BEGIN[ ]RSA'
    $c['GitHub token']                  = '\bgh[pousr]_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}'
    $c['MAC address']                   = '(?<![0-9A-Fa-f:-])([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:-])'
    # Redaction policy (see .NOTES): machine/domain SIDs and logon/process GUIDs never go public.
    # Well-known SIDs (S-1-5-18 etc.) and provider GUIDs are fine and are not matched.
    $c['Windows SID (S-1-5-21-...)']    = '\bS-1-5-21-\d{6,10}-\d{6,10}-\d{6,10}(-\d+)?\b'
    $c['logon/process GUID']            = '(?i)(logon|process)Guid[\s"'':=\\]*\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
    # Username only inside a path (C:\Users\<name>, /c/Users/<name>, /home/<name>), any case, so the
    # author's display name in the docs is not flagged.
    $u = [regex]::Escape($env:USERNAME)
    $c['Windows username in a path']    = "(?i)[\\/]+users[\\/]+$u(?![A-Za-z0-9._-])|(?i)/home/$u(?![A-Za-z0-9._-])"
    $c['host computer name']            = "(?i)\b$([regex]::Escape($env:COMPUTERNAME))\b"
    $c['Tailscale address (100.64/10)'] = '\b100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b'
    # Exempt only bot/no-reply addresses: local part exactly noreply/no-reply, or GitHub no-reply.
    $c['personal email address']        = '(?<![A-Za-z0-9._%+-])(?!no-?reply@)[A-Za-z0-9._%+-]+@(?!users\.noreply\.github\.com)[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b'
    # Home LAN: every IPv4 network on a physical/real adapter (not VMware, Hyper-V, loopback,
    # APIPA or Tailscale), widened to whole octets, e.g. a /24 -> a.b.c.*
    $lan = Get-NetIPAddress -AddressFamily IPv4 | Where-Object {
        $_.IPAddress -notmatch '^(127\.|169\.254\.)' -and $_.InterfaceAlias -notmatch 'VMware|vEthernet|Loopback|Tailscale'
    } | ForEach-Object {
        $o = $_.IPAddress.Split('.'); $n = [Math]::Max(1, [Math]::Min(3, [Math]::Floor($_.PrefixLength / 8)))
        '\b' + (($o[0..($n - 1)]) -join '\.') + ('(\.\d{1,3}){' + (4 - $n) + '}') + '\b'
    } | Sort-Object -Unique
    if ($lan) { $c['home LAN address'] = '(' + ($lan -join '|') + ')' }
    else      { Write-Warning 'No home LAN adapter found: LAN-range check skipped.' }
    return $c
}

function Find-Leaks([string[]]$DiffLines, $Checks) {
    # Scans only ADDED lines of a unified diff (+ lines). Reports file, line and check, with the
    # matched text masked so a real secret is never printed in full.
    $hits = @(); $file = '?'; $n = 0
    foreach ($l in $DiffLines) {
        if ($l -like '+++ *') { $file = ($l -replace '^\+\+\+ (b/)?', ''); continue }
        if ($l -match '^@@ -\S+ \+(\d+)') { $n = [int]$matches[1]; continue }
        if (-not $l.StartsWith('+')) { continue }
        $text = $l.Substring(1)
        foreach ($name in $Checks.Keys) {
            if ($text -match $Checks[$name]) {
                $masked = [regex]::Replace($text, $Checks[$name], { param($m) $m.Value.Substring(0, [Math]::Min(4, $m.Value.Length)) + '***' })
                $hits += [pscustomobject]@{ File = $file; Line = $n; Check = $name; Text = $masked.Trim() }
            }
        }
        $n++
    }
    return $hits
}

function Assert-NoLeaks([string[]]$DiffLines, [string]$What) {
    $hits = Find-Leaks $DiffLines (Get-LeakChecks)
    if ($hits) {
        Write-Host "`nSECRET SCAN FAILED ($What): $(@($hits).Count) match(es). Nothing was committed or pushed." -ForegroundColor Red
        $hits | ForEach-Object { Write-Host ("  {0}:{1}  [{2}]  {3}" -f $_.File, $_.Line, $_.Check, $_.Text) }
        throw 'Fix the source files in C:\Lab (or the sanitizer), then run -Mode Stage again.'
    }
    Write-Host "Secret scan ($What): no matches."
}

# ---- Allowlist / denylist ----------------------------------------------------------------------
function Get-DenyReason([string]$Rel) {
    # Returns why a C:\Lab-relative path must never be published, or $null if it may be.
    $leaf = Split-Path $Rel -Leaf
    if ($Rel  -match '(?i)(^|\\)(Backups|Keys|VMs|ISOs|Downloads|Tools|seed|\.ssh)(\\|$)') { return 'private folder' }
    # Unredacted screenshots (user's rule, 2026-12-15): never published; redacted copies are made at Stage only.
    if ($Rel  -match '(?i)(^|\\)Screenshots\\raw(\\|$)|(^|\\)raw\\[^\\]+\.(png|jpe?g|bmp|gif|webp)$') { return 'raw (unredacted) screenshot' }
    if ($leaf -match '(?i)^(STATUS|HANDOFFS)\.md$')                                    { return 'coordination file' }
    if ($leaf -match '(?i)\.(vmx|vmxf|vmsd|vmdk|nvram|vmem|vmss|iso|img|exe|msi|zip|7z|cab|dll|sys|pem|key|pfx|p12|kdbx)$') { return 'VM/binary/key file type' }
    if ($leaf -match '(?i)user-data|autounattend|unattend')                            { return 'answer file (sanitized example published instead)' }
    if ($leaf -match '(?i)password|passwd|hash|token|secret|credential')               { return 'sensitive word in name' }
    if ($leaf -match '(?i)^id_|_ed25519|_rsa|_ecdsa')                                  { return 'SSH key name' }
    if ($Rel  -match '(?i)\\agent-media\\(Sysmon|Wazuh)\\')                            { return 'third-party binaries/configs (link to official source)' }
    if ((Get-Item -LiteralPath (Join-Path $LabRoot $Rel)).Length -gt 1MB)              { return 'larger than 1 MB' }
    return $null
}

# Sanitized examples: every MAC becomes a numbered placeholder, plus a header saying so.
function Convert-Macs([string]$Text, [string]$Prefix) {
    $map = [ordered]@{}
    [regex]::Replace($Text, '(?<![0-9A-Fa-f:-])([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:-])', {
        param($m)
        $k = $m.Value.ToLower().Replace('-', ':')
        if (-not $map.Contains($k)) { $map[$k] = '__{0}{1}_MAC__' -f $Prefix, ($map.Count + 1) }
        $map[$k]
    })
}
function New-SanitizedExamples {
    $n = 0
    # Wazuh.vmx -> Wazuh.vmx.example
    $src = Join-Path $LabRoot 'Scripts\Wazuh-VM\Wazuh.vmx'
    if (Test-Path $src) {
        $t = [IO.File]::ReadAllText($src)
        $t = $t -replace '(?m)^# Fixed MAC \(VMware static range.*$', '# Fixed MAC from the VMware static range (00:50:56 prefix, 3rd byte 00-3F) so netplan can match it.'
        $t = Convert-Macs $t 'NIC'
        $t = $t -replace '^(\.encoding = "UTF-8"\r?\n)', "`$1# EXAMPLE - sanitized copy published by Publish-Lab.ps1: MAC addresses replaced with __NICn_MAC__.`n"
        Write-Text (Join-Path $Dest 'scripts\Wazuh-VM\Wazuh.vmx.example') $t; $n++
    }
    # user-data.template.yaml -> user-data.example.yaml (already has __ADMIN_USER__ etc. placeholders)
    $src = Join-Path $LabRoot 'Scripts\Wazuh-VM\user-data.template.yaml'
    if (Test-Path $src) {
        $t = Convert-Macs ([IO.File]::ReadAllText($src)) 'NIC'
        $t = $t -replace '^(#cloud-config\r?\n)', "`$1# EXAMPLE - sanitized copy published by Publish-Lab.ps1: MAC addresses replaced with __NICn_MAC__.`n"
        Write-Text (Join-Path $Dest 'scripts\Wazuh-VM\user-data.example.yaml') $t; $n++
    }
    # autounattend.xml -> autounattend.example.xml (the password value is already __LOCAL_PROMPT__)
    $src = Join-Path $LabRoot 'Scripts\Win11-VM\autounattend.xml'
    if (Test-Path $src) {
        $t = Convert-Macs ([IO.File]::ReadAllText($src)) 'LAB_NIC'
        $t = $t -replace '(<Password><Value>)[^<]*(</Value>)', '$1__SET_AT_BUILD_TIME__$2'   # belt and braces
        $t = $t -replace '^(<\?xml[^>]*\?>\r?\n)', "`$1<!-- EXAMPLE - sanitized copy published by Publish-Lab.ps1: MAC address and password are placeholders. -->`n"
        Write-Text (Join-Path $Dest 'scripts\Win11-VM\autounattend.example.xml') $t; $n++
    }
    return $n
}

# PNG chunk handling. A PNG is an 8-byte signature followed by chunks: 4-byte big-endian length,
# 4-byte type, data, 4-byte CRC. Only the chunks needed to draw the image are kept; everything
# else (tEXt/iTXt/zTXt text, eXIf, tIME, pHYs, iCCP/sRGB/gAMA colour info, software tags) is dropped.
$PngKeep = @('IHDR', 'PLTE', 'IDAT', 'IEND', 'tRNS')
function Get-PngChunks([byte[]]$Bytes) {
    $sig = [byte[]](137, 80, 78, 71, 13, 10, 26, 10)
    for ($k = 0; $k -lt 8; $k++) { if ($Bytes[$k] -ne $sig[$k]) { throw 'Not a PNG file.' } }
    $i = 8; $chunks = @()
    while ($i + 12 -le $Bytes.Length) {
        $len  = ([long]$Bytes[$i] -shl 24) -bor ([long]$Bytes[$i + 1] -shl 16) -bor ([long]$Bytes[$i + 2] -shl 8) -bor [long]$Bytes[$i + 3]
        $type = [Text.Encoding]::ASCII.GetString($Bytes, $i + 4, 4)
        $chunks += [pscustomobject]@{ Type = $type; Offset = $i; Total = [int](12 + $len) }
        $i += 12 + $len
        if ($type -eq 'IEND') { break }
    }
    return $chunks
}
function Remove-PngMetadata([string]$Path) {
    $b = [IO.File]::ReadAllBytes($Path); $ms = New-Object IO.MemoryStream
    $ms.Write($b, 0, 8)
    foreach ($c in Get-PngChunks $b) { if ($c.Type -cin $PngKeep) { $ms.Write($b, $c.Offset, $c.Total) } }
    [IO.File]::WriteAllBytes($Path, $ms.ToArray())
}
function Assert-CleanScreenshot([string]$Path, $Boxes) {
    # 1. Only image-data chunks remain (no text, EXIF, time or software metadata).
    $types = (Get-PngChunks ([IO.File]::ReadAllBytes($Path))).Type
    $bad = $types | Where-Object { $_ -cnotin $PngKeep }
    if ($bad) { throw "$Path still has metadata chunks: $($bad -join ', ')" }
    # 2. Every pixel inside every redaction box is solid black (fill, not blur: nothing recoverable).
    if (@($Boxes | Where-Object { $_ }).Count) {
        $bmp = New-Object Drawing.Bitmap $Path
        try {
            foreach ($b in $Boxes) {
                for ($x = $b[0]; $x -lt $b[0] + $b[2]; $x++) { for ($y = $b[1]; $y -lt $b[1] + $b[3]; $y++) {
                    if ($bmp.GetPixel($x, $y).ToArgb() -ne [Drawing.Color]::Black.ToArgb()) { throw "$Path redaction box at $($b -join ',') is not solid black at ($x,$y)." }
                } }
            }
        } finally { $bmp.Dispose() }
    }
    return ($types -join ',')
}

# Screenshots: re-encode, solid-black redaction boxes, strip all metadata chunks, verify. Reviewed only.
function Export-Screenshots {
    Add-Type -AssemblyName System.Drawing
    $out = Join-Path $Dest 'screenshots'; New-Item -ItemType Directory -Force $out | Out-Null
    $count = 0
    foreach ($f in Get-ChildItem (Join-Path $LabRoot 'docs\screenshots') -File -ErrorAction SilentlyContinue) {
        if ($f.Extension -notmatch '(?i)^\.(png|jpe?g)$') { Write-Host "  skip screenshot (type): $($f.Name)"; continue }
        $hash = (Get-FileHash $f.FullName -Algorithm SHA256).Hash
        if ($ReviewedImages[$f.Name] -ne $hash) {
            throw "Screenshot $($f.Name) is new or changed (SHA-256 $hash). Review it by eye for usernames, IPs, MACs and tokens, add redaction boxes if needed, then add its hash to `$ReviewedImages."
        }
        $img = [Drawing.Image]::FromFile($f.FullName)
        try {
            $bmp = New-Object Drawing.Bitmap $img.Width, $img.Height, ([Drawing.Imaging.PixelFormat]::Format24bppRgb)
            $g = [Drawing.Graphics]::FromImage($bmp)
            try {
                $g.DrawImage($img, 0, 0, $img.Width, $img.Height)
                foreach ($b in @($Redactions[$f.Name])) { if ($b) { $g.FillRectangle([Drawing.Brushes]::Black, $b[0], $b[1], $b[2], $b[3]) } }
            } finally { $g.Dispose() }
            $target = Join-Path $out ([IO.Path]::ChangeExtension($f.Name, '.png'))
            $bmp.Save($target, [Drawing.Imaging.ImageFormat]::Png)
            $bmp.Dispose()
        } finally { $img.Dispose() }
        Remove-PngMetadata $target
        $chunks = Assert-CleanScreenshot $target @($Redactions[$f.Name])
        Write-Host ("  {0}: chunks {1}; redaction boxes {2} (solid black verified)" -f $f.Name, (($chunks -split ',' | Select-Object -Unique) -join '/'), @($Redactions[$f.Name] | Where-Object { $_ }).Count)
        $count++
    }
    # Cropped test evidence from Screenshots\raw (see $Crops). Only the listed rectangles are copied.
    $raw = Join-Path $LabRoot 'Screenshots\raw'
    foreach ($name in $Crops.Keys) {
        $c = $Crops[$name]; $src = Join-Path $raw $c.Src
        $hash = (Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash
        if ($hash -ne $c.Sha) { throw "Raw capture $($c.Src) is new or changed (SHA-256 $hash). Review it and its crop rectangles by eye, then update `$Crops." }
        $h = $c.Parts[0][3]; $w = 0
        foreach ($p in $c.Parts) { if ($p[3] -ne $h) { throw "$name crop parts must share one height." }; $w += $p[2] }
        $img = [Drawing.Image]::FromFile($src)
        try {
            $bmp = New-Object Drawing.Bitmap $w, $h, ([Drawing.Imaging.PixelFormat]::Format24bppRgb)
            $g = [Drawing.Graphics]::FromImage($bmp); $x = 0
            try {
                foreach ($p in $c.Parts) {
                    if ($p[0] + $p[2] -gt $img.Width -or $p[1] + $p[3] -gt $img.Height) { throw "$name crop $($p -join ',') is outside $($c.Src)." }
                    $g.DrawImage($img, (New-Object Drawing.Rectangle $x, 0, $p[2], $p[3]), (New-Object Drawing.Rectangle $p[0], $p[1], $p[2], $p[3]), [Drawing.GraphicsUnit]::Pixel)
                    $x += $p[2]
                }
            } finally { $g.Dispose() }
            $target = Join-Path $out $name
            $bmp.Save($target, [Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
        } finally { $img.Dispose() }
        Remove-PngMetadata $target
        $chunks = Assert-CleanScreenshot $target @()
        Write-Host ("  {0} <- crop of raw {1} ({2} part(s), {3}x{4}): chunks {5}" -f $name, $c.Src, $c.Parts.Count, $w, $h, (($chunks -split ',' | Select-Object -Unique) -join '/'))
        $count++
    }
    return $count
}

# ---- Portfolio README (docs\README.md published as the lab's front page) -------------------------
# docs\README.md is written as the portfolio page itself (owner/Antigravity lane). Stage publishes it
# as soc-detection-lab\README.md with only these changes: links fixed for the repo layout, a
# "generated" comment under the title, and Screenshots + Repository layout sections inserted before
# "## Scope and safety" (or appended if that heading is missing). The page's wording is not changed.
function New-PortfolioReadme {
    $md = [IO.File]::ReadAllText((Join-Path $LabRoot 'docs\README.md')) -replace "`r`n", "`n"
    # Links: docs\README.md lives in docs\, the published README one level up (BUILD-LOG.md is at the
    # top level in both places, so it needs no change).
    $md = $md -replace '\(network-diagram\.md\)', '(docs/network-diagram.md)' `
              -replace '\(attacks/', '(docs/attacks/' `
              -replace '\.\./detections/local_rules-draft\.xml', 'detections/local_rules.xml' `
              -replace '\.\./detections/', 'detections/'
    $md = [regex]::Replace($md, '\A(# [^\n]*\n)', "`$1`n<!-- Generated by scripts/Publish-Lab.ps1 from docs/README.md in the lab. Edit that, not this file. -->`n", 1)
    $shots = Get-ChildItem (Join-Path $Dest 'screenshots') -Filter *.png -ErrorAction SilentlyContinue | Sort-Object Name |
             ForEach-Object { "![$($_.BaseName)](screenshots/$($_.Name))" }
    $extra = @"
## Screenshots

Metadata stripped. Test evidence is cropped to the alert rows and rule fields, so no SIDs or GUIDs are shown.

$($shots -join "`n`n")

---

## Repository layout

``````
soc-detection-lab/
  README.md                 this page (generated from docs/README.md)
  BUILD-LOG.md              full build log: steps, decisions, problems and fixes
  docs/network-diagram.md   Mermaid topology + IP/port reference
  docs/attacks/             one write-up per tested technique, plus false-positive tuning
  detections/               attack test plan + deployed Wazuh local_rules.xml
  scripts/                  build and publish scripts (sanitized examples for VM/answer files)
  screenshots/              evidence (metadata stripped, cropped/redacted)
``````

---


"@
    $at = $md.IndexOf("`n## Scope and safety")
    if ($at -ge 0) { $md = $md.Insert($at + 1, $extra) } else { $md = $md.TrimEnd() + "`n`n---`n`n" + $extra.TrimEnd() }
    Write-Text (Join-Path $Dest 'README.md') ($md.TrimEnd() + "`n")   # end with exactly one newline
}

function Add-RootReadmeLink {
    # Idempotent: adds a "Featured lab" link and a tree entry to the repo's root README.md.
    $p = Join-Path $RepoPath 'README.md'
    $lines = [Collections.Generic.List[string]]([IO.File]::ReadAllText($p) -split "`r?`n")
    if (($lines -join "`n") -match [regex]::Escape("$LabDir/")) { return $false }
    $branch = [string][char]0x251C + [char]0x2500 + [char]0x2500   # tree glyph, built so this file stays ASCII
    $i = $lines.FindIndex([Predicate[string]] { param($l) $l -match 'README\.md\s*$' })
    if ($i -ge 0) { $lines.Insert($i + 1, "$branch $LabDir/") }
    $at = if ($lines.Count -gt 1 -and $lines[0] -like '# *') { 2 } else { 0 }
    $lines.InsertRange($at, [string[]]@('', '## Featured lab', '',
        "- **[SOC Detection Lab]($LabDir/)**: Wazuh SIEM + Sysmon on a Windows 11 victim, Kali attacker, isolated LabNet, detections mapped to MITRE ATT&CK.", ''))
    Write-Text $p ($lines -join "`n")
    return $true
}

# ==== STAGE =====================================================================================
function Invoke-Stage {
    if ($Topic -notmatch '^[a-z0-9][a-z0-9-]{1,40}$') { throw '-Topic must be short kebab-case, e.g. initial-build' }
    $branch = "lab/$Date-$Topic"
    if (-not (Test-Path (Join-Path $RepoPath '.git'))) { throw "No git repo at $RepoPath" }

    # 1. Branch from the latest origin/main (never work on main itself).
    G @('fetch', 'origin', '--prune') | Out-Null
    $current = (G @('rev-parse', '--abbrev-ref', 'HEAD') -NoStderr | Select-Object -First 1)
    if ($current -ne $branch) {
        if (G @('status', '--porcelain') -NoStderr) { throw "Repo has uncommitted changes on $current - clean it first." }
        if (G @('ls-remote', '--heads', 'origin', $branch) -NoStderr) { throw "Branch $branch already exists on GitHub - pick another -Topic." }
        if (G @('branch', '--list', $branch) -NoStderr) { throw "Local branch $branch already exists." }
        G @('switch', '-c', $branch, '--no-track', 'origin/main') | Out-Null
    }
    Write-Host "Branch: $branch"

    # 2. Rebuild soc-detection-lab\ from scratch so removed files disappear too.
    if ($Dest -notlike "$RepoPath\$LabDir") { throw 'Refusing to clear an unexpected path.' }
    if (Test-Path $Dest) { Remove-Item -LiteralPath $Dest -Recurse -Force }
    New-Item -ItemType Directory $Dest | Out-Null

    # 3. Allowlist copy. Source -> destination inside soc-detection-lab\.
    $plan = New-Object Collections.Generic.List[object]
    $plan.Add(@('docs\BUILD-LOG.md', 'BUILD-LOG.md'))
    Get-ChildItem (Join-Path $LabRoot 'docs') -File -Filter *.md | Where-Object Name -notin 'README.md', 'BUILD-LOG.md' |
        ForEach-Object { $plan.Add(@("docs\$($_.Name)", "docs\$($_.Name)")) }
    # Per-test write-ups (linked from the README's Detections table).
    Get-ChildItem (Join-Path $LabRoot 'docs\attacks') -File -Filter *.md -ErrorAction SilentlyContinue |
        ForEach-Object { $plan.Add(@("docs\attacks\$($_.Name)", "docs\attacks\$($_.Name)")) }
    Get-ChildItem (Join-Path $LabRoot 'detections') -File -Filter *.md | ForEach-Object { $plan.Add(@("detections\$($_.Name)", "detections\$($_.Name)")) }
    $plan.Add(@('Scripts\Wazuh-VM\local_rules.xml', 'detections\local_rules.xml'))   # the DEPLOYED rule set
    Get-ChildItem (Join-Path $LabRoot 'Scripts') -File -Recurse | ForEach-Object {
        $rel = Get-Rel $_.FullName
        if ($rel -ne 'Scripts\Wazuh-VM\local_rules.xml') { $plan.Add(@($rel, ('scripts' + $rel.Substring(7)))) }
    }
    $copied = 0; $skipped = @()
    foreach ($item in $plan) {
        $why = Get-DenyReason $item[0]
        if ($why) { $skipped += "  skip  $($item[0])  ($why)"; continue }
        $to = Join-Path $Dest $item[1]
        New-Item -ItemType Directory -Force (Split-Path $to) | Out-Null
        Copy-Item -LiteralPath (Join-Path $LabRoot $item[0]) -Destination $to
        # Link fix for the repo layout: in the lab BUILD-LOG.md sits in docs\, in the repo it is at the top of
        # soc-detection-lab\, so docs/attacks pages need one more "../" (same idea as the README's attacks/ fix).
        if ($item[1] -like 'docs\attacks\*.md') {
            $md = [IO.File]::ReadAllText($to)
            $fixed = $md -replace '\]\(\.\./BUILD-LOG\.md', '](../../BUILD-LOG.md'
            if ($fixed -ne $md) { Write-Text $to $fixed }
        }
        $copied++
    }
    Write-Host "Copied $copied allowlisted files; skipped $($skipped.Count):"; $skipped | Write-Host

    # 4. Sanitized examples, screenshots, README, repo hygiene files, root README link.
    Write-Host "Sanitized examples written: $(New-SanitizedExamples)"
    Write-Host "Screenshots re-encoded: $(Export-Screenshots)"
    New-PortfolioReadme
    Write-Text (Join-Path $Dest '.gitignore') @'
# Defense in depth: never commit VM files, ISOs, binaries, keys or real answer files here.
*.vmx
*.vmxf
*.vmdk
*.vmsd
*.nvram
*.iso
*.exe
*.msi
*.zip
*.pem
*.key
*_ed25519*
id_*
user-data
autounattend.xml
STATUS.md
HANDOFFS.md
# Unredacted screenshots are never published (redacted copies only, made at Stage).
raw/
Screenshots/raw/
'@
    Write-Text (Join-Path $Dest '.gitattributes') "*.sh text eol=lf`n*.png binary`n*.jpg binary`n"
    if (Add-RootReadmeLink) { Write-Host 'Root README.md: link to soc-detection-lab added.' }

    # 5. Stage and scan every added line.
    G @('add', '-A', '--', $LabDir, 'README.md') | Out-Null
    $diff = G @('diff', '--cached', '--no-color', '--unified=0') -NoStderr
    Assert-NoLeaks $diff 'staged changes'

    # 6. Review material: file list, stat, full diff on disk (inside .git, never committed).
    Write-Host "`nStaged files:"; G @('diff', '--cached', '--name-status') -NoStderr | ForEach-Object { "  $_" } | Write-Host
    Write-Host "`nDiff stat:";    G @('diff', '--cached', '--stat=120') -NoStderr | Write-Host
    $review = Join-Path $RepoPath '.git\publish-review.diff'
    Write-Text $review ((G @('diff', '--cached', '--no-color') -NoStderr) -join "`n")
    Write-Host "`nFull diff: $review`nNext, after review:  .\Publish-Lab.ps1 -Mode Commit -Summary '...'"
}

# ==== COMMIT ====================================================================================
function Invoke-Commit {
    $branch = (G @('rev-parse', '--abbrev-ref', 'HEAD') -NoStderr | Select-Object -First 1)
    if ($branch -notmatch '^lab/\d{4}-\d{2}-\d{2}-[a-z0-9-]+$') { throw "Current branch '$branch' is not a lab/YYYY-MM-DD-topic branch. Run -Mode Stage first." }
    if (-not (G @('diff', '--cached', '--name-only') -NoStderr)) { throw 'Nothing staged. Run -Mode Stage first.' }
    if (G @('diff', '--name-only') -NoStderr) { throw 'Unstaged changes exist - run -Mode Stage again so the review matches the commit.' }

    Assert-NoLeaks (G @('diff', '--cached', '--no-color', '--unified=0') -NoStderr) 'staged changes'

    # Conventional-commit groups. Verb is "add" when every file in the group is new, else "update".
    $groups = @(
        @{ Type = $CodeType; Paths = @("$LabDir/detections");  What = 'detection rules and attack test plan' },
        @{ Type = $CodeType; Paths = @("$LabDir/scripts");     What = 'build and publish scripts (sanitized)' },
        @{ Type = 'docs';    Paths = @("$LabDir/README.md", "$LabDir/BUILD-LOG.md", "$LabDir/docs", "$LabDir/screenshots", "$LabDir/.gitignore", "$LabDir/.gitattributes"); What = 'README, build log, network diagram and screenshots' },
        @{ Type = 'docs';    Paths = @('README.md');           What = 'link to the SOC detection lab'; NoScope = $true }
    )
    foreach ($g in $groups) {
        $st = G (@('diff', '--cached', '--name-status', '--') + $g.Paths) -NoStderr
        if (-not $st) { continue }
        # "add" when every file is new, or when existing files only gain lines (e.g. a new link in the
        # root README); otherwise "update".
        $del   = (G (@('diff', '--cached', '--numstat', '--') + $g.Paths) -NoStderr | ForEach-Object { ($_ -split "`t")[1] } |
                  Where-Object { $_ -match '^\d+$' } | Measure-Object -Sum).Sum
        $verb  = if (@($st | Where-Object { $_ -notmatch '^A\s' }).Count -eq 0 -or $del -eq 0) { 'add' } else { 'update' }
        $scope = if ($g.NoScope) { '' } else { "($LabDir)" }
        $msg   = "$($g.Type)$scope`: $verb $($g.What)"
        G (@('commit', '-q', '-m', $msg, '-m', $Trailer, '--') + $g.Paths) | Out-Null
        Write-Host "commit: $msg"
    }
    if (G @('diff', '--cached', '--name-only') -NoStderr) { throw 'Staged files outside the known groups were not committed - check git status.' }

    # History check before anything leaves the machine (what GitHub would receive).
    Assert-NoLeaks (G @('log', '-p', '--no-color', '--unified=0', 'origin/main..HEAD') -NoStderr) 'new commits (git log -p)'

    # Push the branch only. Guard against main, and use gh as credential helper for this push only.
    if ($branch -in 'main', 'master' -or $branch -notlike 'lab/*') { throw 'Refusing to push this branch.' }
    $helper = "!'" + ($GhExe -replace '\\', '/') + "' auth git-credential"
    G @('-c', 'credential.helper=', '-c', "credential.helper=$helper", 'push', '-u', 'origin', "HEAD:refs/heads/$branch") | Write-Host

    # Pull request into main. If this branch already has an open PR, the push above updated it: report it
    # and stop, instead of failing on "a pull request already exists".
    $existing = Invoke-Native $GhExe @('pr', 'list', '--repo', $Repo, '--head', $branch, '--state', 'open', '--json', 'url', '--jq', '.[0].url') -NoStderr
    if ($existing) { Write-Host "Updated existing pull request: $existing"; return }
    if (-not $PrTitle) { $PrTitle = "docs($LabDir): publish $($branch.Substring(15)) ($($branch.Substring(4, 10)))" }
    if (-not $Summary) { $Summary = 'Publishes the current state of the SOC detection lab from the private lab folder.' }
    $stat    = (G @('diff', '--stat=100', 'origin/main...HEAD') -NoStderr) -join "`n"
    $commits = (G @('log', '--oneline', '--no-decorate', 'origin/main..HEAD') -NoStderr) -join "`n"
    $robot   = [char]::ConvertFromUtf32(0x1F916)
    $body = @"
## Summary
$Summary

## Commits
``````
$commits
``````

## Files
``````
$stat
``````

## Safety checks (scripts/Publish-Lab.ps1)
- Allowlist copy only (docs, detections, Scripts, screenshots). VM files, ISOs, keys, backups, seeds, STATUS/HANDOFFS and third-party binaries are excluded.
- ``.vmx``, ``user-data`` and ``autounattend.xml`` are published only as sanitized examples with placeholder MACs and values.
- Secret scan of every added line and of ``git log -p`` for the new commits: SHA-512 crypt hashes, private keys, GitHub tokens, MAC addresses, Windows user paths, host name, home LAN and Tailscale ranges, personal emails. No matches.
- Screenshots re-encoded (metadata stripped), reviewed by eye, MAC addresses redacted.

$robot Generated with [Claude Code](https://claude.com/claude-code)
"@
    $tmp = [IO.Path]::GetTempFileName()
    try {
        Write-Text $tmp $body
        Invoke-Native $GhExe @('pr', 'create', '--repo', $Repo, '--base', 'main', '--head', $branch, '--title', $PrTitle, '--body-file', $tmp) | Write-Host
    } finally { Remove-Item $tmp -ErrorAction SilentlyContinue }
}

if ($Mode -eq 'Stage') { Invoke-Stage } else { Invoke-Commit }
