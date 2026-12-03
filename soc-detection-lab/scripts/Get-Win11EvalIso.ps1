<#
.SYNOPSIS
    Downloads the Windows 11 Enterprise Evaluation ISO (64-bit, English US) from Microsoft's
    Evaluation Center and verifies it against Microsoft's published SHA-256.

.DESCRIPTION
    1. Reads the official Evaluation Center page and finds the link Microsoft tags
       "win11ent64us-iso-dl" (Enterprise, 64-bit, United States English).
    2. Follows that go.microsoft.com link's redirects WITHOUT downloading, and refuses to continue
       unless every host involved is microsoft.com or a subdomain of it.
    3. Downloads the ISO from that final Microsoft URL (resumable, HTTPS only, no further redirects).
    4. Reads Microsoft's "verify the authenticity" page for the EN-US SHA-256 and compares.
    5. Adds the result to C:\Lab\downloads-manifest.csv.

    No web form is filled in. Needs no admin rights. Writes only under $LabRoot. Runs nothing it downloads.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File C:\Lab\Scripts\Get-Win11EvalIso.ps1
#>
[CmdletBinding()]
param(
    [string]$LabRoot = 'C:\Lab',
    # Official Evaluation Center page for Windows 11 Enterprise.
    [string]$EvalPage = 'https://www.microsoft.com/en-us/evalcenter/download-windows-11-enterprise',
    # Microsoft's data-bi tag for the "64-bit edition / English (United States)" ISO button.
    [string]$LinkTag = 'win11ent64us-iso-dl',
    # Microsoft's ISO-authenticity page (linked from the eval page) and the row to read from it.
    [string]$HashPage = 'https://go.microsoft.com/fwlink/?LinkId=2382606',
    [string]$HashRow  = 'Enterprise Eval x64 Eval EN-US DVD9 (SHA256)'
)

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'   # PS 5.1 progress bar slows big downloads
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$UA     = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'   # generic browser UA; Microsoft pages expect one
$IsoDir = Join-Path $LabRoot 'ISOs'
New-Item -ItemType Directory -Force -Path $IsoDir | Out-Null

function Assert-MicrosoftHost([string]$Url) {
    # Allow only https://microsoft.com or https://<anything>.microsoft.com
    $u = [uri]$Url
    if ($u.Scheme -ne 'https' -or ($u.Host -ne 'microsoft.com' -and -not $u.Host.EndsWith('.microsoft.com'))) {
        throw "Refusing non-Microsoft or non-HTTPS URL: $Url"
    }
}

# ---- 1. Find the direct link on the Evaluation Center page --------------------------------
Assert-MicrosoftHost $EvalPage
$page = (Invoke-WebRequest -UseBasicParsing -UserAgent $UA -Uri $EvalPage).Content
# The <a> carries data-bi-tags="{&#34;BiLinkName&#34;:&#34;<tag>&#34;}" and an href; grab the href.
$anchor = [regex]::Match($page, "<a[^>]*BiLinkName&#34;:&#34;$([regex]::Escape($LinkTag))&#34;[^>]*>")
if (-not $anchor.Success) { throw "Link '$LinkTag' not found - Microsoft may now require the web form." }
$fwlink = [System.Net.WebUtility]::HtmlDecode([regex]::Match($anchor.Value, 'href="([^"]+)"').Groups[1].Value)
Assert-MicrosoftHost $fwlink
Write-Host "Eval Center link: $fwlink"

# ---- 2. Resolve redirects (headers only) and check every hop ------------------------------
# -I = HEAD request, -L = follow redirects, -w prints the final URL after the headers.
$head = & curl.exe -sS -I -L --proto '=https' --max-redirs 10 -A $UA -w 'FINAL_URL=%{url_effective}' $fwlink
if ($LASTEXITCODE -ne 0) { throw "Could not resolve $fwlink (curl $LASTEXITCODE)" }
$head | Where-Object { $_ -match '^location:\s*(\S+)' } | ForEach-Object { Assert-MicrosoftHost $Matches[1].Trim() }
$isoUrl = ($head | Where-Object { $_ -match '^FINAL_URL=' } | Select-Object -Last 1) -replace '^FINAL_URL=', ''
if (-not $isoUrl) { $isoUrl = (($head -join "`n") -split 'FINAL_URL=')[-1].Trim() }
Assert-MicrosoftHost $isoUrl
$size = ($head | Where-Object { $_ -match '^content-length:\s*(\d+)' } | Select-Object -Last 1) -replace '\D', ''
$isoName = [uri]::UnescapeDataString(([uri]$isoUrl).Segments[-1])
if ($isoName -notmatch 'CLIENTENTERPRISEEVAL.*x64FRE_en-us\.iso$') { throw "Unexpected file name: $isoName" }
$isoPath = Join-Path $IsoDir $isoName
Write-Host "ISO: $isoName  ($([math]::Round([int64]$size/1GB,2)) GB) from $(([uri]$isoUrl).Host)"

# ---- 3. Get Microsoft's published SHA-256 -------------------------------------------------
Assert-MicrosoftHost $HashPage
$hp = Invoke-WebRequest -UseBasicParsing -UserAgent $UA -Uri $HashPage
Assert-MicrosoftHost $hp.BaseResponse.ResponseUri.AbsoluteUri
$text = ($hp.Content -replace '<[^>]+>', ' ' -replace '&nbsp;', ' ' -replace '\s+', ' ')
$m = [regex]::Match($text, [regex]::Escape($HashRow) + '\s*([0-9A-Fa-f]{64})')
if (-not $m.Success) { throw "Could not find '$HashRow' on $HashPage" }
$expected = $m.Groups[1].Value.ToLower()
Write-Host "Microsoft SHA-256 ($HashRow): $expected"

# ---- 4. Download (skip if already verified, resume if partial) ----------------------------
$haveGood = (Test-Path $isoPath) -and ((Get-FileHash $isoPath -Algorithm SHA256).Hash.ToLower() -eq $expected)
if (-not $haveGood) {
    # Final Microsoft URL used directly: no -L, so curl cannot be redirected anywhere else.
    # --fail stops on HTTP errors, -C - resumes a partial file, --retry handles brief drops.
    & curl.exe --fail --proto '=https' --retry 5 --retry-delay 5 -sS -A $UA -C - -o $isoPath $isoUrl
    if ($LASTEXITCODE -ne 0) { throw "Download failed (curl $LASTEXITCODE). Re-run to resume." }
}

# ---- 5. Verify and record -----------------------------------------------------------------
$actual = (Get-FileHash $isoPath -Algorithm SHA256).Hash.ToLower()
if ($actual -ne $expected) { throw "HASH MISMATCH. Expected $expected, got $actual. Delete $isoPath and re-run." }
Write-Host 'ISO SHA-256 matches Microsoft''s published value.'

$manifest = Join-Path $LabRoot 'downloads-manifest.csv'
$row = [pscustomobject]@{
    File   = $isoPath
    SizeMB = [math]::Round((Get-Item $isoPath).Length / 1MB, 2)
    SHA256 = $actual
    Check  = "SHA-256 matches Microsoft published value ($HashRow)"
    Url    = $isoUrl
}
# Replace any older row for the same file, then append the new one.
$rows = @()
if (Test-Path $manifest) { $rows = @(Import-Csv $manifest | Where-Object { $_.File -ne $isoPath }) }
@($rows) + $row | Export-Csv -LiteralPath $manifest -NoTypeInformation -Encoding UTF8
Write-Host "Added to $manifest"
