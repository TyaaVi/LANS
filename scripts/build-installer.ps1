param(
    [string]$Version = "1.0.0",
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not $SkipBuild) {
    & (Join-Path $PSScriptRoot "build-release.ps1") -Version $Version
    if ($LASTEXITCODE -ne 0) { throw "build-release.ps1 failed" }
}

$makensis = Get-Command makensis -ErrorAction SilentlyContinue
if ($makensis) {
    $nsis = $makensis.Source
} elseif (Test-Path "C:\Program Files (x86)\NSIS\Bin\makensis.exe") {
    $nsis = "C:\Program Files (x86)\NSIS\Bin\makensis.exe"
} else {
    throw "makensis.exe not found; install NSIS 3.x"
}

$stage = Join-Path $root "dist\LANS-$Version-win64"
if (-not (Test-Path $stage)) { throw "stage folder not found: $stage" }
$out = Join-Path $root "dist\LANS-Setup-$Version.exe"
if (Test-Path $out) { Remove-Item -Force $out }

& $nsis "/DVERSION=$Version" "/DSTAGE=$stage" "/DOUTFILE=$out" (Join-Path $root "installer.nsi")
if ($LASTEXITCODE -ne 0) { throw "makensis failed with exit code $LASTEXITCODE" }

# Public checksum file contains only the installer; portable archives are
# internal artifacts and are never published by the release workflow.
$sums = @()
if (Test-Path $out) {
    $hash = (Get-FileHash $out -Algorithm SHA256).Hash.ToLowerInvariant()
    $sums += "$hash  $(Split-Path $out -Leaf)"
}
$sums | Set-Content -Encoding ASCII (Join-Path $root "dist\SHA256SUMS.txt")
Write-Host "Done: $out"
Write-Host "Sums: dist\SHA256SUMS.txt"
