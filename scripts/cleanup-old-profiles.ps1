# One-time cleanup of stale Windows network profiles left by older LANS TAP
# adapters (LANS, LANS N, GameLAN*). Runs from the elevated installer.
$ErrorActionPreference = 'SilentlyContinue'
$root = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList'
$pattern = '^(?:LANS|GameLAN|GameLAN-Guest)(?: \d+)?$'
$remove = @()
foreach ($p in @(Get-ChildItem -LiteralPath "$root\Profiles")) {
    $name = (Get-ItemProperty -LiteralPath $p.PSPath).ProfileName
    if ($name -and ($name -match $pattern)) {
        $remove += $p.PSChildName
    }
}
if ($remove.Count -gt 0) {
    foreach ($kind in @('Managed', 'Unmanaged')) {
        $sigRoot = "$root\Signatures\$kind"
        foreach ($sig in @(Get-ChildItem -LiteralPath $sigRoot)) {
            $guid = (Get-ItemProperty -LiteralPath $sig.PSPath).ProfileGuid
            if ($guid -and ($remove -contains $guid)) {
                Remove-Item -LiteralPath $sig.PSPath -Recurse -Force
            }
        }
    }
    foreach ($guid in $remove) {
        Remove-Item -LiteralPath "$root\Profiles\$guid" -Recurse -Force
    }
}
$left = @(Get-ChildItem -LiteralPath "$root\Profiles" | Where-Object {
    $name = (Get-ItemProperty -LiteralPath $_.PSPath).ProfileName
    $name -match $pattern
})
if ($left.Count -gt 0) { exit 1 } else { exit 0 }
