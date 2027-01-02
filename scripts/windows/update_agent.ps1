# Elevated. Replaces ONE Ghost IT Windows program and proves the endpoint still reports.
#   update_agent.ps1 -NewExe <path> -ExpectedSha256 <hash from the build machine> [-Name GhostITAgent|ghostit-winsidecar|ghostit-controld]
#   update_agent.ps1 -NewExe <path> -Manifest release-manifest.json -Bundle release-manifest.sig.json [-Name ...]     (signed release)
# -Name defaults to GhostITAgent. It refuses a file whose hash differs, keeps <name>.exe.prev, stops the REAL process (stopping a scheduled
# task does not end its process, and a running .exe cannot be overwritten), swaps, restarts, and rolls back if the program is not running 30 s later.
# Signed release: with -Manifest/-Bundle the file must be listed in a manifest signed by the release key (ghostit-pki verify-release; the public
# anchor is C:\ProgramData\GhostIT\release-anchor.json), the manifest must not be expired, and its serial must not be lower than the one already
# installed (C:\ProgramData\GhostIT\release_serial.txt). Once release-anchor.json exists on the machine, an update WITHOUT a signed manifest is
# refused unless you add -AllowUnsigned (a conscious, logged choice; for lab use).
param([Parameter(Mandatory)][string]$NewExe, [string]$ExpectedSha256 = "", [string]$Manifest = "", [string]$Bundle = "", [switch]$AllowUnsigned,
      [ValidateSet("GhostITAgent", "ghostit-winsidecar", "ghostit-controld")][string]$Name = "GhostITAgent")
$ErrorActionPreference = "Stop"
$dir = "C:\ProgramData\GhostIT\bin"
$bin = Join-Path $dir "$Name.exe"
$task = @{ "ghostit-winsidecar" = "GhostSidecar"; "ghostit-controld" = "GhostControl" }[$Name]

function Stop-Program {
    if ($Name -eq "GhostITAgent") { Stop-Service GhostITAgent -ErrorAction SilentlyContinue }
    else { Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue }
    Get-Process -Name $Name -ErrorAction SilentlyContinue | Stop-Process -Force
    for ($i = 0; $i -lt 20; $i++) { if (-not (Get-Process -Name $Name -ErrorAction SilentlyContinue)) { return }; Start-Sleep 1 }
    throw "$Name is still running and cannot be replaced"
}
function Start-Program {
    if ($Name -eq "GhostITAgent") { Start-Service GhostITAgent; foreach ($n in "GhostSidecar", "GhostControl") { Start-ScheduledTask -TaskName $n } }
    else { Start-ScheduledTask -TaskName $task }
}
function Is-Running {
    if ($Name -eq "GhostITAgent") { return ((Get-Service GhostITAgent).Status -eq "Running") -and [bool](Get-Process -Name "ghostit-winsidecar" -ErrorAction SilentlyContinue) }
    return [bool](Get-Process -Name $Name -ErrorAction SilentlyContinue)
}

$got = (Get-FileHash $NewExe -Algorithm SHA256).Hash.ToLower()
$root = "C:\ProgramData\GhostIT"
$anchor = Join-Path $root "release-anchor.json"
$serialFile = Join-Path $root "release_serial.txt"
$newSerial = $null
if ($Manifest -ne "" -or $Bundle -ne "") {
    if ($Manifest -eq "" -or $Bundle -eq "") { throw "give both -Manifest and -Bundle" }
    if (-not (Test-Path $anchor)) { throw "no release anchor at ${anchor}: cannot verify a signed release" }
    $pki = Join-Path $dir "ghostit-pki.exe"
    if (-not (Test-Path $pki)) { throw "ghostit-pki.exe not found at $pki" }
    $min = 0
    if (Test-Path $serialFile) { $min = [int64](Get-Content $serialFile -TotalCount 1) }
    $out = (& $pki verify-release --manifest $Manifest --bundle $Bundle --anchor $anchor --min-serial $min --file "$Name.exe=$NewExe" 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or -not $out.StartsWith("OK")) { throw "signed release refused: $out" }
    "signed release verified: $out"
    $newSerial = [regex]::Match($out, "serial=(\d+)").Groups[1].Value
} else {
    if ((Test-Path $anchor) -and -not $AllowUnsigned) { throw "this machine has a release anchor: updates must be signed releases (use -Manifest and -Bundle), or add -AllowUnsigned" }
    if ($ExpectedSha256 -eq "") { throw "give -ExpectedSha256 (or a signed release with -Manifest and -Bundle)" }
    if ($got -ne $ExpectedSha256.ToLower()) { throw "hash mismatch: $got" }
}
if (-not (Test-Path $bin)) { throw "$bin does not exist: this script replaces an installed program, it does not install a new one" }
Copy-Item $bin "$bin.prev" -Force
# GhostWatchdog (harden_tasks.ps1) restarts any killed program every minute, which can bring the old one back inside Stop-Program's
# 20 s wait. Pause it for the swap and turn it on again afterwards, also when the update fails or rolls back. Only touched when it
# exists and was enabled, so a machine without it, or with it disabled on purpose, is left as it was.
$wd = Get-ScheduledTask -TaskName "GhostWatchdog" -ErrorAction SilentlyContinue
$wdWasOn = [bool]$wd -and ($wd.State -ne "Disabled")
if ($wdWasOn) { Disable-ScheduledTask -TaskName "GhostWatchdog" | Out-Null }
try {
Stop-Program
Copy-Item $NewExe $bin -Force
if ((Get-FileHash $bin -Algorithm SHA256).Hash.ToLower() -ne $got) { throw "installed file differs" }
Start-Program
Start-Sleep 30
if (-not (Is-Running)) {
    Stop-Program
    Copy-Item "$bin.prev" $bin -Force
    Start-Program
    throw "$Name is not running after the update; previous file restored"
}
} finally {
    if ($wdWasOn) { Enable-ScheduledTask -TaskName "GhostWatchdog" | Out-Null }
}
if ($newSerial) { Set-Content -Path $serialFile -Value $newSerial -Encoding ascii }
"updated $Name to $got and it is running. Confirm events on the platform before leaving."
