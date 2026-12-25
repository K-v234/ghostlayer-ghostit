# Run once, elevated, on a Windows endpoint that has the Ghost IT programs in C:\ProgramData\GhostIT\bin but no tasks yet (WIN-08).
# It creates the two launcher files and registers the two scheduled tasks the way the lab PC runs them: SYSTEM, at boot, each task
# starting cmd.exe on its launcher (run-sidecar.cmd, run-control.cmd), which sets the environment and starts the program.
# Then it runs harden_tasks.ps1 (restart settings and the watchdog) if that file is next to this one.
#
#   .\register_tasks.ps1 -DryRun -GatewayUrl https://10.0.0.5:9443 -Domain gateway.ghostit.local -CaPath ... -CertPath ... -KeyPath ... `
#                        -ControlUrl https://10.0.0.5:9444 -TrustPath ...
#   (the same line without -DryRun does it)
#
# It writes no certificate or password: the launchers only hold PATHS to files that must already exist. The one secret it creates is
# the sidecar key (sidecar.key, 64 random hex characters, limited to SYSTEM and Administrators): the collector sends it as its first
# line and the sidecar requires it (GHOST_SIDECAR_REQUIRE_KEY=1), so no other local process can inject events (WIN-05, WIN-06).
# An existing sidecar.key is kept, never rotated here. -NoSidecarKey skips all of this (the sidecar then warns at every start).
# It refuses to replace an existing launcher or task unless you add -Force. -DryRun checks everything and changes nothing.
# NOT yet run on a Windows machine at the time of writing: use -DryRun first and read what it says.
param(
    [Parameter(Mandatory)][string]$GatewayUrl,
    [Parameter(Mandatory)][string]$Domain,
    [Parameter(Mandatory)][string]$CaPath,
    [Parameter(Mandatory)][string]$CertPath,
    [Parameter(Mandatory)][string]$KeyPath,
    [Parameter(Mandatory)][string]$ControlUrl,
    [Parameter(Mandatory)][string]$TrustPath,
    [string]$TrustAnchorPath = "",
    [string]$ControlDomain = "",
    [string]$SidecarListen = "127.0.0.1:9100",
    [string]$Root = "C:\ProgramData\GhostIT",
    [switch]$NoSidecarKey,
    [switch]$DryRun,
    [switch]$Force
)
$ErrorActionPreference = "Stop"
$bin = Join-Path $Root "bin"
$outboxDir = Join-Path $Root "outbox-v2"      # the sidecar's durable queue (its default)
$logDir = Join-Path $Root "outbox"            # sidecar.out / sidecar.err
$ctlDir = Join-Path $Root "control"           # controld state and logs
$keyFile = Join-Path $Root "sidecar.key"      # shared by the collector and the sidecar
if (-not $ControlDomain) { $ControlDomain = $Domain }

$problems = New-Object System.Collections.Generic.List[string]
function Need-File($label, $p) { if (-not $p -or -not (Test-Path -LiteralPath $p -PathType Leaf)) { $problems.Add("${label}: file not found: $p") } }
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { $problems.Add("run this elevated (as Administrator)") }
Need-File "ghostit-winsidecar.exe" (Join-Path $bin "ghostit-winsidecar.exe")
Need-File "ghostit-controld.exe" (Join-Path $bin "ghostit-controld.exe")
Need-File "-CaPath" $CaPath
Need-File "-CertPath" $CertPath
Need-File "-KeyPath" $KeyPath
Need-File "-TrustPath" $TrustPath
if ($TrustAnchorPath) { Need-File "-TrustAnchorPath" $TrustAnchorPath }
if ($GatewayUrl -notmatch '^https://') { $problems.Add("-GatewayUrl must start with https://") }
if ($ControlUrl -notmatch '^https://') { $problems.Add("-ControlUrl must start with https://") }
if ($SidecarListen -notmatch '^(127\.\d+\.\d+\.\d+|\[::1\]|localhost):\d+$') { $problems.Add("-SidecarListen must be a loopback address such as 127.0.0.1:9100") }
foreach ($v in @($GatewayUrl, $Domain, $CaPath, $CertPath, $KeyPath, $ControlUrl, $TrustPath, $TrustAnchorPath, $ControlDomain, $SidecarListen)) {
    if ($v -match '[\"%&|<>^\r\n]') { $problems.Add("a value contains a character that cmd.exe would read specially: $v") }
}
$launchers = @{ "GhostSidecar" = (Join-Path $bin "run-sidecar.cmd"); "GhostControl" = (Join-Path $bin "run-control.cmd") }
if (-not $Force) {
    foreach ($n in $launchers.Keys) {
        if (Test-Path -LiteralPath $launchers[$n]) { $problems.Add("launcher exists already: $($launchers[$n]) (add -Force to replace it)") }
        if (Get-ScheduledTask -TaskName $n -ErrorAction SilentlyContinue) { $problems.Add("task exists already: $n (add -Force to replace it)") }
    }
}
if ($problems.Count -gt 0) {
    Write-Host "Not done. Fix these first:"
    $problems | ForEach-Object { Write-Host "  - $_" }
    exit 2
}

$sidecarCmd = @(
    "@echo off",
    "set `"GHOST_GW_URL=$GatewayUrl`"",
    "set `"GHOST_GW_DOMAIN=$Domain`"",
    "set `"GHOST_GW_CA=$CaPath`"",
    "set `"GHOST_GW_CERT=$CertPath`"",
    "set `"GHOST_GW_KEY=$KeyPath`"",
    "set `"GHOST_OUTBOX_DIR=$outboxDir`"",
"set `"GHOST_SIDECAR_LISTEN=$SidecarListen`"",
    $(if ($NoSidecarKey) { "rem no sidecar key configured (-NoSidecarKey)" } else { "set `"GHOST_SIDECAR_KEY_FILE=$keyFile`"" }),
    $(if ($NoSidecarKey) { "rem key not required" } else { "set `"GHOST_SIDECAR_REQUIRE_KEY=1`"" }),
    "`"$(Join-Path $bin 'ghostit-winsidecar.exe')`" >> `"$(Join-Path $logDir 'sidecar.out')`" 2>> `"$(Join-Path $logDir 'sidecar.err')`""
)
$controlCmd = @(
    "@echo off",
    "set `"GHOST_CONTROL_URL=$ControlUrl`"",
    "set `"GHOST_CONTROL_DOMAIN=$ControlDomain`"",
    "set `"GHOST_GW_CA=$CaPath`"",
    "set `"GHOST_GW_CERT=$CertPath`"",
    "set `"GHOST_GW_KEY=$KeyPath`"",
    "set `"GHOST_COMMAND_TRUST=$TrustPath`"",
    $(if ($TrustAnchorPath) { "set `"GHOST_COMMAND_TRUST_ANCHOR=$TrustAnchorPath`"" } else { "rem no trust anchor configured" }),
    "set `"GHOST_CONTROL_STATE_DIR=$ctlDir`"",
    "`"$(Join-Path $bin 'ghostit-controld.exe')`" >> `"$(Join-Path $ctlDir 'controld.out')`" 2>> `"$(Join-Path $ctlDir 'controld.err')`""
)

if ($DryRun) {
    Write-Host "DRY RUN: nothing was changed. All checks passed. It would:"
    Write-Host "  - create folders: $outboxDir, $logDir, $ctlDir"
    Write-Host "  - write $($launchers['GhostSidecar']) and $($launchers['GhostControl']) (paths only, no secrets)"
    if ($NoSidecarKey) { Write-Host "  - NOT create a sidecar key (-NoSidecarKey): any local process could send events to the sidecar" } elseif (Test-Path -LiteralPath $keyFile) { Write-Host "  - keep the existing sidecar key $keyFile" } else { Write-Host "  - create the sidecar key $keyFile (random, limited to SYSTEM and Administrators)" }
    Write-Host "  - limit $bin to SYSTEM and Administrators (the tasks run these files as SYSTEM)"
    Write-Host "  - register tasks GhostSidecar and GhostControl (SYSTEM, at boot, highest) and start them"
    Write-Host "  - run harden_tasks.ps1 if it is next to this script"
    exit 0
}

foreach ($d in @($outboxDir, $logDir, $ctlDir)) { New-Item -ItemType Directory -Force $d | Out-Null }
if (-not $NoSidecarKey -and -not (Test-Path -LiteralPath $keyFile)) {
    $raw = New-Object byte[] 32
    $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
    $rng.GetBytes($raw)
    $rng.Dispose()
    $hex = (($raw | ForEach-Object { $_.ToString("x2") }) -join "")
    Set-Content -LiteralPath $keyFile -Value $hex -Encoding ASCII
    & icacls.exe $keyFile /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" | Out-Null
    if ($LASTEXITCODE -ne 0) { Remove-Item -LiteralPath $keyFile -Force; throw "icacls failed on $keyFile: the key file was removed again" }
    "sidecar key created: $keyFile"
}
Set-Content -LiteralPath $launchers["GhostSidecar"] -Value $sidecarCmd -Encoding ASCII
Set-Content -LiteralPath $launchers["GhostControl"] -Value $controlCmd -Encoding ASCII

# The tasks run these files as SYSTEM: only SYSTEM and Administrators may change the folder (S-1-5-18 and S-1-5-32-544 work in any language).
& icacls.exe $bin /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls failed on $bin" }

$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$trigger = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
foreach ($n in $launchers.Keys) {
    $action = New-ScheduledTaskAction -Execute "cmd.exe" -Argument ('/c "' + $launchers[$n] + '"')
    Register-ScheduledTask -TaskName $n -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
    "{0}: registered (SYSTEM, at boot)" -f $n
}
$harden = Join-Path $PSScriptRoot "harden_tasks.ps1"
if (Test-Path -LiteralPath $harden) { & $harden } else { "harden_tasks.ps1 not found next to this script: run it yourself to set restart-on-failure and the watchdog" }
foreach ($n in $launchers.Keys) { Start-ScheduledTask -TaskName $n }
Start-Sleep -Seconds 5
foreach ($p in "ghostit-winsidecar", "ghostit-controld") {
    "{0}: {1}" -f $p, $(if (Get-Process -Name $p -ErrorAction SilentlyContinue) { "running" } else { "NOT running: read the .err file in $logDir or $ctlDir" })
}
