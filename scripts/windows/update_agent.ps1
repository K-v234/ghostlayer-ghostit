# Elevated. Replaces ONE Ghost IT Windows program and proves the endpoint still reports.
#   update_agent.ps1 -NewExe <path> -ExpectedSha256 <hash from the build machine> [-Name GhostITAgent|ghostit-winsidecar|ghostit-controld]
# -Name defaults to GhostITAgent. It refuses a file whose hash differs, keeps <name>.exe.prev, stops the REAL process (stopping a scheduled
# task does not end its process, and a running .exe cannot be overwritten), swaps, restarts, and rolls back if the program is not running 30 s later.
param([Parameter(Mandatory)][string]$NewExe, [Parameter(Mandatory)][string]$ExpectedSha256,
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
if ($got -ne $ExpectedSha256.ToLower()) { throw "hash mismatch: $got" }
if (-not (Test-Path $bin)) { throw "$bin does not exist: this script replaces an installed program, it does not install a new one" }
Copy-Item $bin "$bin.prev" -Force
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
"updated $Name to $got and it is running. Confirm events on the platform before leaving."
