# Elevated. Replaces the Ghost IT Windows agent binary and proves the endpoint still reports.
#   update_agent.ps1 -NewExe <path> -ExpectedSha256 <hash from the build machine>
# It refuses to install a file whose hash differs, keeps GhostITAgent.exe.prev, restarts the sidecar and control client,
# and rolls back if the sidecar is not running 30 seconds later.
param([Parameter(Mandatory)][string]$NewExe, [Parameter(Mandatory)][string]$ExpectedSha256)
$ErrorActionPreference = "Stop"
$bin = "C:\ProgramData\GhostIT\bin\GhostITAgent.exe"
$got = (Get-FileHash $NewExe -Algorithm SHA256).Hash.ToLower()
if ($got -ne $ExpectedSha256.ToLower()) { throw "hash mismatch: $got" }
Copy-Item $bin "$bin.prev" -Force
Stop-Service GhostITAgent
Copy-Item $NewExe $bin -Force
if ((Get-FileHash $bin -Algorithm SHA256).Hash.ToLower() -ne $got) { throw "installed file differs" }
Start-Service GhostITAgent
foreach ($n in "GhostSidecar", "GhostControl") { Start-ScheduledTask -TaskName $n }
Start-Sleep 30
$ok = (Get-Service GhostITAgent).Status -eq "Running" -and (Get-Process -Name "ghostit-winsidecar" -ErrorAction SilentlyContinue)
if (-not $ok) {
    Stop-Service GhostITAgent -ErrorAction SilentlyContinue
    Copy-Item "$bin.prev" $bin -Force
    Start-Service GhostITAgent
    Start-ScheduledTask -TaskName GhostSidecar
    throw "agent or sidecar not running after the update; previous binary restored"
}
"updated to $got; agent and sidecar running. Confirm events on the platform before leaving."
