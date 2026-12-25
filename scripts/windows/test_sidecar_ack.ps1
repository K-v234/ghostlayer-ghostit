# test_sidecar_ack.ps1 - WIN-07 live check: does an event survive the sidecar being killed in the middle of a stream?
# Run as Administrator on a Windows endpoint that runs GhostITAgent (new build) and ghostit-winsidecar (new build).
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\test_sidecar_ack.ps1 [-Count 400] [-KillAfterMs 3000] [-DownSeconds 8]
# It copies cmd.exe to a marker name, starts it -Count times in the background, kills ghostit-winsidecar after -KillAfterMs, waits
# -DownSeconds, starts the GhostSidecar task again, waits for the runs to end, and prints the times and the number launched.
# Then count the marked process_exec events on the platform (query printed at the end): at least -Count distinct timestamps means
# nothing was lost; more than -Count rows is the harmless duplicate from a replay. It touches only its own temp folder.
param([int]$Count = 400, [int]$KillAfterMs = 3000, [int]$DownSeconds = 8, [string]$Work = (Join-Path $env:TEMP 'ghost_ack_test'))
$ErrorActionPreference = 'Stop'
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw 'Run this in an Administrator PowerShell.' }
if (-not (Get-Process -Name ghostit-winsidecar -ErrorAction SilentlyContinue)) { throw 'ghostit-winsidecar is not running, so there is nothing to test.' }
if ((Get-Service GhostITAgent -ErrorAction SilentlyContinue).Status -ne 'Running') { throw 'GhostITAgent is not running.' }

New-Item -ItemType Directory -Force $Work | Out-Null
$marker = Join-Path $Work 'ghostload_marker.exe'
Copy-Item (Join-Path $env:SystemRoot 'System32\cmd.exe') $marker -Force

function Stamp { (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') + ' UTC' }
"started at $(Stamp): launching $Count marked processes"
$job = Start-Job -ArgumentList $marker, $Count -ScriptBlock {
    param($m, $n)
    for ($i = 0; $i -lt $n; $i++) {
        Start-Process -FilePath $m -ArgumentList '/c', 'exit' -WindowStyle Hidden -Wait
        Start-Sleep -Milliseconds 40
    }
}
Start-Sleep -Milliseconds $KillAfterMs
Get-Process -Name ghostit-winsidecar -ErrorAction SilentlyContinue | Stop-Process -Force
"sidecar killed at $(Stamp)"
Start-Sleep -Seconds $DownSeconds
Start-ScheduledTask -TaskName GhostSidecar
"sidecar start requested at $(Stamp)"
[void](Wait-Job $job -Timeout 600)
$state = $job.State
Remove-Job $job -Force
"marked processes finished ($state) at $(Stamp)"
Start-Sleep -Seconds 25
$sc = Get-Process -Name ghostit-winsidecar -ErrorAction SilentlyContinue
if ($sc) { "sidecar is running again (pid $($sc.Id))" } else { 'WARNING: the sidecar is NOT running - start it: Start-ScheduledTask GhostSidecar' }
Remove-Item $Work -Recurse -Force -ErrorAction SilentlyContinue
"launched: $Count. Now count them on the platform (VM terminal, last 15 minutes):"
"select count() rows_, uniqExact(ts) distinct_ from ghost_events where received_dt >= now() - interval 15 minute and machine_id='win-test-01' and type='process_exec' and (comm like 'ghostload_mark%' or file like '%ghostload_marker%')"
