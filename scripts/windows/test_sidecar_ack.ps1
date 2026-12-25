# test_sidecar_ack.ps1 - WIN-07 live check: does an event survive the sidecar being killed in the middle of a stream?
# Run as Administrator on a Windows endpoint that runs GhostITAgent (new build) and ghostit-winsidecar (new build).
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\test_sidecar_ack.ps1 [-Count 400] [-KillAfterMs 3000] [-DownSeconds 8] [-NoKill]
# It copies cmd.exe to the name ghostload_parent.exe and uses it to start a second copy (ghostload_marker.exe) -Count times in a
# batch loop. The collector names a process start from a lookup that races with a very short-lived child: most starts are recorded
# after the PARENT (comm='ghostload_paren'), the rest after the child itself (comm='ghostload_marke'; names are cut to 15 characters).
# Both names are unique to this test, so the count over both is exact and background activity does not mix in. Counting only one of
# them looks like a loss of 15 to 30 percent that does not exist (25 Dec 2026: 287 + 114 = 401 rows for 400 launches).
# The script kills ghostit-winsidecar after -KillAfterMs, waits -DownSeconds, starts the GhostSidecar task again, waits for the loop
# to end, and prints the query to run on the platform. With -NoKill the sidecar is left alone (control run).
# Pass: rows_ >= -Count (nothing lost); more rows than -Count are the harmless duplicates from a replay, but the number must stop
# growing: run the query again a minute later and it must give the same figure (a growing count means replays never settle).
# Do not count distinct ts: Windows stamps events at about 15 ms granularity, so a fast loop shares timestamps. It touches only its own temp folder.
param([int]$Count = 400, [int]$KillAfterMs = 3000, [int]$DownSeconds = 8, [switch]$NoKill, [string]$Work = (Join-Path $env:TEMP 'ghost_ack_test'))
$ErrorActionPreference = 'Stop'
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw 'Run this in an Administrator PowerShell.' }
if (-not (Get-Process -Name ghostit-winsidecar -ErrorAction SilentlyContinue)) { throw 'ghostit-winsidecar is not running, so there is nothing to test.' }
if ((Get-Service GhostITAgent -ErrorAction SilentlyContinue).Status -ne 'Running') { throw 'GhostITAgent is not running.' }

New-Item -ItemType Directory -Force $Work | Out-Null
$parent = Join-Path $Work 'ghostload_parent.exe'
$marker = Join-Path $Work 'ghostload_marker.exe'
$bat    = Join-Path $Work 'launch.cmd'
Copy-Item (Join-Path $env:SystemRoot 'System32\cmd.exe') $parent -Force
Copy-Item (Join-Path $env:SystemRoot 'System32\cmd.exe') $marker -Force
Set-Content -Path $bat -Encoding ASCII -Value @('@echo off', "for /l %%i in (1,1,$Count) do `"$marker`" /c exit")

function Stamp { (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') + ' UTC' }
$from = Stamp
"started at ${from}: launching $Count marked processes"
$p = Start-Process -FilePath $parent -ArgumentList '/c', "`"$bat`"" -WindowStyle Hidden -PassThru
if (-not $NoKill) {
    Start-Sleep -Milliseconds $KillAfterMs
    Get-Process -Name ghostit-winsidecar -ErrorAction SilentlyContinue | Stop-Process -Force
    "sidecar killed at $(Stamp)"
    Start-Sleep -Seconds $DownSeconds
    Start-ScheduledTask -TaskName GhostSidecar
    "sidecar start requested at $(Stamp)"
}
[void]$p.WaitForExit(600000)
"launch loop finished at $(Stamp)"
Start-Sleep -Seconds 25
$sc = Get-Process -Name ghostit-winsidecar -ErrorAction SilentlyContinue
if ($sc) { "sidecar is running (pid $($sc.Id))" } else { 'WARNING: the sidecar is NOT running - start it: Start-ScheduledTask GhostSidecar' }
Remove-Item $Work -Recurse -Force -ErrorAction SilentlyContinue
"launched: $Count. Now count them on the platform (VM terminal; wait about a minute first):"
"docker exec ghostlayer-ghostit-clickhouse-1 clickhouse-client --query `"select count() rows_, uniqExact(event_uuid) ids_ from ghostit.ghost_events where machine_id='win-test-01' and type='process_exec' and comm in ('ghostload_paren','ghostload_marke') and fromUnixTimestamp64Nano(ts) >= '$($from.Substring(0,19))'`""
