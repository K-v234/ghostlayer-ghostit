# GIE lab capture, Windows: a QUIET BASELINE only. Runs nothing; it writes the labelling log (baseline_start .. baseline_end) and waits.
# Windows and its own background programs keep running as they normally do; that ambient activity is the point.
# Do NOT use this PC while it waits: anything you do in this period is labelled benign too. Do not run it at the same time as a Linux capture.
# Run in a normal (not elevated) PowerShell:   .\baseline_windows.ps1 -HostId win-test-01 [-Minutes 150]
# Ctrl+C ends it early and still writes baseline_end (the baseline is then only as long as it really was). Closing the window does NOT: the log would
# be unbalanced and the dataset builder refuses it, so repeat the baseline.
# The PC is kept awake while this runs (sleep would leave a gap that the dataset builder drops).
param([Parameter(Mandatory)][string]$HostId, [int]$Minutes = 150, [string]$Out = "$env:USERPROFILE\ghostlab_baseline")
$ErrorActionPreference = "Continue"
New-Item -ItemType Directory -Force $Out | Out-Null
$Log = Join-Path $Out "capture.jsonl"; if (-not (Test-Path $Log)) { New-Item $Log -ItemType File | Out-Null }
function Now { [math]::Round(([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0), 3).ToString([cultureinfo]::InvariantCulture) }
function Mark($kind) { Add-Content -Path $Log -Value ('{"kind":"' + $kind + '","host":"' + $HostId + '","platform":"windows","operator":"' + $env:USERNAME + '","pid":' + $PID + ',"t":' + (Now) + '}') -Encoding ascii }
try {
  Add-Type -Namespace Ghost -Name Power -MemberDefinition '[DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint flags);'
  [Ghost.Power]::SetThreadExecutionState([uint32]2147483649) | Out-Null     # ES_CONTINUOUS | ES_SYSTEM_REQUIRED: no sleep while this window is open
} catch { Write-Host "could not keep the PC awake; turn sleep off in Settings for this period" }
Write-Host "quiet baseline on $HostId for $Minutes min, log $Log. Do not touch this PC until it prints DONE."
Mark baseline_start
try { Start-Sleep -Seconds ($Minutes * 60) } finally { Mark baseline_end; try { [Ghost.Power]::SetThreadExecutionState([uint32]2147483648) | Out-Null } catch {} }
Write-Host "DONE"
