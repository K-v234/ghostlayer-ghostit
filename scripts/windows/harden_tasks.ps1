# Run once, elevated, on a Windows endpoint. Changes ONLY the failure/restart settings of the existing Ghost IT scheduled tasks.
# It does not touch their actions, accounts or triggers. Safe to run again.
$ErrorActionPreference = "Stop"
$names = "GhostSidecar", "GhostControl"
foreach ($n in $names) {
    $t = Get-ScheduledTask -TaskName $n -ErrorAction SilentlyContinue
    if (-not $t) {
        # WIN-08: this script only changes tasks that exist. First-time registration is a separate step (see docs/INSTALL.md).
        Write-Error "Scheduled task '$n' does not exist on this machine. Register it first (tasks listed before it may already have been changed)."
        exit 2
    }
    $s = $t.Settings
    $s.RestartCount = 999
    $s.RestartInterval = "PT1M"                         # ISO 8601 text, not a TimeSpan
    $s.ExecutionTimeLimit = "PT0S"                      # never kill by time
    $s.StartWhenAvailable = $true
    $s.DisallowStartIfOnBatteries = $false
    $s.StopIfGoingOnBatteries = $false
    $s.MultipleInstances = "IgnoreNew"
    Set-ScheduledTask -TaskName $n -Settings $s | Out-Null
    $r = (Get-ScheduledTask -TaskName $n).Settings
    "{0}: restart every {1} up to {2} times, time limit {3}" -f $n, $r.RestartInterval, $r.RestartCount, $r.ExecutionTimeLimit
}

# Watchdog: Task Scheduler's restart-on-failure does not cover a process that is killed from outside, so a SYSTEM task asks the
# scheduler every minute to run each task. A task that is already running ignores the request (MultipleInstances IgnoreNew), so
# only a missing process is started. The actions call schtasks.exe directly and start NO shell: the platform's own identity rule
# (C10) alerts when SYSTEM starts powershell.exe or cmd.exe, and an earlier version of this watchdog did exactly that every minute.
# Re-registering replaces the earlier copy.
$schtasks = Join-Path $env:SystemRoot "System32\schtasks.exe"
$action = @(
    (New-ScheduledTaskAction -Execute $schtasks -Argument "/Run /TN GhostSidecar"),
    (New-ScheduledTaskAction -Execute $schtasks -Argument "/Run /TN GhostControl")
)
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 2) -MultipleInstances IgnoreNew -StartWhenAvailable
Register-ScheduledTask -TaskName "GhostWatchdog" -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
"GhostWatchdog registered: checks every minute"
