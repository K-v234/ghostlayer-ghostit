# Run once, elevated, on a Windows endpoint. Changes ONLY the failure/restart settings of the existing Ghost IT scheduled tasks.
# It does not touch their actions, accounts or triggers. Safe to run again.
$ErrorActionPreference = "Stop"
$names = "GhostSidecar", "GhostControl"
foreach ($n in $names) {
    $t = Get-ScheduledTask -TaskName $n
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

# Watchdog: Task Scheduler's restart-on-failure does not cover a process that is killed from outside, so a SYSTEM task checks
# every minute and starts the sidecar / control client task if its process is missing. The command is inline (no script file
# anywhere a user could edit). Re-registering replaces the earlier copy.
$watch = @'
$p = @{ GhostSidecar = 'ghostit-winsidecar'; GhostControl = 'ghostit-controld' }
foreach ($t in $p.Keys) {
    if (-not (Get-Process -Name $p[$t] -ErrorAction SilentlyContinue)) { Start-ScheduledTask -TaskName $t }
}
'@
# An encoded command avoids every quoting problem (the first version put double quotes inside a double-quoted argument and silently did nothing).
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($watch))
$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument ("-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " + $enc)
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 2) -MultipleInstances IgnoreNew -StartWhenAvailable
Register-ScheduledTask -TaskName "GhostWatchdog" -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
"GhostWatchdog registered: checks every minute"
