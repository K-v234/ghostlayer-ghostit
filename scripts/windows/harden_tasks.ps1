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
