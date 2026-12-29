# Sends the capture log files of a Windows lab run to the VM's receiver (scripts/lab/receive_logs.py).
#   powershell -ExecutionPolicy Bypass -File .\send_logs.ps1 -Server http://192.168.154.130:8098 -From $env:USERPROFILE\ghostlab_dev
param([Parameter(Mandatory)][string]$Server, [Parameter(Mandatory)][string]$From, [string[]]$Names = @("capture.jsonl", "resources.jsonl", "skipped.txt"))
$ErrorActionPreference = "Stop"
foreach ($n in $Names) {
  $p = Join-Path $From $n
  if (Test-Path $p) { Invoke-RestMethod -Method Put -Uri "$Server/$n" -InFile $p | Out-Null; "sent $n " + (Get-Item $p).Length } else { "no $n" }
}
