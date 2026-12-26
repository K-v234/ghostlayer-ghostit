# GIE lab capture, Windows. HARMLESS simulations only, confined to $Work (inside Documents on purpose: the agent reports file writes only in user-data folders such as Documents and Downloads). No malware, no real shadow-copy deletion, nothing leaves this machine.
# Run in a normal (not elevated) PowerShell:  .\capture_windows.ps1 -HostId win-test-01 [-Rounds 3]
param([Parameter(Mandatory)][string]$HostId, [int]$Rounds = 3, [string]$Out = "$env:USERPROFILE\ghostlab_capture", [string]$Work = "$env:USERPROFILE\Documents\ghostlab")
$ErrorActionPreference = "Continue"
New-Item -ItemType Directory -Force $Out, $Work | Out-Null
$Log = Join-Path $Out "capture.jsonl"; if (-not (Test-Path $Log)) { New-Item $Log -ItemType File | Out-Null }
function Now { [math]::Round(([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0), 3).ToString([cultureinfo]::InvariantCulture) }
function Mark($kind, $extra = "") { Add-Content -Path $Log -Value ('{"kind":"' + $kind + '","host":"' + $HostId + '","platform":"windows","operator":"' + $env:USERNAME + '","pid":' + $PID + ',"t":' + (Now) + $extra + '}') -Encoding ascii }
function Period($id, $run, $fn, $secs) {
  Mark run_start (',"scenario_id":"' + $id + '","run_id":"' + $run + '"')
  $end = (Get-Date).AddSeconds($secs); while ((Get-Date) -lt $end) { & $fn }
  Mark run_end (',"scenario_id":"' + $id + '","run_id":"' + $run + '"')
  Start-Sleep 45     # guard: effects trail the action; these seconds are never trusted
}
# ---- benign ----
function B-DevBuild { 1..6 | % { Set-Content "$Work\o$_.c" ("x" * 5000) }; Get-ChildItem $Work | Out-Null; Start-Sleep 1 }
function B-OfficeIdle { Get-Date | Out-Null; Start-Sleep 4; Get-Process | Select -First 20 | Out-Null }
function B-BackupJob { 1..30 | % { [IO.File]::WriteAllBytes("$Work\f$_.dat", (New-Object byte[] 20000)) }; Compress-Archive "$Work\f*.dat" "$Work\bk.zip" -Force; Remove-Item "$Work\bk.zip", "$Work\f*.dat" -ErrorAction SilentlyContinue; Start-Sleep 2 }
function B-AdminScript { whoami | Out-Null; Get-Service | Out-Null; ipconfig | Out-Null; Get-Process | Out-Null; Start-Sleep 2 }
function B-Patching { Get-HotFix | Out-Null; Start-Sleep 2 }
# ---- harmless simulations ----
function S-BulkFileModify { 1..40 | % { $b = New-Object byte[] 8000; (New-Object Random).NextBytes($b); [IO.File]::WriteAllBytes("$Work\doc$_.docx", $b); Rename-Item "$Work\doc$_.docx" "doc$_.docx.locked" }; Remove-Item "$Work\doc*" -ErrorAction SilentlyContinue; Start-Sleep 1 }
function S-Beacon { $l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0); $l.Start(); $p = $l.LocalEndpoint.Port
  1..6 | % { $c = [Net.Sockets.TcpClient]::new(); $c.Connect("127.0.0.1", $p); $l.AcceptTcpClient().Close(); $c.Close(); Start-Sleep 1 }; $l.Stop() }
function S-ShadowCopyDelete {  # a COPY of whoami.exe named vssadmin.exe: the name and arguments look like the real attack, but it can delete nothing
  $f = "$Work\vssadmin.exe"; Copy-Item "$env:SystemRoot\System32\whoami.exe" $f -Force; & $f delete shadows /all /quiet 2>$null | Out-Null; Remove-Item $f -Force -ErrorAction SilentlyContinue; Start-Sleep 2 }
function S-LolbinChain { cmd.exe /c "powershell.exe -NoProfile -Command ""cmd.exe /c echo ghostlab"" " | Out-Null; Start-Sleep 1 }

Write-Host "capture log: $Log  host=$HostId rounds=$Rounds (do not use this PC for anything else while it runs)"
Mark baseline_start; Start-Sleep 180; Mark baseline_end; Start-Sleep 45
$plan = @(@("benign_dev_build","B-DevBuild"),@("benign_office_idle","B-OfficeIdle"),@("benign_backup_job","B-BackupJob"),@("benign_admin_script","B-AdminScript"),@("benign_patching","B-Patching"),
          @("sim_bulk_file_modify","S-BulkFileModify"),@("sim_beacon","S-Beacon"),@("sim_shadow_copy_delete","S-ShadowCopyDelete"),@("sim_lolbin_chain","S-LolbinChain"))
foreach ($r in 1..$Rounds) { foreach ($p in $plan) { Write-Host "round ${r}: $($p[0])"; Period $p[0] ("{0}#{1}#r{2}" -f $p[0], $HostId, $r) $p[1] 90 } }
Remove-Item $Work -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "done. Next: export events for $HostId covering the capture period (docs/runbooks/lab-capture.md step 3)."
