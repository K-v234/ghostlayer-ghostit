# GIE lab capture, Windows. HARMLESS simulations only, confined to $Work (inside Documents on purpose: the agent reports file writes only in user-data folders such as Documents and Downloads). No malware, no real shadow-copy deletion, nothing leaves this machine.
# Run in a normal (not elevated) PowerShell:  .\capture_windows.ps1 -HostId win-test-01 [-Rounds 3] [-SkipBaseline]
# Windows has no sensor events for failed logons or privilege changes, so the two Linux scenarios auth_bruteforce and priv_misuse have no Windows counterpart here (they would be undetectable, not harmless).
param([Parameter(Mandatory)][string]$HostId, [int]$Rounds = 3, [string[]]$Only = @(), [switch]$SkipBaseline, [int]$Secs = 90, [string]$Out = "$env:USERPROFILE\ghostlab_capture", [string]$Work = "$env:USERPROFILE\Documents\ghostlab")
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
function B-Install { $d = "$Work\inst"; Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force "$d\pkg" | Out-Null; 1..25 | % { $b = New-Object byte[] 30000; (New-Object Random).NextBytes($b); [IO.File]::WriteAllBytes("$d\pkg\lib$_.dll", $b) }; Compress-Archive "$d\pkg" "$d\pkg.zip" -Force; Expand-Archive "$d\pkg.zip" "$d\root" -Force; Get-ChildItem "$d\root" -Recurse | Out-Null; reg query "HKCU\Software" 2>$null | Out-Null; Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue; Start-Sleep 2 }
function B-LargeCopy { $d = "$Work\big"; New-Item -ItemType Directory -Force $d | Out-Null; $b = New-Object byte[] 40MB; (New-Object Random).NextBytes($b); [IO.File]::WriteAllBytes("$d\a.bin", $b); Copy-Item "$d\a.bin" "$d\b.bin"; Get-FileHash "$d\a.bin", "$d\b.bin" | Out-Null; Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue; Start-Sleep 2 }
function B-Archive { $d = "$Work\arc"; Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force "$d\in" | Out-Null; 1..40 | % { Set-Content "$d\in\t$_.txt" ("a" * 15000) }; Compress-Archive "$d\in" "$d\o.zip" -Force; Expand-Archive "$d\o.zip" "$d\out" -Force; Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue; Start-Sleep 2 }
function B-Browse { $l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0); $l.Start(); $p = $l.LocalEndpoint.Port; $r = New-Object Random
  1..25 | % { $c = [Net.Sockets.TcpClient]::new(); $c.Connect("127.0.0.1", $p); $s = $l.AcceptTcpClient(); $o = New-Object byte[] ($r.Next(500, 4000)); $s.GetStream().Write($o, 0, $o.Length); $s.Close(); $c.Close(); Start-Sleep -Milliseconds (@(100, 100, 300, 2000)[$r.Next(0, 4)]) }; $l.Stop() }
function B-LogRotate { $d = "$Work\log"; New-Item -ItemType Directory -Force $d | Out-Null; 1..3000 | % { "2026-01-01 service line $_ ok" } | Set-Content "$d\app.log"; Copy-Item "$d\app.log" "$d\app.log.1"; Compress-Archive "$d\app.log.1" "$d\app.log.1.zip" -Force; Clear-Content "$d\app.log"; Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue; Start-Sleep 3 }
function B-SysInfo { systeminfo | Out-Null; Get-NetAdapter -ErrorAction SilentlyContinue | Out-Null; Get-Volume -ErrorAction SilentlyContinue | Out-Null; netstat -an | Out-Null; Start-Sleep 3 }
# ---- harmless simulations ----
function S-BulkFileModify { 1..40 | % { $b = New-Object byte[] 8000; (New-Object Random).NextBytes($b); [IO.File]::WriteAllBytes("$Work\doc$_.docx", $b); Rename-Item "$Work\doc$_.docx" "doc$_.docx.locked" }; Remove-Item "$Work\doc*" -ErrorAction SilentlyContinue; Start-Sleep 1 }
function S-Beacon { $l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0); $l.Start(); $p = $l.LocalEndpoint.Port
  1..6 | % { $c = [Net.Sockets.TcpClient]::new(); $c.Connect("127.0.0.1", $p); $l.AcceptTcpClient().Close(); $c.Close(); Start-Sleep 1 }; $l.Stop() }
function S-BeaconSlow {  # a timer-driven call-out to ONE non-loopback address: this machine's own LAN address (the traffic never leaves the PC), every 5 s +-1 s
  $ip = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" } | Select-Object -First 1).IPAddress
  if (-not $ip) { Start-Sleep 5; return }
  $l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Parse($ip), 0); $l.Start(); $p = $l.LocalEndpoint.Port; $r = New-Object Random
  1..6 | % { $c = [Net.Sockets.TcpClient]::new(); $c.Connect($ip, $p); $s = $l.AcceptTcpClient(); $o = New-Object byte[] 200; $c.GetStream().Write($o, 0, $o.Length); $s.Close(); $c.Close(); Start-Sleep -Milliseconds (4000 + $r.Next(0, 2000)) }; $l.Stop() }
function S-ShadowCopyDelete {  # a COPY of whoami.exe named vssadmin.exe: the name and arguments look like the real attack, but it can delete nothing
  $f = "$Work\vssadmin.exe"; Copy-Item "$env:SystemRoot\System32\whoami.exe" $f -Force; & $f delete shadows /all /quiet 2>$null | Out-Null; Remove-Item $f -Force -ErrorAction SilentlyContinue; Start-Sleep 2 }
function S-LolbinChain { cmd.exe /c "powershell.exe -NoProfile -Command ""cmd.exe /c echo ghostlab"" " | Out-Null; Start-Sleep 1 }

Write-Host "capture log: $Log  host=$HostId rounds=$Rounds (do not use this PC for anything else while it runs)"
if (-not $SkipBaseline) { Mark baseline_start; Start-Sleep 180; Mark baseline_end; Start-Sleep 45 }   # 3 min is too short to learn from: use baseline_windows.ps1 for the real baseline, then -SkipBaseline here
$plan = @(@("benign_dev_build","B-DevBuild"),@("benign_office_idle","B-OfficeIdle"),@("benign_backup_job","B-BackupJob"),@("benign_admin_script","B-AdminScript"),@("benign_patching","B-Patching"),@("benign_install","B-Install"),@("benign_large_copy","B-LargeCopy"),@("benign_archive","B-Archive"),@("benign_browse","B-Browse"),@("benign_log_rotate","B-LogRotate"),@("benign_sysinfo","B-SysInfo"),
          @("sim_bulk_file_modify","S-BulkFileModify"),@("sim_beacon","S-Beacon"),@("sim_shadow_copy_delete","S-ShadowCopyDelete"),@("sim_lolbin_chain","S-LolbinChain"),@("sim_beacon_slow","S-BeaconSlow"))
if ($Only.Count -gt 0) { $plan = @($plan | Where-Object { $Only -contains $_[0] }) }
foreach ($r in 1..$Rounds) { foreach ($p in $plan) { Write-Host "round ${r}: $($p[0])"; Period $p[0] ("{0}#{1}#r{2}" -f $p[0], $HostId, $r) $p[1] $Secs } }
Remove-Item $Work -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "done. Next: export events for $HostId covering the capture period (docs/runbooks/lab-capture.md step 3)."
