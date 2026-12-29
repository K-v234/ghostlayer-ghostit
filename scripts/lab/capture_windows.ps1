# GIE lab capture, Windows. HARMLESS simulations only, confined to $Work (inside Documents on purpose: the agent reports file writes only in user-data folders such as Documents and Downloads). No malware, no real shadow-copy deletion, nothing leaves this machine.
# Run in a normal (not elevated) PowerShell:  .\capture_windows.ps1 -HostId win-test-01 [-Rounds 3] [-SkipBaseline] [-Suite basic|dev|test|all] [-SelfTest]
# -Suite basic (default) is the original 16 PowerShell scenarios. dev / test / all add the interpreter variants (cmd, Windows Script Host, installed Python) and the extra benign
# workloads of docs/runbooks/lab-capture.md section 2c. -SelfTest runs every workload once, writes NO capture log, and says which ones work on this PC.
# Needs the whole scripts\lab folder (use fetch_lab_scripts.ps1): the workloads live in windows_workloads\.
# Windows has no sensor events for failed logons or privilege changes, so the two Linux scenarios auth_bruteforce and priv_misuse have no Windows counterpart here (they would be undetectable, not harmless).
param([Parameter(Mandatory)][string]$HostId, [int]$Rounds = 3, [string[]]$Only = @(), [switch]$SkipBaseline, [int]$Secs = 90, [string]$Out = "$env:USERPROFILE\ghostlab_capture", [string]$Work = "$env:USERPROFILE\Documents\ghostlab",
      [ValidateSet("basic", "dev", "test", "all")][string]$Suite = "basic", [switch]$SelfTest)
$ErrorActionPreference = "Continue"
if ((Split-Path $Work -Leaf) -ne "ghostlab") { throw "the lab folder must be named 'ghostlab' (this script deletes what it leaves in it): got '$Work'" }
New-Item -ItemType Directory -Force $Out, $Work | Out-Null
Set-Content (Join-Path $Work ".glmarker") "ghostlab" -Encoding ascii                 # the workloads and the clean-up refuse to touch a folder without this file
$Log = Join-Path $Out "capture.jsonl"; if (-not (Test-Path $Log)) { New-Item $Log -ItemType File | Out-Null }
function Now { [math]::Round(([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0), 3).ToString([cultureinfo]::InvariantCulture) }
function Mark($kind, $extra = "") { Add-Content -Path $Log -Value ('{"kind":"' + $kind + '","host":"' + $HostId + '","platform":"windows","operator":"' + $env:USERNAME + '","pid":' + $PID + ',"t":' + (Now) + $extra + '}') -Encoding ascii }
function Period($id, $run, $fn, $secs, $net = "none") {
  if ($net -ne "none" -and -not (Start-Listener $net)) { Write-Host "BLOCKED: $id needs a $net address and none is available; skipped"; Add-Content (Join-Path $Out "skipped.txt") "$id no $net address"; return }
  if (Get-Command Reset-AgentSampler -ErrorAction SilentlyContinue) { Reset-AgentSampler }
  Mark run_start (',"scenario_id":"' + $id + '","run_id":"' + $run + '"')
  $end = (Get-Date).AddSeconds($secs); while ((Get-Date) -lt $end) { Run-One $fn | Out-Null; if (Get-Command Sample-Agent -ErrorAction SilentlyContinue) { Sample-Agent } }
  Mark run_end (',"scenario_id":"' + $id + '","run_id":"' + $run + '"')
  Stop-Listener; Clear-Work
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


# ---- workloads in other interpreters (suite dev / test / all) ----
$Lab = $PSScriptRoot
$WL = Join-Path $Lab "windows_workloads"
foreach ($f in @("agent_sampler.ps1", "ps_workloads.ps1")) { if (Test-Path (Join-Path $WL $f)) { . (Join-Path $WL $f) } }
$script:Listener = $null; $script:GlAddr = ""; $script:GlPort = 0; $script:GlVariant = "dev"; $script:PyExe = $null
$script:GlPool = Join-Path $Work "pool.bin"
function Get-LanIp { (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" } | Select-Object -First 1).IPAddress }
function Start-Listener($mode) {   # a listener that never accepts: the connection is complete in the kernel, nothing in this process shows up as the traffic's owner
  $ip = if ($mode -eq "loopback") { "127.0.0.1" } else { Get-LanIp }
  if (-not $ip) { return $false }
  $l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Parse($ip), 0); $l.Start(500)
  $script:Listener = $l; $script:GlAddr = $ip; $script:GlPort = $l.LocalEndpoint.Port
  $env:GL_ADDR = $ip; $env:GL_PORT = [string]$script:GlPort; return $true }
function Stop-Listener { if ($script:Listener) { try { $script:Listener.Stop() } catch {}; $script:Listener = $null } }
function Clear-Work { if (-not (Test-Path (Join-Path $Work ".glmarker"))) { return }; Get-ChildItem $Work -Force -ErrorAction SilentlyContinue | Where-Object { @("jobs", "pool.bin", ".glmarker") -notcontains $_.Name } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue }
function Remove-Lab { if (Test-Path (Join-Path $Work ".glmarker")) { Remove-Item $Work -Recurse -Force -ErrorAction SilentlyContinue } }
function Find-Python {
  foreach ($c in @("python.exe", "python3.exe")) {
    foreach ($g in @(Get-Command $c -All -ErrorAction SilentlyContinue)) {
      if (-not $g.Source) { continue }
      try { $o = & $g.Source -c "print(40+2)" 2>$null; if (("$o").Trim() -eq "42") { return $g.Source } } catch {}
    }
  }
  return $null }
function Neutral($name, $ext) {   # a job's file name says nothing about what it does: the command line is part of what a scorer sees
  $h = [Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($name))
  "j" + (($h[0..3] | ForEach-Object { $_.ToString("x2") }) -join "") + "." + $ext }
function Install-Job($name, $ext) {
  $src = Join-Path $WL "$name.$ext"; $dst = Join-Path $JobDir (Neutral $name $ext)
  [IO.File]::WriteAllText($dst, (([IO.File]::ReadAllText($src)) -replace "`r?`n", "`r`n"), [Text.Encoding]::ASCII); return $dst }
function Invoke-Ext($file, $interp) {   # runs one iteration of an external-interpreter workload and returns its exit code
  switch ($interp) {
    "cmd"    { & cmd.exe /d /c $file | Out-Null; return $LASTEXITCODE }
    "python" { & $script:PyExe $file | Out-Null; return $LASTEXITCODE }
    "wsh"    { $p = Start-Process -FilePath "wscript.exe" -ArgumentList @("//B", "//Nologo", $file) -Wait -PassThru -WindowStyle Hidden; return $p.ExitCode }
  } }
function JobSpec($id, $variant, $net, $interp, $name, $ps = "") { @{ id = $id; variant = $variant; net = $net; interp = $interp; name = $name; ps = $ps } }
function Build-Jobs([string]$suite) {
  $beh = @("bulk_file_modify", "beacon", "beacon_slow", "lolbin_chain", "shadow_copy_delete")
  $net = @{ bulk_file_modify = "none"; beacon = "loopback"; beacon_slow = "lan"; lolbin_chain = "none"; shadow_copy_delete = "none" }
  $ext = @{ cmd = "cmd"; wsh = "vbs"; python = "py" }
  $psT = @{ bulk_file_modify = "S-BulkFileModifyT"; beacon = "S-BeaconT"; beacon_slow = "S-BeaconSlowT"; lolbin_chain = "S-LolbinChainT"; shadow_copy_delete = "S-ShadowCopyDeleteT" }
  $jobs = @()
  foreach ($variant in @("dev", "test")) {
    if ($suite -ne "all" -and $suite -ne $variant) { continue }
    $t = if ($variant -eq "test") { "_t" } else { "" }
    foreach ($i in @("cmd", "wsh", "python")) { foreach ($b in $beh) { $jobs += ,(JobSpec "sim_${b}_${i}${t}" $variant $net[$b] $i $b) } }
    if ($variant -eq "test") { foreach ($b in $beh) { $jobs += ,(JobSpec "sim_${b}_powershell_t" "test" $net[$b] "powershell" $b $psT[$b]) } }
    $jobs += ,(JobSpec "benign_ps_diagnostics${t}" $variant "loopback" "powershell" "ps_diagnostics" "PB-PsDiagnostics")
    $jobs += ,(JobSpec "benign_archive_tar${t}" $variant "none" "cmd" "archive_tar")
    $jobs += ,(JobSpec "benign_backup_restore${t}" $variant "none" "cmd" "backup_restore")
    $jobs += ,(JobSpec "benign_file_sync${t}" $variant "loopback" "powershell" "file_sync" "PB-FileSync")
    $jobs += ,(JobSpec "benign_dev_build_cmd${t}" $variant "none" "cmd" "dev_build")
    $jobs += ,(JobSpec "benign_web_python${t}" $variant "loopback" "python" "web")
    $jobs += ,(JobSpec "benign_health_poll_cmd${t}" $variant "lan" "cmd" "health_poll")
    $jobs += ,(JobSpec "benign_health_poll_python${t}" $variant "lan" "python" "health_poll")
    $jobs += ,(JobSpec "benign_health_poll_powershell${t}" $variant "lan" "powershell" "health_poll" "PB-HealthPoll")
    if ($variant -eq "dev") {
      $jobs += ,(JobSpec "benign_update_swap" "dev" "none" "powershell" "update_swap" "PB-UpdateSwap")
      $jobs += ,(JobSpec "benign_dev_build_python" "dev" "none" "python" "dev_build")
      $jobs += ,(JobSpec "benign_web_curl" "dev" "loopback" "cmd" "web_curl")
      $jobs += ,(JobSpec "benign_wsh_inventory" "dev" "loopback" "wsh" "inventory")
    }
  }
  return $jobs }
function Prepare-Lab {
  if ($Work -match "\s") { throw "the lab folder '$Work' contains a space; the interpreter workloads need a path without one. Use  -Work C:\Users\Public\Documents\ghostlab" }
  $script:JobDir = Join-Path $Work "jobs"; New-Item -ItemType Directory -Force $script:JobDir | Out-Null
  Set-Content (Join-Path $Work ".glmarker") "ghostlab" -Encoding ascii                 # the workloads refuse to touch a folder without this file
  if (-not (Test-Path $script:GlPool)) { $b = New-Object byte[] 8000; (New-Object Random).NextBytes($b); [IO.File]::WriteAllBytes($script:GlPool, $b) }
  $env:GL_WORK = $Work; $env:GL_POOL = $script:GlPool
  $script:PyExe = Find-Python
  if (-not $script:PyExe) { Write-Host "BLOCKED: no working Python found (python.exe printing 42 for 40+2). Python workloads will be skipped; install Python from python.org to run them." }
}
function Resolve-Job($j) {   # -> $null (skipped, with the reason printed) or the plan entry (id, what to run, listener kind)
  if ($j.interp -eq "python" -and -not $script:PyExe) { Write-Host "BLOCKED: $($j.id) needs Python; skipped"; Add-Content (Join-Path $Out "skipped.txt") "$($j.id) no python"; return $null }
  if ($j.ps) { return ,@($j.id, @{ ps = $j.ps; variant = $j.variant }, $j.net) }
  $ext = @{ cmd = "cmd"; wsh = "vbs"; python = "py" }[$j.interp]
  return ,@($j.id, @{ file = (Install-Job $j.name $ext); interp = $j.interp; variant = $j.variant }, $j.net) }
function Run-One($spec) {   # one iteration of a scenario; the exit code of an external interpreter is returned
  $script:GlVariant = $spec.variant; $env:GL_VARIANT = $spec.variant
  if ($spec.ps) { & $spec.ps; return }
  return (Invoke-Ext $spec.file $spec.interp) }

if (Get-Command Start-AgentSampler -ErrorAction SilentlyContinue) { Start-AgentSampler $Out }
Write-Host "capture log: $Log  host=$HostId rounds=$Rounds (do not use this PC for anything else while it runs)"
if (-not $SkipBaseline -and -not $SelfTest) { Mark baseline_start; Start-Sleep 180; Mark baseline_end; Start-Sleep 45 }   # 3 min is too short to learn from: use baseline_windows.ps1 for the real baseline, then -SkipBaseline here
$plan = @(@("benign_dev_build","B-DevBuild"),@("benign_office_idle","B-OfficeIdle"),@("benign_backup_job","B-BackupJob"),@("benign_admin_script","B-AdminScript"),@("benign_patching","B-Patching"),@("benign_install","B-Install"),@("benign_large_copy","B-LargeCopy"),@("benign_archive","B-Archive"),@("benign_browse","B-Browse"),@("benign_log_rotate","B-LogRotate"),@("benign_sysinfo","B-SysInfo"),
          @("sim_bulk_file_modify","S-BulkFileModify"),@("sim_beacon","S-Beacon"),@("sim_shadow_copy_delete","S-ShadowCopyDelete"),@("sim_lolbin_chain","S-LolbinChain"),@("sim_beacon_slow","S-BeaconSlow"))
$plan = @($plan | ForEach-Object { , @($_[0], @{ ps = $_[1]; variant = "dev" }, "none") })   # the original scenarios own their listeners
if ($Suite -ne "basic" -or $SelfTest) {
  Prepare-Lab
  if ($Suite -eq "basic") { $Suite = "all" }
  $ext = @(Build-Jobs $Suite | ForEach-Object { Resolve-Job $_ } | Where-Object { $_ })
  $plan = if ($Suite -eq "dev" -or $Suite -eq "all") { @($plan) + $ext } else { $ext }
  if ($Suite -eq "test") { $plan = $ext }
}
if ($Only.Count -gt 0) { $plan = @($plan | Where-Object { $Only -contains $_[0] }) }
if ($plan.Count -eq 0) { throw "nothing to run: every scenario was skipped or filtered out by -Only" }
if ($SelfTest) {
  $ok = 0; $bad = 0
  foreach ($p in $plan) {
    $t0 = Get-Date; $note = "ok"; $conns = 0
    if ($p[2] -ne "none" -and -not (Start-Listener $p[2])) { Write-Host ("{0,-40} BLOCKED  no {1} address" -f $p[0], $p[2]); $bad++; continue }
    try { $rc = Run-One $p[1]; if ($rc -is [array]) { $rc = $rc[-1] }; if (($rc -is [int]) -and $rc -ne 0) { $note = "FAIL exit code $rc" } } catch { $note = "FAIL " + $_.Exception.Message }
    if ($p[2] -ne "none" -and $script:Listener) { while ($script:Listener.Pending()) { try { $script:Listener.AcceptTcpClient().Close(); $conns++ } catch { break } }
      if ($conns -lt 1 -and $note -eq "ok") { $note = "FAIL no connection reached the listener (proxy or firewall in the way?)" } }
    Stop-Listener; Clear-Work
    if ($note -eq "ok") { $ok++ } else { $bad++ }
    Write-Host ("{0,-40} {1,5:n0} s  connections {2,3}  {3}" -f $p[0], ((Get-Date) - $t0).TotalSeconds, $conns, $note)
  }
  Write-Host "self-test: $ok ok, $bad not ok. Nothing was written to a capture log."
  Remove-Lab
  return
}
Write-Host ("plan: {0} scenarios x {1} rounds, {2} s each plus a 45 s guard = about {3:n0} minutes" -f $plan.Count, $Rounds, $Secs, ($plan.Count * $Rounds * ($Secs + 45) / 60))
foreach ($r in 1..$Rounds) { foreach ($p in $plan) { Write-Host "round ${r}: $($p[0])"; Period $p[0] ("{0}#{1}#r{2}" -f $p[0], $HostId, $r) $p[1] $Secs $p[2] } }
Remove-Lab
Write-Host "done. Next: export events for $HostId covering the capture period (docs/runbooks/lab-capture.md step 3)."
