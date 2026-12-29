# PowerShell workloads that run INSIDE the runner's own process, like the original scenarios in capture_windows.ps1. Dot-sourced by that script, which sets
# $Work (the lab folder), $script:GlPool (a pool of random bytes), $script:GlAddr / $script:GlPort (the runner's listener, when the scenario has one)
# and $script:GlVariant (dev or test). The dev variants of the attacks stay in capture_windows.ps1 unchanged; this file holds their TEST variants and new benign work.

# ---- attack test variants: the same behaviour as the dev variant, different sizes, names, timing and tools ----
function S-BulkFileModifyT {   # 60 documents of another type, renamed to a different new extension, deleted
  1..60 | % { [IO.File]::WriteAllBytes("$Work\report_$_.xlsx", [IO.File]::ReadAllBytes($script:GlPool)); Rename-Item "$Work\report_$_.xlsx" "report_$_.xlsx.id-7F3A.enc" }
  Remove-Item "$Work\report_*" -ErrorAction SilentlyContinue; Start-Sleep 1 }
function S-BeaconT {           # 8 calls to the runner's loopback listener, 2 s apart
  1..8 | % { $c = [Net.Sockets.TcpClient]::new(); try { $c.Connect($script:GlAddr, [int]$script:GlPort) } catch {}; $c.Close(); Start-Sleep 2 } }
function S-BeaconSlowT {       # 6 calls to this PC's own LAN address, 7 to 9 s apart, 200 bytes each
  $r = New-Object Random
  1..6 | % { $c = [Net.Sockets.TcpClient]::new(); try { $c.Connect($script:GlAddr, [int]$script:GlPort); $o = New-Object byte[] 200; $c.GetStream().Write($o, 0, $o.Length) } catch {}; $c.Close(); Start-Sleep -Milliseconds (7000 + $r.Next(0, 2000)) } }
function S-LolbinChainT {      # a deeper chain ending in a built-in hashing tool
  cmd.exe /c "powershell.exe -NoProfile -Command ""cmd.exe /c cmd.exe /c certutil.exe -hashfile $($script:GlPool) MD5"" " | Out-Null; Start-Sleep 1 }
function S-ShadowCopyDeleteT { # a COPY of whoami.exe named wbadmin.exe, called with wbadmin's destructive arguments; it can delete nothing
  $f = "$Work\wbadmin.exe"; Copy-Item "$env:SystemRoot\System32\whoami.exe" $f -Force; & $f delete catalog -quiet 2>$null | Out-Null; Remove-Item $f -Force -ErrorAction SilentlyContinue; Start-Sleep 2 }

# ---- benign workloads (legitimate work that uses the same events and tools as the attacks) ----
function PB-PsDiagnostics {    # an administrator's diagnostics: WMI, a hash with certutil, vssadmin LIST shadows, registry query, nslookup, curl to the local listener
  $hash = if ($script:GlVariant -eq "test") { "SHA1" } else { "SHA256" }
  whoami.exe /groups | Out-Null; hostname.exe | Out-Null
  Get-CimInstance Win32_OperatingSystem | Out-Null
  certutil.exe -hashfile $script:GlPool $hash | Out-Null
  vssadmin.exe list shadows 2>$null | Out-Null          # needs elevation to list anything; what is recorded is that the program was started
  reg.exe query "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" 2>$null | Out-Null
  nslookup.exe localhost 2>$null | Out-Null
  curl.exe -s -m 1 "http://$($script:GlAddr):$($script:GlPort)/" 2>$null | Out-Null
  if ($script:GlVariant -eq "test") { Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Select-Object -First 5 | Out-Null; ipconfig.exe /all | Out-Null }
  Start-Sleep 2 }
function PB-UpdateSwap {       # an updater: write the new files, rename the old ones to .old, move the new ones in, delete the .old files
  $t = $script:GlVariant -eq "test"; $n = if ($t) { 40 } else { 25 }; $x = if ($t) { ".exe" } else { ".dll" }; $d = "$Work\upd"
  Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue
  New-Item -ItemType Directory -Force "$d\app", "$d\new" | Out-Null
  1..$n | % { Copy-Item $script:GlPool "$d\app\lib$_$x"; Copy-Item $script:GlPool "$d\new\lib$_$x" }
  1..$n | % { Rename-Item "$d\app\lib$_$x" "lib$_$x.old"; Move-Item "$d\new\lib$_$x" "$d\app\lib$_$x" }
  Remove-Item "$d\app\*.old" -ErrorAction SilentlyContinue
  Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue; Start-Sleep 2 }
function PB-FileSync {         # a sync client: write name.tmp, rename it to the final name, delete tombstones, one small local connection
  $t = $script:GlVariant -eq "test"; $n = if ($t) { 40 } else { 25 }; $d = "$Work\sync"
  Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $d | Out-Null
  $b = [IO.File]::ReadAllBytes($script:GlPool)
  1..$n | % { [IO.File]::WriteAllBytes("$d\f$_.tmp", $b); Move-Item "$d\f$_.tmp" "$d\f$_.dat" -Force }
  1..([int]($n / 5)) | % { Remove-Item "$d\f$_.dat" -ErrorAction SilentlyContinue }
  $c = [Net.Sockets.TcpClient]::new(); try { $c.Connect($script:GlAddr, [int]$script:GlPort) } catch {}; $c.Close()
  Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue; Start-Sleep 2 }
function PB-HealthPoll {       # a monitoring agent's health check: 6 calls to this PC's own LAN address at a FIXED interval (dev 5 s, test 8 s)
  $w = if ($script:GlVariant -eq "test") { 8 } else { 5 }
  1..6 | % { $c = [Net.Sockets.TcpClient]::new(); try { $c.Connect($script:GlAddr, [int]$script:GlPort); $o = [Text.Encoding]::ASCII.GetBytes("GET /health HTTP/1.0`r`n`r`n"); $c.GetStream().Write($o, 0, $o.Length) } catch {}; $c.Close(); Start-Sleep $w } }
