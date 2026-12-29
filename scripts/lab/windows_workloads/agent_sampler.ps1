# Samples the Ghost IT agent's own resource use on this PC so an evaluation can report what the agent costs. Dot-source it, call Start-AgentSampler once,
# then call Sample-Agent in a wait loop (it writes one line at most every 10 s) and Reset-AgentSampler at the start of each measured period.
# Needs no elevation: it reads the Windows performance counters "Process\% Processor Time" and "Process\Working Set" for the instance GhostITAgent.
# cpu_pct is the share of ONE core (100 = one core fully busy). A counter that cannot be read is written as null: never as 0.
function AgNow { [math]::Round(([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0), 3).ToString([cultureinfo]::InvariantCulture) }
function AgNum($x) { if ($null -eq $x) { "null" } else { ([double]$x).ToString([cultureinfo]::InvariantCulture) } }
function Start-AgentSampler([string]$OutDir, [string]$Instance = "GhostITAgent") {
  New-Item -ItemType Directory -Force $OutDir | Out-Null
  $script:AgFile = Join-Path $OutDir "resources.jsonl"
  $script:AgProc = $Instance
  $script:AgNext = Get-Date
  $script:AgCpu = $null; $script:AgWs = $null
  try { $script:AgCpu = New-Object Diagnostics.PerformanceCounter("Process", "% Processor Time", $Instance, $true); [void]$script:AgCpu.NextValue() } catch { $script:AgCpu = $null }
  try { $script:AgWs = New-Object Diagnostics.PerformanceCounter("Process", "Working Set", $Instance, $true); [void]$script:AgWs.NextValue() } catch { $script:AgWs = $null }
  if (-not $script:AgCpu -and -not $script:AgWs) { Write-Host "agent resource sampler: the process '$Instance' has no performance counters here, so resource use will be recorded as unmeasured" }
}
function Reset-AgentSampler { if ($script:AgCpu) { try { [void]$script:AgCpu.NextValue() } catch {} }; $script:AgNext = (Get-Date).AddSeconds(10) }
function Sample-Agent {
  if (-not $script:AgFile -or (Get-Date) -lt $script:AgNext) { return }
  $script:AgNext = (Get-Date).AddSeconds(10)
  $cpu = $null; $ws = $null
  if ($script:AgCpu) { try { $cpu = [math]::Round($script:AgCpu.NextValue(), 1) } catch {} }
  if ($script:AgWs) { try { $ws = [math]::Round($script:AgWs.NextValue() / 1MB, 1) } catch {} }
  Add-Content -Path $script:AgFile -Value ('{"t":' + (AgNow) + ',"proc":"' + $script:AgProc + '","cpu_pct":' + (AgNum $cpu) + ',"ws_mb":' + (AgNum $ws) + ',"cores":' + [Environment]::ProcessorCount + '}') -Encoding ascii
}
