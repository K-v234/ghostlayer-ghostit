<#
.SYNOPSIS
  Process-creation command-line auditing for the Ghost IT Windows agent.

.DESCRIPTION
  The agent reads the command line of a program from its memory, which loses programs that exit within milliseconds (for example vssadmin).
  Windows Security event 4688 carries the command line of every process start, but only when BOTH settings below are on:
    1. Audit Process Creation (success)                         auditpol subcategory {0CCE922B-69AE-11D9-BED3-505054503030}
    2. Include command line in process creation events          HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit\ProcessCreationIncludeCmdLine_Enabled = 1
  Default (no switch): report only, changes nothing.
    -Enable  turns on whichever of the two is off. Anything already on is LEFT AS IS and is not recorded as ours.
    -Undo    turns off ONLY what a previous -Enable of this script turned on (marker in HKLM\SOFTWARE\GhostLayer\GhostIT). A setting that was already on
             before (the customer's own security team) is never touched.
  Needs an elevated PowerShell for -Enable and -Undo. A domain Group Policy that sets these values overrides a local change: check with the domain admin.

  READ BEFORE ENABLING FOR A CUSTOMER: command lines can contain passwords and tokens, and event 4688 adds volume to the Security log. Review the
  Security log size and the customer's privacy position first. This script does not change log size or retention.
#>
param([switch]$Enable, [switch]$Undo)
$ErrorActionPreference = "Stop"
$guid   = "{0CCE922B-69AE-11D9-BED3-505054503030}"
$regKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
$regVal = "ProcessCreationIncludeCmdLine_Enabled"
$mark   = "HKLM:\SOFTWARE\GhostLayer\GhostIT"

function Test-Admin { ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
function Get-AuditOn {   # column 5 of the CSV form is the inclusion setting ("Success", "Success and Failure", "No Auditing"); the WORDS are English-only: on another display language this reports off, so check by hand there
  $row = & auditpol.exe /get /subcategory:$guid /r 2>$null | ConvertFrom-Csv | Select-Object -First 1
  if (-not $row) { return $false }
  $val = [string]@($row.PSObject.Properties)[4].Value
  return ($val -match "Success")
}
function Get-CmdLineOn { try { return ((Get-ItemProperty -Path $regKey -Name $regVal -ErrorAction Stop).$regVal -eq 1) } catch { return $false } }

$auditOn = Get-AuditOn; $cmdOn = Get-CmdLineOn
Write-Host ("Process Creation auditing (success): {0}" -f $(if ($auditOn) { "ON" } else { "off" }))
Write-Host ("Command line in 4688 events:          {0}" -f $(if ($cmdOn) { "ON" } else { "off" }))
Write-Host ("Set by Ghost IT earlier:              {0}" -f $(if (Test-Path $mark) { "yes (see marker)" } else { "no" }))

if ($Enable -and $Undo) { throw "Use either -Enable or -Undo, not both." }
if (-not ($Enable -or $Undo)) { Write-Host "Report only. Nothing changed. Use -Enable or -Undo from an elevated PowerShell."; exit 0 }
if (-not (Test-Admin)) { throw "Run this from an elevated (administrator) PowerShell." }

if ($Enable) {
  if (-not (Test-Path $mark)) { New-Item -Path $mark -Force | Out-Null }
  if (-not $auditOn) { & auditpol.exe /set /subcategory:$guid /success:enable | Out-Null; Set-ItemProperty -Path $mark -Name "AuditSetByGhostIT" -Value 1 -Type DWord; Write-Host "Turned ON: Process Creation auditing (success)." }
  else { Write-Host "Process Creation auditing was already on: left as is." }
  if (-not $cmdOn) { if (-not (Test-Path $regKey)) { New-Item -Path $regKey -Force | Out-Null }; Set-ItemProperty -Path $regKey -Name $regVal -Value 1 -Type DWord; Set-ItemProperty -Path $mark -Name "CmdLineSetByGhostIT" -Value 1 -Type DWord; Write-Host "Turned ON: command line in process creation events." }
  else { Write-Host "Command line in 4688 events was already on: left as is." }
}
if ($Undo) {
  if (-not (Test-Path $mark)) { Write-Host "No Ghost IT marker: this script changed nothing here, so it changes nothing now."; exit 0 }
  $m = Get-ItemProperty -Path $mark
  if ($m.AuditSetByGhostIT -eq 1) { & auditpol.exe /set /subcategory:$guid /success:disable | Out-Null; Remove-ItemProperty -Path $mark -Name "AuditSetByGhostIT"; Write-Host "Turned OFF: Process Creation auditing (we had turned it on)." }
  if ($m.CmdLineSetByGhostIT -eq 1) { Remove-ItemProperty -Path $regKey -Name $regVal -ErrorAction SilentlyContinue; Remove-ItemProperty -Path $mark -Name "CmdLineSetByGhostIT"; Write-Host "Turned OFF: command line in process creation events (we had turned it on)." }
}
Write-Host ("Now: auditing {0}, command line {1}" -f $(if (Get-AuditOn) { "ON" } else { "off" }), $(if (Get-CmdLineOn) { "ON" } else { "off" }))
