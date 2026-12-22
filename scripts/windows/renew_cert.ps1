<#
Renews the gateway client certificate of this Windows endpoint. The private key is made HERE and never leaves this machine.
Run in an elevated PowerShell. Needs ghostit-pki.exe in the bin folder.

  -Mode Status    how many days the certificate in use has left
  -Mode Request   step 1: make a new key and a signing request (copy new.csr to the CA host)
  -Mode Install   step 3: check the signed certificate, swap it in, restart the agent services, undo it all if they do not stay up
  -Mode Rollback  put the previous certificate back (use it if the CA host's revoke step reports that the new one did not work)

Steps 2 and 4 run on the CA host:  scripts/sign_agent_csr.sh  and  scripts/revoke_agent_serial.sh  (see docs/runbooks/certificates.md).
The certificate and key paths are the ones the sidecar and the control client load (GHOST_GW_CERT / GHOST_GW_KEY / GHOST_GW_CA);
they are never guessed. Nothing here prints key material.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidateSet('Status', 'Request', 'Install', 'Rollback')][string]$Mode,
    [string]$Tenant,
    [string]$Endpoint,
    [string]$CertPath,
    [string]$KeyPath,
    [string]$CaPath,
    [string]$NewCert,
    [string]$Bin = 'C:\ProgramData\GhostIT\bin',
    [string]$Work = 'C:\ProgramData\GhostIT\renewal'
)
$ErrorActionPreference = 'Stop'
$Pki = Join-Path $Bin 'ghostit-pki.exe'
$Procs = @('ghostit-winsidecar', 'ghostit-controld')
$Tasks = @('GhostSidecar', 'GhostControl')
$NameRx = '^[A-Za-z0-9._-]{1,128}$'

function Assert-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this in an elevated PowerShell (Run as administrator).'
    }
}

function Invoke-Pki {
    param([string[]]$PkiArgs)
    if (-not (Test-Path -LiteralPath $Pki)) { throw "ghostit-pki.exe not found at $Pki" }
    $out = & $Pki @PkiArgs 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw ("ghostit-pki failed: " + $out.Trim()) }
    return $out.Trim()
}

function Protect-Work {
    # only SYSTEM and Administrators may read this folder: it holds private keys (well-known SIDs, so any Windows language works)
    if (-not (Test-Path -LiteralPath $Work)) { New-Item -ItemType Directory -Path $Work | Out-Null }
    & icacls.exe $Work /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "could not restrict access to $Work" }
}

function Require-File {
    param([string]$Path, [string]$What)
    if ([string]::IsNullOrWhiteSpace($Path)) { throw "$What is required" }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "$What not found: $Path" }
}

function Stop-Services {
    foreach ($t in $Tasks) { Stop-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue }
    Start-Sleep -Seconds 2
    foreach ($p in $Procs) { Get-Process -Name $p -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Seconds 2
}

function Start-Services {
    foreach ($t in $Tasks) { Start-ScheduledTask -TaskName $t }
}

# true when both processes are running now and still are 20 seconds later (a bad certificate makes them exit or never start)
function Wait-Stable {
    $deadline = (Get-Date).AddSeconds(60)
    while ((Get-Date) -lt $deadline) {
        $up = $true
        foreach ($p in $Procs) { if (-not (Get-Process -Name $p -ErrorAction SilentlyContinue)) { $up = $false } }
        if ($up) { break }
        Start-Sleep -Seconds 3
    }
    if (-not $up) { return $false }
    Start-Sleep -Seconds 20
    foreach ($p in $Procs) { if (-not (Get-Process -Name $p -ErrorAction SilentlyContinue)) { return $false } }
    return $true
}

function Copy-WithAcl {
    param([string]$From, [string]$To, [string]$AclFrom)
    Copy-Item -LiteralPath $From -Destination $To -Force
    if ($AclFrom -and (Test-Path -LiteralPath $AclFrom)) { Set-Acl -LiteralPath $To -AclObject (Get-Acl -LiteralPath $AclFrom) }
}

function Restore-Backup {
    param([string]$Dir)
    $m = Get-Content -LiteralPath (Join-Path $Dir 'paths.json') -Raw | ConvertFrom-Json
    Stop-Services
    Copy-WithAcl -From (Join-Path $Dir 'cert.bak') -To $m.cert -AclFrom $null
    Copy-WithAcl -From (Join-Path $Dir 'key.bak') -To $m.key -AclFrom $null
    Start-Services
    return (Wait-Stable)
}

# the start scripts must agree with the paths given, or only one of the two services would use the new certificate
function Test-StartScripts {
    $bad = @()
    $found = 0
    foreach ($f in (Get-ChildItem -LiteralPath $Bin -Filter '*.cmd' -ErrorAction SilentlyContinue)) {
        foreach ($line in (Get-Content -LiteralPath $f.FullName)) {
            if ($line -match '(?i)set\s+"?GHOST_GW_(CERT|KEY)\s*=\s*(.+?)"?\s*$') {
                $found++
                $want = if ($Matches[1].ToUpper() -eq 'CERT') { $CertPath } else { $KeyPath }
                if ($Matches[2].Trim('"') -ne $want) { $bad += ("{0}: GHOST_GW_{1} is a different path" -f $f.Name, $Matches[1]) }
            }
        }
    }
    if ($bad.Count -gt 0) { throw ("The start scripts use other certificate paths than the ones given:`n  " + ($bad -join "`n  ")) }
    if ($found -eq 0) { Write-Warning 'No GHOST_GW_CERT/KEY found in the start scripts (they may come from the system environment). Make sure both services use the paths you gave.' }
}

switch ($Mode) {

    'Status' {
        Require-File $CertPath 'CertPath'
        $d = Invoke-Pki @('days-left', '--cert', $CertPath)
        Write-Output "certificate in use: $d days left"
    }

    'Request' {
        Assert-Admin
        Protect-Work
        $key = Join-Path $Work 'new.key'
        $csr = Join-Path $Work 'new.csr'
        if ((Test-Path -LiteralPath $key) -or (Test-Path -LiteralPath $csr)) {
            throw "A renewal is already in progress ($key or $csr exists). Finish it, or delete both files if you are sure it is abandoned."
        }
        $null = Invoke-Pki @('csr', '--key-out', $key, '--csr-out', $csr)
        $h = (Get-FileHash -LiteralPath $csr -Algorithm SHA256).Hash
        Write-Output "Signing request: $csr"
        Write-Output "SHA256:          $h"
        Write-Output 'Next: copy new.csr (it holds no secret) to the CA host and run  scripts/sign_agent_csr.sh <tenant> <endpoint> new.csr'
        Write-Output 'Then copy the signed certificate back here and run:  renew_cert.ps1 -Mode Install ...'
    }

    'Install' {
        Assert-Admin
        foreach ($n in @(@($Tenant, 'Tenant'), @($Endpoint, 'Endpoint'))) {
            if ($n[0] -notmatch $NameRx) { throw "$($n[1]) is required and may only contain letters, digits, . _ -" }
        }
        Require-File $CertPath 'CertPath'
        Require-File $KeyPath 'KeyPath'
        Require-File $CaPath 'CaPath'
        Require-File $NewCert 'NewCert'
        $newKey = Join-Path $Work 'new.key'
        Require-File $newKey 'the new key (run -Mode Request first)'
        foreach ($t in $Tasks) { if (-not (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue)) { throw "scheduled task $t not found" } }
        Test-StartScripts

        $uri = "spiffe://ghostit.local/tenant/$Tenant/endpoint/$Endpoint"
        $res = Invoke-Pki @('check-cert', '--cert', $NewCert, '--key', $newKey, '--ca', $CaPath, '--uri', $uri, '--min-days', '7')
        Write-Output "new certificate accepted: $res"
        # the CA host prints the fingerprint of the certificate itself (DER), not of the PEM file, so compute that one
        $x = New-Object Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $NewCert
        $fp = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($x.RawData))
        Write-Output ("sha256: " + $fp + "  (must equal the one the CA host printed; there it is written with colons)")

        Protect-Work
        $bk = Join-Path $Work ('backup-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
        New-Item -ItemType Directory -Path $bk | Out-Null
        Copy-Item -LiteralPath $CertPath -Destination (Join-Path $bk 'cert.bak') -Force
        Copy-Item -LiteralPath $KeyPath -Destination (Join-Path $bk 'key.bak') -Force
        (@{ cert = $CertPath; key = $KeyPath } | ConvertTo-Json) | Set-Content -LiteralPath (Join-Path $bk 'paths.json') -Encoding ASCII

        # the watchdog would restart the services in the middle of the swap
        $wd = Get-ScheduledTask -TaskName 'GhostWatchdog' -ErrorAction SilentlyContinue
        if ($wd) { Disable-ScheduledTask -TaskName 'GhostWatchdog' | Out-Null }
        try {
            Stop-Services
            Copy-WithAcl -From $newKey -To ($KeyPath + '.new') -AclFrom $KeyPath
            Copy-WithAcl -From $NewCert -To ($CertPath + '.new') -AclFrom $CertPath
            Move-Item -LiteralPath ($KeyPath + '.new') -Destination $KeyPath -Force
            Move-Item -LiteralPath ($CertPath + '.new') -Destination $CertPath -Force
            Start-Services
            if (-not (Wait-Stable)) {
                Write-Warning 'The services did not stay up with the new certificate: putting the previous one back.'
                if (Restore-Backup -Dir $bk) { throw 'Rolled back: the previous certificate is in use again and the services run. The new certificate was NOT installed.' }
                throw "Rolled back, but the services are not running. Look at the tasks $($Tasks -join ', ') and the backup in $bk."
            }
        }
        finally {
            if ($wd) { Enable-ScheduledTask -TaskName 'GhostWatchdog' | Out-Null }
        }
        Remove-Item -LiteralPath $newKey -Force
        Remove-Item -LiteralPath (Join-Path $Work 'new.csr') -Force -ErrorAction SilentlyContinue
        Write-Output "INSTALLED: the services run with the new certificate (backup of the old pair: $bk)"
        Write-Output 'This only shows the services started. The proof is on the CA host: run scripts/revoke_agent_serial.sh <tenant> <endpoint> <old-serial>.'
        Write-Output "If it reports that events stopped, run here:  renew_cert.ps1 -Mode Rollback.  Delete $bk once the renewal is confirmed (it holds the old key)."
    }

    'Rollback' {
        Assert-Admin
        $latest = Get-ChildItem -LiteralPath $Work -Directory -Filter 'backup-*' -ErrorAction SilentlyContinue | Sort-Object Name | Select-Object -Last 1
        if (-not $latest) { throw "no backup found in $Work" }
        $wd = Get-ScheduledTask -TaskName 'GhostWatchdog' -ErrorAction SilentlyContinue
        if ($wd) { Disable-ScheduledTask -TaskName 'GhostWatchdog' | Out-Null }
        try { $ok = Restore-Backup -Dir $latest.FullName }
        finally { if ($wd) { Enable-ScheduledTask -TaskName 'GhostWatchdog' | Out-Null } }
        if ($ok) { Write-Output "ROLLED BACK to the certificate saved in $($latest.FullName); the services run." }
        else { throw "Restored the files from $($latest.FullName), but the services are not running." }
    }
}
