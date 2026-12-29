# Downloads the Windows lab scripts from the lab VM's file server and checks every file against WINDOWS_MANIFEST.sha256 before it is used.
# On the VM:  cd ~/ghostlayer-ghostit/scripts/lab && python3 -m http.server 8099 --bind 192.168.154.130      (stop it with Ctrl+C afterwards)
# On this PC: download this file to a TEMP folder (not the destination) and run it:  powershell -ExecutionPolicy Bypass -File $env:TEMP\fetch_lab_scripts.ps1 -Server http://192.168.154.130:8099
# If you already have this script, the manifest lists it too; compare the printed manifest hash with  sha256sum WINDOWS_MANIFEST.sha256  on the VM.
param([Parameter(Mandatory)][string]$Server, [string]$Dest = "$env:USERPROFILE\Downloads\ghostlab_scripts")
$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force $Dest | Out-Null
$mfPath = Join-Path $Dest "WINDOWS_MANIFEST.sha256"
Invoke-WebRequest -UseBasicParsing "$Server/WINDOWS_MANIFEST.sha256" -OutFile $mfPath
Write-Host ("manifest sha256: " + (Get-FileHash -Algorithm SHA256 $mfPath).Hash.ToLower())
$bad = 0; $n = 0
foreach ($line in (Get-Content $mfPath)) {
  $line = $line.Trim(); if (-not $line) { continue }
  $want, $rel = $line -split "\s+", 2
  $path = Join-Path $Dest ($rel -replace "/", "\")
  New-Item -ItemType Directory -Force (Split-Path $path) | Out-Null
  Invoke-WebRequest -UseBasicParsing "$Server/$rel" -OutFile $path
  $got = (Get-FileHash -Algorithm SHA256 $path).Hash.ToLower()
  if ($got -ne $want) { Write-Host "MISMATCH $rel"; $bad++ } else { $n++ }
}
if ($bad) { Write-Host "$bad file(s) did not match the manifest: do NOT run anything from $Dest"; exit 1 }
Write-Host "$n files downloaded to $Dest and verified. Run the scripts from $Dest (they find windows_workloads next to themselves)."
