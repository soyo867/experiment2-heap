# get_oldglibc.ps1 -- download Ubuntu 16.04 xenial (glibc 2.23) libc6 / libc6-dev
# amd64 deb packages on the Windows side (WSL network is unstable).
#
# Notes:
#   - The old-releases.ubuntu.com path for glibc 2.23 returns 404 (2.23 debs were
#     removed from that pool directory); the working source is Launchpad:
#       https://launchpad.net/ubuntu/+archive/primary/+files/<deb>
#   - This script first tries old-releases (records the failure), then Launchpad.
#
# Usage (Windows PowerShell):
#   powershell -ExecutionPolicy Bypass -File get_oldglibc.ps1
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

$dl = Join-Path $PSScriptRoot 'downloads'
New-Item -ItemType Directory -Force -Path $dl | Out-Null

$files = @(
  'libc6_2.23-0ubuntu11.3_amd64.deb',
  'libc6-dev_2.23-0ubuntu11.3_amd64.deb'
)

$oldBase = 'https://old-releases.ubuntu.com/ubuntu/pool/main/g/glibc/'
$lpBase  = 'https://launchpad.net/ubuntu/+archive/primary/+files/'

foreach ($f in $files) {
  $out = Join-Path $dl $f
  Write-Output ("PS> Invoke-WebRequest -Uri '{0}{1}' -OutFile '{2}'" -f $oldBase, $f, $out)
  try {
    Invoke-WebRequest -Uri ($oldBase + $f) -OutFile $out -UseBasicParsing -TimeoutSec 60
    Write-Output '  -> OK (old-releases)'
  } catch {
    Write-Output ("  -> FAILED: " + $_.Exception.Message)
  }

  if ((-not (Test-Path $out)) -or ((Get-Item $out).Length -eq 0)) {
    Write-Output ("PS> Invoke-WebRequest -Uri '{0}{1}' -OutFile '{2}'" -f $lpBase, $f, $out)
    try {
      Invoke-WebRequest -Uri ($lpBase + $f) -OutFile $out -UseBasicParsing -TimeoutSec 300
      Write-Output '  -> OK (launchpad)'
    } catch {
      Write-Output ("  -> FAILED: " + $_.Exception.Message)
      continue
    }
  }

  $fi = Get-Item $out
  Write-Output ("  {0}  {1} bytes" -f $fi.Name, $fi.Length)
  Write-Output ("  sha256 = {0}" -f (Get-FileHash $out -Algorithm SHA256).Hash)
  Write-Output ''
}

Write-Output '--- downloads/ directory ---'
Get-ChildItem $dl | Select-Object Name, Length | Format-Table -AutoSize | Out-String | Write-Output
