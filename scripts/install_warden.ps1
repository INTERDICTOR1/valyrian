<#
  install_warden.ps1  -  W01 install step (RUN BY HUMAN, elevated).
  Copies binder_warden.exe into C:\ProgramData\binder\ and registers the service
  against that permanent path (NOT the repo). Idempotent: stops + deletes an
  existing service, then recreates it. LocalSystem, auto-start, restart-on-failure.
  Starts in OBSERVE until the H90 seal.

  ARTIFACT ONLY  -  the build agent never runs this (it creates a SYSTEM service).
#>
[CmdletBinding()]
param(
  [string]$InstallDir = "C:\ProgramData\binder",
  [string]$RepoRoot = ""
)
$ErrorActionPreference = "Stop"

function Resolve-RepoRoot {
  if ($RepoRoot) {
    return (Resolve-Path -LiteralPath $RepoRoot).Path
  }
  if ($PSScriptRoot) {
    return (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
  }
  throw @"
[W01] cannot locate the repo root ($PSScriptRoot is empty under powershell -File).
      Pass -RepoRoot 'C:\Tools\Valyrian' explicitly.
"@
}

function Find-SourceBinary {
  param([Parameter(Mandatory)][string]$Repo, [Parameter(Mandatory)][string]$Name)
  foreach ($rel in @("release\$Name", "src\warden\$Name", "windows\warden\$Name")) {
    $p = Join-Path $Repo $rel
    if (Test-Path -LiteralPath $p) { return $p }
  }
  return $null
}

function Remove-BinderService {
  param([Parameter(Mandatory)][string]$Name)
  sc.exe query $Name 2>$null | Out-Null
  if ($LASTEXITCODE -ne 0) { return }
  Write-Host "[W01] stopping existing service $Name ..."
  sc.exe stop $Name 2>$null | Out-Null
  Start-Sleep -Seconds 3
  Write-Host "[W01] deleting existing service $Name ..."
  sc.exe delete $Name | Out-Null
  if ($LASTEXITCODE -ne 0) {
    throw "[W01] sc.exe delete $Name failed (exit $LASTEXITCODE)"
  }
  Start-Sleep -Seconds 1
}

$repo = Resolve-RepoRoot
$sourceExe = Find-SourceBinary -Repo $repo -Name "binder_warden.exe"
if (-not $sourceExe) {
  throw @"
[W01] source binary not found under release\, src\warden\, or windows\warden\.
      Use a release build (see docs/BUILD.md) or compile from src/:
        cl /EHsc /std:c++17 /DUNICODE /D_UNICODE /Foscratch\ ^
           src\warden\warden.cpp src\warden\firefox_policy.cpp ^
           src\wfp\wfp_filters.cpp /Fe:src\warden\binder_warden.exe ^
           fwpuclnt.lib ole32.lib rpcrt4.lib advapi32.lib
"@
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$destExe = Join-Path $InstallDir "binder_warden.exe"
Copy-Item -LiteralPath $sourceExe -Destination $destExe -Force
Write-Host "[W01] copied $sourceExe -> $destExe"

$configSrc = Join-Path $repo "config\warden.json"
if (-not (Test-Path -LiteralPath $configSrc)) {
  throw "[W01] warden config not found: $configSrc"
}
Copy-Item -LiteralPath $configSrc -Destination (Join-Path $InstallDir "warden.json") -Force
Write-Host "[W01] copied warden.json -> $InstallDir\warden.json"

$svc = "binderwarden"
Remove-BinderService -Name $svc

sc.exe create $svc binPath= "`"$destExe`"" start= auto obj= LocalSystem DisplayName= "Binder Warden" | Out-Null
if ($LASTEXITCODE -ne 0) {
  throw "[W01] sc.exe create $svc failed (exit $LASTEXITCODE)"
}
sc.exe failure $svc reset= 86400 actions= restart/5000/restart/5000/restart/10000 | Out-Null
sc.exe failureflag $svc 1 | Out-Null
sc.exe start $svc | Out-Null
if ($LASTEXITCODE -ne 0) {
  throw "[W01] sc.exe start $svc failed (exit $LASTEXITCODE)"
}
Write-Host "[W01] binderwarden installed binPath=$destExe (OBSERVE until seal)."
