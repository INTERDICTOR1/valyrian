<#
  install_guardian.ps1  -  W06 install step (RUN BY HUMAN, elevated).
  Copies binder_guardian.exe into C:\ProgramData\binder\ and registers the
  service against that permanent path (NOT the repo). Idempotent: stops + deletes
  an existing service, then recreates it. LocalSystem, auto-start,
  restart-on-failure. Mutual-respawn pair with binderwarden.

  ARTIFACT ONLY  -  the build agent never runs this.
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
[W06] cannot locate the repo root ($PSScriptRoot is empty under powershell -File).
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
  Write-Host "[W06] stopping existing service $Name ..."
  sc.exe stop $Name 2>$null | Out-Null
  Start-Sleep -Seconds 3
  Write-Host "[W06] deleting existing service $Name ..."
  sc.exe delete $Name | Out-Null
  if ($LASTEXITCODE -ne 0) {
    throw "[W06] sc.exe delete $Name failed (exit $LASTEXITCODE)"
  }
  Start-Sleep -Seconds 1
}

$repo = Resolve-RepoRoot
$sourceExe = Find-SourceBinary -Repo $repo -Name "binder_guardian.exe"
if (-not $sourceExe) {
  throw @"
[W06] source binary not found under release\, src\warden\, or windows\warden\.
      Use a release build (see docs/BUILD.md) or compile from src/:
        cl /EHsc /std:c++17 /DUNICODE /D_UNICODE /Foscratch\ ^
           src\warden\guardian.cpp src\wfp\wfp_filters.cpp /Fe:src\warden\binder_guardian.exe ^
           fwpuclnt.lib ole32.lib rpcrt4.lib advapi32.lib
"@
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$destExe = Join-Path $InstallDir "binder_guardian.exe"
Copy-Item -LiteralPath $sourceExe -Destination $destExe -Force
Write-Host "[W06] copied $sourceExe -> $destExe"

$svc = "binderguardian"
Remove-BinderService -Name $svc

sc.exe create $svc binPath= "`"$destExe`"" start= auto obj= LocalSystem DisplayName= "Binder Guardian" | Out-Null
if ($LASTEXITCODE -ne 0) {
  throw "[W06] sc.exe create $svc failed (exit $LASTEXITCODE)"
}
sc.exe failure $svc reset= 86400 actions= restart/5000/restart/5000/restart/10000 | Out-Null
sc.exe failureflag $svc 1 | Out-Null
sc.exe start $svc | Out-Null
if ($LASTEXITCODE -ne 0) {
  throw "[W06] sc.exe start $svc failed (exit $LASTEXITCODE)"
}
Write-Host "[W06] binderguardian installed binPath=$destExe (mutual-respawn pair, OBSERVE)."