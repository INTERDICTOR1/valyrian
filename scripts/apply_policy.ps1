<#
  apply_policy.ps1  -  W03 + W03F apply step (RUN BY HUMAN, elevated).
  Imports Chrome/Edge + Firefox browser policy .reg files from
  C:\ProgramData\binder\ (default). If the .reg files are not present, pass
  -PolicyGenDir pointing at the repo's src\gen folder and -Regenerate to
  build them into DataDir first.

  Does NOT resolve paths from $PSScriptRoot (breaks under powershell -File).
  AppLocker (W04) is not applied here  -  dropped from the kept layer set.

  ARTIFACT ONLY  -  the build agent never runs this (it writes HKLM + policy).
#>
[CmdletBinding()]
param(
  [string]$DataDir = "C:\ProgramData\binder",
  [string]$PolicyGenDir = "",
  [string]$PythonExe = "",
  [switch]$Regenerate
)
$ErrorActionPreference = "Stop"
if (-not $PythonExe) {
  throw "[W03] PythonExe required (bundled release/python/python.exe from the installer)."
}
if (-not (Test-Path -LiteralPath $PythonExe)) {
  throw "[W03] bundled Python not found: $PythonExe"
}
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null

$chromeReg = Join-Path $DataDir "browser_policy.reg"
$firefoxJson = Join-Path $DataDir "firefox_policies.json"
$firefoxReg = Join-Path $DataDir "firefox_policy.reg"

function Ensure-PolicyRegs {
  $haveChrome = Test-Path -LiteralPath $chromeReg
  $haveFirefox = Test-Path -LiteralPath $firefoxReg
  if (-not $Regenerate -and $haveChrome -and $haveFirefox) {
    Write-Host "[W03] using pre-generated policy regs in $DataDir"
    return
  }
  if (-not $PolicyGenDir) {
    throw @"
[W03] missing policy .reg file(s) in $DataDir.
      Copy browser_policy.reg + firefox_policy.reg there, or regenerate with:
        -PolicyGenDir 'C:\Tools\Valyrian\src\gen' -Regenerate
"@
  }
  $policyGen = Join-Path $PolicyGenDir "policy_gen.py"
  $firefoxGen = Join-Path $PolicyGenDir "firefox_policy_gen.py"
  if (-not (Test-Path -LiteralPath $policyGen)) {
    throw "[W03] PolicyGenDir invalid: policy_gen.py not found at $policyGen"
  }
  if (-not (Test-Path -LiteralPath $firefoxGen)) {
    throw "[W03] PolicyGenDir invalid: firefox_policy_gen.py not found at $firefoxGen"
  }
  Write-Host "[W03] regenerating policy regs -> $DataDir"
  & $PythonExe $policyGen $chromeReg | Write-Host
  & $PythonExe $firefoxGen $firefoxJson $firefoxReg | Write-Host
}

Ensure-PolicyRegs

if (-not (Test-Path -LiteralPath $chromeReg)) {
  throw "[W03] browser_policy.reg still missing after ensure: $chromeReg"
}
if (-not (Test-Path -LiteralPath $firefoxReg)) {
  throw "[W03F] firefox_policy.reg still missing after ensure: $firefoxReg"
}

reg import $chromeReg
Write-Host "[W03] Chrome/Edge browser policy imported <- $chromeReg"
reg import $firefoxReg
Write-Host "[W03F] Firefox browser policy imported <- $firefoxReg"
