<#
  apply_hosts.ps1  -  W05 apply step (RUN BY HUMAN, elevated, on the target machine).
  Merges a pre-generated managed block into the real hosts file, then sets the
  file read-only with a restrictive ACL (SYSTEM/Admins full, Users read).
  Re-running replaces the managed block; it never duplicates.

  The managed block is NOT regenerated here  -  generate it first (e.g. via
  hosts_gen.py) and place it at C:\ProgramData\binder\hosts.binder, or pass
  -ManagedBlockPath explicitly.

  ARTIFACT ONLY  -  the build agent never runs this (it modifies the OS).
#>
[CmdletBinding()]
param(
  [string]$ManagedBlockPath = "C:\ProgramData\binder\hosts.binder",
  [switch]$WhatIfOnly
)
$ErrorActionPreference = "Stop"
$hostsPath = "$env:SystemRoot\System32\drivers\etc\hosts"

$BEGIN = "# >>> binder-managed sinkhole BEGIN (do not edit inside) >>>"
$END   = "# <<< binder-managed sinkhole END <<<"

function Restore-HostsWriteAccess {
  param([Parameter(Mandatory)][string]$Path)
  if (-not (Test-Path -LiteralPath $Path)) { return }
  # takeown + icacls FIRST: a prior lockdown may deny attribute changes until
  # we own the file and reset its DACL.
  & takeown.exe /f $Path 2>&1 | Out-Null
  if ($LASTEXITCODE -ne 0) {
    Write-Warning "[W05] takeown returned exit code $LASTEXITCODE (continuing)"
  }
  & icacls.exe $Path /reset 2>&1 | Out-Null
  if ($LASTEXITCODE -ne 0) {
    Write-Warning "[W05] icacls /reset returned exit code $LASTEXITCODE (continuing)"
  }
  try {
    & attrib.exe -R $Path 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) {
      throw "attrib -R exited with code $LASTEXITCODE"
    }
  } catch {
    Write-Warning "[W05] attrib -R failed: $($_.Exception.Message) (trying Set-ItemProperty)"
    try {
      Set-ItemProperty -LiteralPath $Path -Name IsReadOnly -Value $false -ErrorAction Stop
    } catch {
      Write-Warning "[W05] Set-ItemProperty IsReadOnly=false failed: $($_.Exception.Message) (continuing)"
    }
  }
}

if (-not (Test-Path -LiteralPath $ManagedBlockPath)) {
  throw "[W05] managed block not found: $ManagedBlockPath (generate with hosts_gen.py first)"
}

Write-Host "[W05] using managed block -> $ManagedBlockPath"
$block = Get-Content -Raw -LiteralPath $ManagedBlockPath
$blockLines = ($block.TrimEnd("`r", "`n") -split "`r?`n")

Restore-HostsWriteAccess -Path $hostsPath
$existing = if (Test-Path -LiteralPath $hostsPath) {
  Get-Content -Raw -LiteralPath $hostsPath
} else {
  ""
}

# Idempotent splice: replace the binder-managed region, or append if absent.
# Mirrors hosts_gen.merge_into_hosts (tested by test_hosts.py).
$lines = if ($existing) { $existing -split "`r?`n" } else { @() }
$out = New-Object System.Collections.Generic.List[string]
$i = 0
$replaced = $false
while ($i -lt $lines.Count) {
  if ($lines[$i].Trim() -eq $BEGIN) {
    $j = $i + 1
    while ($j -lt $lines.Count -and $lines[$j].Trim() -ne $END) { $j++ }
    foreach ($bl in $blockLines) { [void]$out.Add($bl) }
    $replaced = $true
    $i = if ($j -lt $lines.Count) { $j + 1 } else { $j }
    continue
  }
  [void]$out.Add($lines[$i])
  $i++
}
if (-not $replaced) {
  if ($out.Count -gt 0 -and $out[$out.Count - 1].Trim() -ne "") { [void]$out.Add("") }
  foreach ($bl in $blockLines) { [void]$out.Add($bl) }
}
$merged = ($out -join "`n") + "`n"

if ($WhatIfOnly) { Write-Host "[W05] WhatIf: would write $hostsPath"; exit 0 }

Set-Content -LiteralPath $hostsPath -Value $merged -Encoding ascii -NoNewline
Write-Host "[W05] hosts updated."

# Re-take ownership + reset ACL before lockdown: a prior run (or tamper protection)
# may have left a restrictive DACL that blocks icacls /inheritance:r.
Restore-HostsWriteAccess -Path $hostsPath
& icacls.exe $hostsPath /inheritance:r 2>&1 | Out-Null
if ($LASTEXITCODE -ne 0) { throw "[W05] icacls /inheritance:r failed (exit $LASTEXITCODE)" }
& icacls.exe $hostsPath /grant:r "SYSTEM:(F)" "Administrators:(F)" "Users:(RX)" 2>&1 | Out-Null
if ($LASTEXITCODE -ne 0) { throw "[W05] icacls /grant failed (exit $LASTEXITCODE)" }
Set-ItemProperty -LiteralPath $hostsPath -Name IsReadOnly -Value $true
Write-Host "[W05] hosts ACL locked + read-only set."
