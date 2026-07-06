<#
  undo/W05.ps1  -  build-time rollback for the hosts sinkhole (RUN BY HUMAN, elevated).
  Removes the binder-managed block, restores inherited ACLs, clears read-only.
  Safe to run repeatedly. Valid only BEFORE the H90 seal.
#>
$ErrorActionPreference = "Stop"
$hostsPath = "$env:SystemRoot\System32\drivers\etc\hosts"
$BEGIN = "# >>> binder-managed sinkhole BEGIN (do not edit inside) >>>"
$END   = "# <<< binder-managed sinkhole END <<<"

if (-not (Test-Path $hostsPath)) { Write-Host "[W05 undo] no hosts file; nothing to do"; exit 0 }
Set-ItemProperty $hostsPath -Name IsReadOnly -Value $false
$lines = Get-Content $hostsPath
$out = New-Object System.Collections.Generic.List[string]
$skip = $false
foreach ($l in $lines) {
  if ($l.Trim() -eq $BEGIN) { $skip = $true; continue }
  if ($l.Trim() -eq $END)   { $skip = $false; continue }
  if (-not $skip) { $out.Add($l) }
}
Set-Content -Path $hostsPath -Value $out -Encoding ascii
icacls $hostsPath /reset | Out-Null
Write-Host "[W05 undo] managed block removed, ACL reset."
