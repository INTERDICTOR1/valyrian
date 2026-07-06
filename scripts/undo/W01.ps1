<#
  undo/W01.ps1  -  remove the warden service (RUN BY HUMAN, elevated).
  Build-time rollback only (pre-H90). Stops + deletes the service; leaves the
  data dir for inspection (delete manually if desired).
#>
$ErrorActionPreference = "SilentlyContinue"
sc.exe stop binderwarden | Out-Null
sc.exe delete binderwarden | Out-Null
Write-Host "[W01 undo] binderwarden service stopped + deleted."
