<#
  undo/W06.ps1  -  remove the guardian service (RUN BY HUMAN, elevated).
  Build-time rollback only (pre-H90). NOTE: because warden + guardian respawn each
  other, stop BOTH (W01.ps1 undo + this) to fully tear down the pair.
#>
$ErrorActionPreference = "SilentlyContinue"
sc.exe stop binderguardian | Out-Null
sc.exe delete binderguardian | Out-Null
Write-Host "[W06 undo] binderguardian stopped + deleted. (Run undo/W01.ps1 too.)"
