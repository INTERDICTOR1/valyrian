<#
  undo/W04.ps1  -  clear the AppLocker policy (RUN BY HUMAN, elevated).
  Resets to an empty policy, removing the binder Exe rules. Build-time only (pre-H90).
#>
$ErrorActionPreference = "Stop"
Import-Module AppLocker
$empty = "<AppLockerPolicy Version=`"1`"></AppLockerPolicy>"
$tmp = Join-Path $env:TEMP "applocker_empty.xml"
Set-Content -Path $tmp -Value $empty -Encoding utf8
Set-AppLockerPolicy -XmlPolicy $tmp
Write-Host "[W04 undo] AppLocker policy cleared."
