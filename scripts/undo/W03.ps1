<#
  undo/W03.ps1  -  remove the binder browser policy (RUN BY HUMAN, elevated).
  Deletes the managed HKLM policy keys for Chrome + Edge. Build-time only (pre-H90).
#>
$ErrorActionPreference = "SilentlyContinue"
reg delete "HKLM\SOFTWARE\Policies\Google\Chrome\URLBlocklist" /f
reg delete "HKLM\SOFTWARE\Policies\Microsoft\Edge\URLBlocklist" /f
foreach ($base in @("HKLM\SOFTWARE\Policies\Google\Chrome",
                    "HKLM\SOFTWARE\Policies\Microsoft\Edge")) {
  reg delete $base /v DnsOverHttpsMode /f
  reg delete $base /v DnsOverHttpsTemplates /f
  reg delete $base /v BuiltInDnsClientEnabled /f
  reg delete $base /v IncognitoModeAvailability /f
  reg delete $base /v InPrivateModeAvailability /f
}
Write-Host "[W03 undo] browser policy values removed."
