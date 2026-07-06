<#
  undo/W03F.ps1  -  remove the binder Firefox enterprise policy (RUN BY HUMAN, elevated).
  Deletes the managed HKLM Mozilla/Firefox policy keys. Build-time only (pre-H90).
#>
$ErrorActionPreference = "SilentlyContinue"
reg delete "HKLM\SOFTWARE\Policies\Mozilla\Firefox\WebsiteFilter\Block" /f
reg delete "HKLM\SOFTWARE\Policies\Mozilla\Firefox\WebsiteFilter" /f
reg delete "HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS" /f
reg delete "HKLM\SOFTWARE\Policies\Mozilla\Firefox" /v DisablePrivateBrowsing /f
Write-Host "[W03F undo] Firefox browser policy values removed."
