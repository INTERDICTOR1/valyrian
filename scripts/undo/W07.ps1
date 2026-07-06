<#
  undo/W07.ps1 — revert W07 DNS/DoH settings (pre-seal rollback). WFP unchanged; use undo/W02.ps1.
#>
[CmdletBinding()]
param([string]$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..' '..')).Path)

$ErrorActionPreference = 'Stop'
$servers = @('1.1.1.3', '1.0.0.3', '2606:4700:4700::1113', '2606:4700:4700::1003')

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
        .IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))) {
    throw 'elevation required'
}

foreach ($a in @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' })) {
    foreach ($s in $servers) {
        Remove-DnsClientDohServerAddress -ServerAddress $s -ErrorAction SilentlyContinue
    }
    Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ResetServerAddresses
}
Write-Host '[W07 undo] DNS/DoH reset to DHCP; Families DoH entries removed.'
