<#
  undo/W07.ps1 — revert W07 DNS/DoH settings (pre-seal rollback).
#>
[CmdletBinding()]
param([string]$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..' '..')).Path)

& (Join-Path $RepoRoot 'scripts\undo\W07.ps1') @PSBoundParameters
