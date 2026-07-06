<#
  undo/W02.ps1  -  remove the binder WFP sublayer + all its filters (RUN BY HUMAN,
  elevated). Build-time rollback only (pre-H90). Regenerates the spec so the GUIDs
  match, then calls the compiled applier in 'remove' mode.
#>
[CmdletBinding()]
param([string]$RepoRoot = (Resolve-Path "$PSScriptRoot\.."))
$ErrorActionPreference = "Stop"
$spec = Join-Path $RepoRoot "scratch\wfp_spec.txt"
python (Join-Path $RepoRoot "windows\gen\wfp_spec.py") (Join-Path $RepoRoot "scratch\wfp_spec.json") | Write-Host
$exe = Join-Path $RepoRoot "windows\wfp\binder_wfp.exe"
if (-not (Test-Path $exe)) { throw "compile windows/wfp first (see wfp_filters.cpp build header)" }
& $exe remove $spec
Write-Host "[W02 undo] WFP sublayer + filters removed."
