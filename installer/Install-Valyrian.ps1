<#
.SYNOPSIS
  Valyrian guided installer  -  resumable, safety-gated deployment wizard.

.DESCRIPTION
  Collapses the manual ~40-step deployment into one interactive flow with an
  append-only progress ledger. Does NOT silently perform irreversible actions.
  Re-run after reboot; it resumes at the first unverified step.

  Requires: elevated PowerShell. Bundled release/python (no system Python install).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File installer\Install-Valyrian.ps1 -RepoRoot C:\Tools\Valyrian
#>
[CmdletBinding()]
param(
  [string]$RepoRoot = "",
  [string]$InstallDir = "C:\ProgramData\binder",
  [string]$LedgerPath = "",
  [switch]$ResumeOnly
)
$ErrorActionPreference = "Stop"

function Resolve-RepoRoot {
  if ($RepoRoot) { return (Resolve-Path -LiteralPath $RepoRoot).Path }
  if ($PSScriptRoot) { return (Resolve-Path (Join-Path $PSScriptRoot "..")).Path }
  throw "Pass -RepoRoot explicitly when running under powershell -File with empty PSScriptRoot."
}

function Invoke-Python {
  param([Parameter(Mandatory)][string[]]$Args)
  if (-not $script:PythonExe) { throw "Bundled Python not initialized." }
  & $script:PythonExe @Args
  if ($LASTEXITCODE -ne 0) { throw "bundled python failed (exit $LASTEXITCODE): $($Args -join ' ')" }
}

function Test-ReleasePack {
  $releaseDir = Join-Path $script:repo "release"
  Invoke-Python -Args @(
    "-c",
    @"
import sys
sys.path.insert(0, r'$($script:repo -replace "'","''")\\installer')
import installer_logic as il
ok, probs = il.verify_binaries(
    r'$($releaseDir -replace "'","''")',
    repo_root=r'$($script:repo -replace "'","''")',
)
if not ok:
    for p in probs:
        print(p, file=sys.stderr)
    sys.exit(1)
print('release pack OK (binaries + embedded python + prebuilt blocklists)')
"@
  )
}

function Read-TypedConfirmation {
  param([Parameter(Mandatory)][string]$Prompt, [Parameter(Mandatory)][string]$Required)
  Write-Host $Prompt -ForegroundColor Yellow
  Write-Host "Type exactly: $Required" -ForegroundColor Yellow
  $input = Read-Host "Confirmation"
  if ($input.Trim() -ne $Required.Trim()) {
    throw "Confirmation did not match. Aborted."
  }
}

function Write-StepHeader {
  param([string]$Title)
  Write-Host ""
  Write-Host ("=" * 72) -ForegroundColor Cyan
  Write-Host $Title -ForegroundColor Cyan
  Write-Host ("=" * 72) -ForegroundColor Cyan
}

function Test-IsAdmin {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  $p = New-Object Security.Principal.WindowsPrincipal($id)
  return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-LedgerStatus {
  param([string]$Step)
  if (-not (Test-Path -LiteralPath $LedgerPath)) { return $null }
  $j = Get-Content -LiteralPath $LedgerPath -Raw | ConvertFrom-Json
  $status = $null
  foreach ($ev in $j.events) {
    if ($ev.step -eq $Step) { $status = $ev.status }
  }
  return $status
}

function Set-LedgerEvent {
  param([string]$Step, [string]$Status, [string]$Note = "")
  if ($Step -eq "recovery_test" -and $Status -eq "verified") {
    throw "recovery_test/verified may only be written by recovery_test.py (not the installer)."
  }
  if ($Step -eq "account_split" -and $Status -eq "verified") {
    throw "account_split/verified may only be written by account_split.py (not the installer)."
  }
  if ($Step -eq "seal" -and $Status -eq "verified") {
    throw "seal/verified may only be written by seal.py (not the installer)."
  }
  Invoke-Python -Args @(
    "-c",
    @"
import sys; sys.path.insert(0, r'$($repo -replace "'","''")\\installer')
import installer_logic as il
led = il.InstallLedger(r'$($LedgerPath -replace "'","''")')
led.append('$Step', '$Status', note=r'$($Note -replace "'","''")', writer='Install-Valyrian.ps1')
"@
  )
}

function Invoke-StepScript {
  param([string]$ScriptRel, [hashtable]$Params = @{})
  $script = Join-Path $repo $ScriptRel
  if (-not (Test-Path -LiteralPath $script)) { throw "missing script: $script" }
  & powershell -ExecutionPolicy Bypass -File $script @Params
  if ($LASTEXITCODE -ne 0) { throw "$ScriptRel failed (exit $LASTEXITCODE)" }
}

# --- bootstrap ---
$repo = Resolve-RepoRoot
$script:repo = $repo
$script:PythonExe = Join-Path $repo "release\python\python.exe"
if (-not (Test-Path -LiteralPath $script:PythonExe)) {
  throw @"
Bundled Python not found: $script:PythonExe
The release/ folder must include release/python/ (see docs/BUILD.md).
"@
}
if (-not $LedgerPath) { $LedgerPath = Join-Path $InstallDir "install-ledger.json" }
$ScriptsDir = Join-Path $repo "scripts"
$GenDir = Join-Path $repo "src\gen"

if (-not (Test-IsAdmin)) {
  throw "Run elevated (Administrator). Valyrian modifies system policy, WFP, and services."
}

Test-ReleasePack

Write-StepHeader "Valyrian installer"
Write-Host "Repo:       $repo"
Write-Host "InstallDir: $InstallDir"
Write-Host "Ledger:     $LedgerPath"
Write-Host ""
Write-Host "Valyrian is a personal commitment device. The adversary is your own future impulse."
Write-Host "It is a cooling-off tool, not an inescapable cage. Read docs/SAFETY.md before continuing."
Write-Host ""

# Determine next step via bundled Python (sealed systems exit before any step)
$startupJson = & $PythonExe -c @"
import sys, json
sys.path.insert(0, r'$($repo -replace "'","''")\\installer')
import installer_logic as il
print(json.dumps(il.evaluate_installer_startup(
    r'$($LedgerPath -replace "'","''")',
    install_dir=r'$($InstallDir -replace "'","''")',
)))
"@
$startup = $startupJson | ConvertFrom-Json

if ($startup.fully_sealed) {
  Write-Host ""
  Write-Host ("=" * 72) -ForegroundColor Green
  Write-Host $startup.startup_message -ForegroundColor Green
  Write-Host ("=" * 72) -ForegroundColor Green
  exit 0
}

$next = $startup.next

if ($ResumeOnly -and -not $next) {
  Write-Host "All steps verified. Nothing to do."
  exit 0
}

if (-not $next) {
  throw @"
Install ledger has no pending step but the system is not sealed (missing SEALED marker or seal/verified).
Check $($startup.seal_marker_path) and install-ledger.json, or see docs/TROUBLESHOOTING.md.
"@
}

Write-Host "Resuming at step: $next"

switch ($next) {
  "preflight" {
    Write-StepHeader "Step 1: Preflight & consent"
    $os = (Get-CimInstance Win32_OperatingSystem).Caption
    Write-Host "OS: $os"
    if ($os -notmatch "Windows 10|Windows 11") {
      Write-Warning "Unsupported Windows edition  -  proceed only on a test VM first."
    }
    $whoami = whoami
    Write-Host "Running as: $whoami"
    $acct = Get-LocalUser -Name $env:USERNAME -ErrorAction SilentlyContinue
    if ($acct -and $acct.PrincipalSource -eq "MicrosoftAccount") {
      Write-Warning "Daily account appears linked to a Microsoft account. Admin MUST be a local account."
    }
    Read-TypedConfirmation -Prompt "Proceed with Valyrian installation?" -Required "I understand Valyrian is a self-binding blocker and I am installing it on my own machine"
    Set-LedgerEvent -Step "preflight" -Status "verified" -Note "consent recorded"
    Write-Host "Preflight OK. Re-run installer to continue to next step."
  }

  "blocking_source" {
    Write-StepHeader "Step 2: Blocking source"
    Write-Host "Modes:"
    Write-Host "  1) resolver_only (recommended)  -  Cloudflare Families 1.1.1.3 + WFP lock"
    Write-Host "  2) resolver_plus_list  -  resolver + enforced hosts/browser list (prebuilt, offline)"
    Write-Host "  3) custom  -  edit config/approved_resolvers.txt"
    $choice = Read-Host "Choice [1/2/3] (default 2)"
    if (-not $choice) { $choice = "2" }
    if ($choice -in @("2", "resolver_plus_list")) {
      $refresh = Read-Host "Refresh blocklist from upstream GitHub? Requires internet [y/N]"
      if ($refresh -match '^[yY]') {
        Read-TypedConfirmation -Prompt "Fetch a new upstream pin over the network (only path that needs internet)." -Required "REFRESH BLOCKLIST FROM UPSTREAM"
        Invoke-Python -Args @((Join-Path $repo "tools\build_blocklist.py"), "--repo-root", $repo, "pin")
        Invoke-Python -Args @((Join-Path $repo "tools\build_blocklist.py"), "--repo-root", $repo, "build")
      } else {
        Write-Host "Staging prebuilt blocklists from release/config/ (offline, no network)..."
        $releaseDir = Join-Path $repo "release"
        Invoke-Python -Args @(
          "-c",
          @"
import sys
sys.path.insert(0, r'$($repo -replace "'","''")\\installer')
import installer_logic as il
ok, probs = il.stage_prebuilt_blocklists(
    r'$($releaseDir -replace "'","''")',
    r'$($InstallDir -replace "'","''")',
    r'$($repo -replace "'","''")',
)
if not ok:
    for p in probs:
        print(p, file=sys.stderr)
    sys.exit(1)
print('prebuilt blocklists staged')
"@
        )
      }
    }
    Write-Host "Review config/allowlist.txt and config/additions.txt before applying layers."
    Set-LedgerEvent -Step "blocking_source" -Status "verified" -Note "mode=$choice"
    Write-Host "Blocking source OK. Re-run installer to continue."
  }

  "timelock_calibrate" {
    Write-StepHeader "Step 3: Calibrate time-lock"
    Write-Host "Measuring squarings/sec on THIS CPU (used for cooling-off delay)..."
    Invoke-Python -Args @("-c", @"
import sys; sys.path.insert(0, r'$($repo -replace "'","''")\\src\\timelock')
import timelock as tl
r = tl.calibrate(sample=2000000)
print(f'rate_sq_per_s={r:.0f}')
for h in (24, 48, 72):
    print(f't_for_{h}h={tl.t_for_hours(r, h)}')
"@)
    $hours = Read-Host "Cooling-off hours [24/48/72] (default 48)"
    if (-not $hours) { $hours = "48" }
    Set-LedgerEvent -Step "timelock_calibrate" -Status "verified" -Note "hours=$hours"
    Write-Host "Calibration recorded in ledger note. Re-run installer to continue."
  }

  "recovery_test" {
    Write-StepHeader "Step 4: MANDATORY tested-recovery gate"
    Write-Host @"
This step proves the time-lock grind -> decrypt -> login path BEFORE you stake real admin.
It creates a throwaway local admin with a ~5-second puzzle vault, runs unlock, logs in, then deletes both.
See docs/DEPLOYMENT.md for the manual fallback if automation fails on your machine.
"@
    Read-TypedConfirmation -Prompt "Run recovery test now?" -Required "RUN RECOVERY TEST"
    Write-Host @"
Run the recovery test (elevated). It is the ONLY component that can mark this step verified:
  & '$PythonExe' '$repo\installer\recovery_test.py' --repo-root '$repo' --ledger-path '$LedgerPath'
When it finishes, it prints RECOVERY TEST PASS and the next action (re-run this installer).
"@
    Set-LedgerEvent -Step "recovery_test" -Status "in-progress" -Note "awaiting recovery_test.py PASS"
    throw "Run recovery_test.py (elevated). It prints the next step when it passes."
  }

  "account_split" {
    Write-StepHeader "Step 5: Account split (guided)"
    Write-Host @"
Creates local admin 'binderadmin' with a random password bound into config/vault.json.
Password is NEVER displayed. Logon is verified BEFORE any demotion.
Daily account demotion is DEFERRED to seal (step 13) so you keep admin for remaining setup.
Manual fallback: docs/DEPLOYMENT.md
"@
    Read-TypedConfirmation -Prompt "Run guided account split now?" -Required "RUN ACCOUNT SPLIT"
    & $PythonExe (Join-Path $repo "installer\account_split.py") --repo-root $repo --ledger-path $LedgerPath
    if ($LASTEXITCODE -ne 0) { throw "account_split.py failed (exit $LASTEXITCODE)" }
    Write-Host "Account split OK. Re-run installer to continue."
  }

  "vault_off_machine" {
    Write-StepHeader "Step 6: Vault off-machine"
    if ((Get-LedgerStatus "vault_off_machine") -eq "verified") {
      Write-Host "Already verified (guided account split confirmed vault copy off-machine)."
      break
    }
    $vault = Join-Path $repo "config\vault.json"
    if (-not (Test-Path -LiteralPath $vault)) {
      throw "config/vault.json not found  -  complete time-lock setup first."
    }
    Write-Host "Copy $vault to phone/USB NOW."
    Read-TypedConfirmation -Prompt "Confirm vault copied off-machine" -Required "VAULT COPIED OFF MACHINE"
    Set-LedgerEvent -Step "vault_off_machine" -Status "verified"
  }

  "apply_layers" {
    Write-StepHeader "Step 7: Place config + apply layers"
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $installConfig = Join-Path $InstallDir "config"
    $installScripts = Join-Path $InstallDir "scripts"
    New-Item -ItemType Directory -Force -Path $installConfig | Out-Null
    New-Item -ItemType Directory -Force -Path $installScripts | Out-Null
    Copy-Item (Join-Path $repo "config\*") $installConfig -Force -Recurse
    Copy-Item (Join-Path $repo "config\warden.json") (Join-Path $InstallDir "warden.json") -Force
    Copy-Item (Join-Path $repo "scripts\configure_dns.ps1") $installScripts -Force
    Copy-Item (Join-Path $repo "scripts\warden_w07_tick.py") $installScripts -Force

    Write-StepHeader "Step 7a: W07 Families DNS + DoH (required before WFP apply)"
    $dnsScript = Join-Path $repo "scripts\configure_dns.ps1"
    & powershell -ExecutionPolicy Bypass -File $dnsScript `
      -InstallDir $InstallDir -RepoRoot $repo -WritePermittedIps
    if ($LASTEXITCODE -ne 0) {
      throw "configure_dns.ps1 failed (exit $LASTEXITCODE). Families DoH must be registered before WFP apply."
    }

    Write-Host "Generating WFP spec from install config (doh_permitted.txt)..."
    Invoke-Python -Args @(
      (Join-Path $GenDir "wfp_spec.py"),
      (Join-Path $InstallDir "wfp_spec.json"),
      "--config-dir", $installConfig
    )
    $specTxt = Join-Path $InstallDir "wfp_spec.txt"
    Invoke-Python -Args @((Join-Path $GenDir "policy_gen.py"), (Join-Path $InstallDir "browser_policy.reg"))
    Invoke-Python -Args @((Join-Path $GenDir "firefox_policy_gen.py"), (Join-Path $InstallDir "firefox_policies.json"), (Join-Path $InstallDir "firefox_policy.reg"))
    Invoke-Python -Args @((Join-Path $GenDir "hosts_gen.py"), (Join-Path $InstallDir "hosts.binder"))
    # Apply
    $wfpExe = @(
      (Join-Path $repo "release\binder_wfp.exe"),
      (Join-Path $repo "src\wfp\binder_wfp.exe"),
      (Join-Path $repo "windows\wfp\binder_wfp.exe")
    ) | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $wfpExe) { throw "binder_wfp.exe not found  -  build or download release binaries." }
    & $wfpExe apply $specTxt
    if ($LASTEXITCODE -ne 0) { throw "WFP apply failed" }
    Invoke-StepScript -ScriptRel "scripts\apply_policy.ps1" -Params @{ DataDir = $InstallDir; PolicyGenDir = $GenDir; PythonExe = $PythonExe }
    Invoke-StepScript -ScriptRel "scripts\apply_hosts.ps1" -Params @{ ManagedBlockPath = (Join-Path $InstallDir "hosts.binder") }

    Write-StepHeader "Step 7b: Verify Families DoH registration"
    & powershell -ExecutionPolicy Bypass -File $dnsScript `
      -InstallDir $InstallDir -RepoRoot $repo -Verify
    if ($LASTEXITCODE -ne 0) {
      throw @"
Families DoH verification failed. Get-DnsClientDohServerAddress must show 1.1.1.3 and 1.0.0.3
with template https://family.cloudflare-dns.com/dns-query and AllowFallbackToUdp=False.
Windows built-in default templates (cloudflare-dns.com, Google, Quad9) are NOT sufficient.
Re-run configure_dns.ps1 elevated or see docs/units/W07-dns-portability.md.
"@
    }

    Set-LedgerEvent -Step "apply_layers" -Status "verified"
    Write-Host "Layers applied to $InstallDir (W07 Families DoH verified)."
  }

  "smart_app_control" {
    Write-StepHeader "Step 8: Smart App Control"
    Invoke-Python -Args @("-c", "import sys; sys.path.insert(0, r'$($repo -replace "'","''")\\installer'); import installer_logic as il; print(il.smart_app_control_guidance())")
    Write-Host "If service start fails with error 4551, disable Smart App Control in Windows Security."
    $ans = Read-Host "SAC addressed or not applicable? [y/N]"
    if ($ans -notmatch '^[Yy]') { throw "Resolve Smart App Control before continuing." }
    Set-LedgerEvent -Step "smart_app_control" -Status "verified"
  }

  "install_services" {
    Write-StepHeader "Step 9: Install services (observe mode)"
    Invoke-StepScript -ScriptRel "scripts\install_warden.ps1" -Params @{ RepoRoot = $repo; InstallDir = $InstallDir }
    Invoke-StepScript -ScriptRel "scripts\install_guardian.ps1" -Params @{ RepoRoot = $repo; InstallDir = $InstallDir }
    sc.exe query binderwarden | Out-Host
    sc.exe query binderguardian | Out-Host
    $log = Join-Path $InstallDir "warden.log"
    if (Test-Path $log) { Get-Content $log -Tail 5 }
    Set-LedgerEvent -Step "install_services" -Status "verified"
  }

  "reboot_survival" {
    Write-StepHeader "Step 10: Reboot-survival test (REQUIRED before seal)"
    Write-Host "Reboot now. After login, verify both services RUNNING and warden.log shows OBSERVE."
    Read-TypedConfirmation -Prompt "Confirm post-reboot survival" -Required "REBOOT SURVIVAL PASS"
    Set-LedgerEvent -Step "reboot_survival" -Status "verified"
  }

  "adversarial_test" {
    Write-StepHeader "Step 11: Adversarial self-test"
    Invoke-Python -Args @("-c", "import sys; sys.path.insert(0, r'$($repo -replace "'","''")\\installer'); import installer_logic as il; [print(f'  - {x}') for x in il.adversarial_checklist()]")
    Read-TypedConfirmation -Prompt "Confirm adversarial checklist complete" -Required "ADVERSARIAL TEST PASS"
    Set-LedgerEvent -Step "adversarial_test" -Status "verified"
  }

  "bitlocker" {
    Write-StepHeader "Step 12: BitLocker (recommended)"
    Write-Host "Enable BitLocker; save recovery key OFFLINE (phone/USB), NOT in the time-lock vault."
    Write-Host "Opt-out leaves the ~15-minute offline-USB bypass open  -  see docs/SAFETY.md."
    $ans = Read-Host "BitLocker enabled with offline key, or explicit opt-out? [enabled/opt-out]"
    Set-LedgerEvent -Step "bitlocker" -Status "verified" -Note $ans
  }

  "seal" {
    Write-StepHeader "Step 13: THE SEAL (one-way door)"
    $gateJson = & $PythonExe -c @"
import sys, json
sys.path.insert(0, r'$($repo -replace "'","''")\\installer')
import installer_logic as il
print(json.dumps(il.evaluate_seal_precheck(r'$($LedgerPath -replace "'","''")')))
"@
    if ($LASTEXITCODE -ne 0) {
      throw "Seal precheck failed to run (exit $LASTEXITCODE)."
    }
    $gate = $gateJson | ConvertFrom-Json
    if ($gate.error_kind -eq "precheck_error") {
      Write-Host ""
      Write-Host "Seal precheck error (NOT ledger tamper):" -ForegroundColor Red
      Write-Host "  $($gate.error)" -ForegroundColor Red
      throw "Seal precheck error - see message above (installer bug or environment issue)."
    }
    if ($null -ne $gate.chain_ok -and -not $gate.chain_ok) {
      Write-Host ""
      Write-Host "*** LEDGER TAMPER DETECTED  -  HASH CHAIN INVALID ***" -ForegroundColor Red
      foreach ($e in $gate.chain_err) { Write-Host "  $e" -ForegroundColor Red }
      Write-Host "Refusing to seal. Re-run installer steps honestly; do not hand-edit install-ledger.json." -ForegroundColor Red
      throw "Ledger hash chain invalid  -  cannot seal."
    }
    if ($gate.blockers.Count -gt 0) {
      throw "Cannot seal yet: $($gate.blockers -join '; ')"
    }
    $phrase = & $PythonExe -c "import sys; sys.path.insert(0, r'$($repo -replace "'","''")\\installer'); import installer_logic as il; print(il.seal_confirmation_phrase(r'$($InstallDir -replace "'","''")'))"
    Read-TypedConfirmation -Prompt "Final seal confirmation" -Required $phrase
    & $PythonExe (Join-Path $repo "installer\seal.py") --repo-root $repo --ledger-path $LedgerPath --install-dir $InstallDir
    if ($LASTEXITCODE -ne 0) { throw "seal.py failed (exit $LASTEXITCODE)" }
    $postSealJson = & $PythonExe -c @"
import sys, json
sys.path.insert(0, r'$($repo -replace "'","''")\\installer')
import installer_logic as il
print(json.dumps(il.evaluate_installer_startup(
    r'$($LedgerPath -replace "'","''")',
    install_dir=r'$($InstallDir -replace "'","''")',
)))
"@
    $postSeal = $postSealJson | ConvertFrom-Json
    if (-not $postSeal.fully_sealed) {
      throw "Seal script finished but system is not fully sealed (ledger or SEALED marker missing)."
    }
    Write-Host ""
    Write-Host ("=" * 72) -ForegroundColor Green
    Write-Host $postSeal.completion_message -ForegroundColor Green
    Write-Host ("=" * 72) -ForegroundColor Green
    exit 0
  }

  default {
    throw "Unknown or completed step: $next"
  }
}

Write-Host ""
Write-Host "Step completed. Re-run Install-Valyrian.ps1 to continue." -ForegroundColor Green
