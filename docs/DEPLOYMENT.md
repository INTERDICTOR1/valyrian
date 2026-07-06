# Deployment

Step-by-step deployment for Valyrian on Windows. Prefer the **guided installer**;
this document is the manual reference and recovery map.

## Prerequisites

- Windows 10/11 x64
- Elevated PowerShell
- Python 3.10+ with `pip install cryptography`
- Pre-built binaries in `release/` **or** MSVC build ([BUILD.md](BUILD.md))
- Test VM strongly recommended for first run

## Guided installer (recommended)

```powershell
powershell -ExecutionPolicy Bypass -File installer\Install-Valyrian.ps1 -RepoRoot C:\Tools\Valyrian
```

Resumable via `C:\ProgramData\binder\install-ledger.json`. Re-run after reboot;
never skips failed gates.

### Installer steps (summary)

1. Preflight & consent
2. Blocking source (resolver / resolver+list / custom)
3. Time-lock calibration (24/48/72h)
4. **Mandatory recovery test** (`installer/recovery_test.py`)
5. **Account split** (guided): `release\python\python.exe installer\account_split.py --repo-root C:\Tools\Valyrian`
   - Creates local `binderadmin`, binds password into `config/vault.json` (never displayed)
   - Verifies logon before any demotion; daily demotion deferred to seal
   - Manual fallback below if automation fails
6. **Copy vault off-machine** — included in guided account split, or confirm manually:
7. Generate + apply layers into ProgramData
8. Smart App Control decision
9. Install warden + guardian (observe)
10. **Reboot-survival test** (required before seal)
11. Adversarial self-test
12. BitLocker (recommended) or documented opt-out
13. **Seal** (typed confirmation)

## Manual deployment order

1. **Build or obtain binaries** → `release/` or `src/wfp/`, `src/warden/`
2. **Blocklist** (if using enforced list): `python tools/build_blocklist.py build`
3. **Review** `config/allowlist.txt`, `config/additions.txt`
4. **Calibrate time-lock** on override machine:
   ```powershell
   python -c "import sys; sys.path.insert(0,'src/timelock'); import timelock as tl; r=tl.calibrate(); print(tl.t_for_hours(r,48))"
   ```
5. **Recovery test** (non-negotiable): `python installer/recovery_test.py --repo-root C:\Tools\Valyrian`
6. **Create local admin**, bind password: run `installer/account_split.py` (guided) or `timelock.setup()` manually → `config/vault.json`
7. **Copy vault off-machine** (phone/USB)
8. **Generate artifacts** into `C:\ProgramData\binder\`:
   ```powershell
   python src/gen/wfp_spec.py C:\ProgramData\binder\wfp_spec.json
   python src/gen/policy_gen.py C:\ProgramData\binder\browser_policy.reg
   python src/gen/firefox_policy_gen.py C:\ProgramData\binder\firefox_policies.json C:\ProgramData\binder\firefox_policy.reg
   python src/gen/hosts_gen.py C:\ProgramData\binder\hosts.binder
   Copy-Item config\warden.json C:\ProgramData\binder\
   ```
9. **Apply WFP:** `binder_wfp.exe apply C:\ProgramData\binder\wfp_spec.txt`
10. **Apply policy:** `powershell -File scripts\apply_policy.ps1`
11. **Apply hosts:** `powershell -File scripts\apply_hosts.ps1`
12. **Smart App Control** — resolve before services (see TROUBLESHOOTING)
13. **Install services:**
    ```powershell
    powershell -File scripts\install_warden.ps1 -RepoRoot C:\Tools\Valyrian
    powershell -File scripts\install_guardian.ps1 -RepoRoot C:\Tools\Valyrian
    ```
14. **Reboot** → verify both services RUNNING, warden.log shows OBSERVE
15. **Adversarial test** — see installer checklist
16. **BitLocker** — recovery key offline, not in vault
13. **Seal** (guided — installer step 13 after typed confirmation):
    ```powershell
    release\python\python.exe installer\seal.py --repo-root C:\Tools\Valyrian
    ```
    Order: `mode=enforce` in warden.json → SEALED marker → restart binderwarden →
    verify enforce in log → demote daily account LAST → `seal/verified` in ledger.

    **Manual fallback** (if `seal.py` fails):
    - Set `"mode": "enforce"` in `C:\ProgramData\binder\warden.json`
    - `New-Item C:\ProgramData\binder\SEALED -ItemType File`
    - `sc.exe stop binderwarden; sc.exe start binderwarden` — confirm `warden started (ENFORCE)` in log
    - Demote daily account: `Remove-LocalGroupMember -Group Administrators -Member <daily>`
    - Do **not** hand-edit the ledger; re-run `seal.py` after fixing the blocker.

## Recovery test (step 4 detail)

Proves grind → decrypt → login **before** real admin is staked:

```powershell
python installer/recovery_test.py --repo-root C:\Tools\Valyrian
# Crypto-only on non-elevated shell:
python installer/recovery_test.py --repo-root C:\Tools\Valyrian --dry-run
```

On success: `RECOVERY TEST PASS` plus an explicit **next action** line (re-run the installer).

## Reversible / irreversible map

| Action | Reversible pre-seal? | Undo |
|--------|----------------------|------|
| WFP filters | Yes | `scripts/undo/W02.ps1` |
| Browser policy | Yes | `scripts/undo/W03.ps1`, `W03F.ps1` |
| Hosts block | Yes | `scripts/undo/W05.ps1` |
| Warden service | Yes | `scripts/undo/W01.ps1` |
| Guardian service | Yes | `scripts/undo/W06.ps1` |
| **Seal** | **No** (grind or wipe) | Time-lock unlock only |
| Lost vault | — | Wipe only |
| Lost BitLocker key | — | Data loss |

**Stop both services:** Run W01 + W06 undo together — mutual respawn otherwise.

## Temporary re-elevation during setup

The daily account may need admin for steps 7–13. Document explicitly when you re-elevate
and **demote again at seal**. The installer treats final demotion as part of step 13.

## DNS adapter configuration

Point the active adapter at your approved resolver (e.g. Cloudflare Families `1.1.1.3`).
The WFP lock pins outbound 53 to `config/approved_resolvers.txt` — do **not** approve
a VM-placeholder router IP on real hardware (see TROUBLESHOOTING #7).

## Post-seal override

```powershell
python src/timelock/timelock.py unlock config/vault.json
# Multi-hour grind; then log in as binderadmin with recovered password
```

Run on the same class of CPU used for calibration, with margin.

## Android (optional)

Separate flow under `android/` — factory reset, device owner, VPN sinkhole. Not covered
by the Windows installer. See `android/provision.sh` and orchestration manifest H01–H05.

## What stays deliberately manual

These are **dangerous to fully automate**; the installer surfaces them with confirmations:

- Account split / demotion (stranding risk)
- Vault off-machine copy (cannot verify programmatically)
- BitLocker recovery key storage (brick risk if wrong)
- Final seal typed confirmation
- Smart App Control disable (security tradeoff)
