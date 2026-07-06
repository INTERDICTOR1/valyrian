# Contributing

Thank you for considering contributions to Valyrian.

## Before you start

1. Read [docs/SAFETY.md](docs/SAFETY.md) — changes that weaken safety gates or
   skip confirmations will be rejected.
2. Run offline tests: `python tests/run_offline.py`
3. Do not commit secrets (`config/vault.json`, `*.key`, install ledgers, BitLocker recovery keys).

## Code layout

- **Canonical source:** `src/`
- **Deploy scripts:** `scripts/`
- **Installer logic (testable):** `installer/installer_logic.py`
- **Legacy:** `windows/` may mirror `src/` during transition — prefer editing `src/`

## Pull request checklist

- [ ] Offline tests pass
- [ ] No new repo-relative runtime paths in `config/warden.json`
- [ ] PowerShell scripts use explicit `-RepoRoot` / `-InstallDir`, not bare `$PSScriptRoot`
- [ ] Irreversible steps remain behind typed confirmation in installer
- [ ] TROUBLESHOOTING updated if you fix a war-story class bug

## What we will not merge

- Kernel drivers for content blocking
- Silent disabling of Smart App Control or BitLocker
- Automation that skips recovery test or vault-off-machine confirmation
- Features designed to lock third-party devices without consent

## Agent / orchestration files

`orchestration/` and `AGENTS.md` support autonomous build agents. Human contributors
can ignore them unless working on the agent workflow.
