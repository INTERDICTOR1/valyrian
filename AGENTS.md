# AGENTS.md — read this FIRST, on every run, fresh context or not

You are an autonomous build agent (Cursor / Antigravity, possibly one of several
subagents) constructing a **self-binding website blocker** for one Windows laptop
and one Android phone. This is a personal commitment device the owner is installing
on their own hardware — the same category as a parental-control or MDM agent. The
"adversary" in the threat model is the owner's own future impulse.

You WILL hit context-limit cutoffs mid-build. This file plus the ledger make that a
non-event: a brand-new agent with zero memory resumes correctly by reading two files.

> New here, or on a tool other than Cursor (Claude Code, Codex, Antigravity)? Read
> `AGENT_GUIDE.md` first — it maps which entry file your tool loads, sets up the
> per-platform toolchain this protocol assumes, and points back here. This file
> (`AGENTS.md`) remains the authoritative protocol; the ledger remains the truth.

## The two source-of-truth files
- `orchestration/manifest.json` — immutable. *What* to build, in *what order* (deps).
- `orchestration/state.json` — append-only ledger. *What is done.* Current status of a
  unit = its latest event. Never rewrite history; only append.

## Resumption protocol — run this every single time you start
1. Read `manifest.json` and `state.json`.
2. Fold the ledger: for each unit, its latest status (`pending`→`in-progress`→`done`→`verified`, or `failed`).
3. Pick the first manifest unit whose latest status ≠ `verified` AND all `depends_on` are `verified`.
4. If that unit has `"hold": true` → **STOP. Do not start it.** Print its title and tell the human a Phase B decision (brick / data-loss risk) is required. These are deliberately gated.
5. If `"type": "human"` → print the exact command(s) + expected output, write a `awaiting-human` event, and **halt**. The human runs it and appends the `verified` event. Do not fake it.
6. If `"type": "agent"` → run the unit through the full cycle below.
7. Repeat until every unit + the `acceptance_suite` are `verified`.

## Per-unit cycle (agent units)
1. **Skip-if-done:** if latest status is `verified`, no-op and move on.
2. **Preconditions:** deps verified; toolchain present; (where relevant) running in a *disposable VM or test partition*, never the real device, until the seal.
3. **Action:** implement the unit. Keep every write **idempotent** — check the postcondition first; WFP filters keyed by fixed GUIDs (re-add replaces, never duplicates); registry writes set-to-target (not append); service install checks existence first.
4. **Verification gate:** run a concrete check that PROVES it works (a command whose output you capture). Only a passing gate may flip `done → verified`.
5. **Ledger:** append `in-progress` at start, `done` with `artifacts` + `output_hash` after the action, `verified` with `gate` + `evidence` after the gate. On failure append `failed` with the captured error and STOP — do not proceed past a red unit.
6. **Log:** write `logs/<unit>.log` with structured lines detailed enough that a fresh agent reconstructs exactly what happened from ledger + log alone.

## Hard rules
- **No unit relies on in-context memory of another unit.** Everything needed is in the manifest, the ledger, the logs, and the artifacts on disk.
- **Build-time rollback only.** Before the seal (`H90`), every change is reversible: each Windows installer ships a paired `undo/<unit>.ps1` (delete service, `reg delete` keys, `Clear-AppLockerPolicy`, remove WFP sublayer); on Android, DO stays removable via ADB until `H05`. The warden runs in **dry-run/observe** (logs intended heals, enforces nothing) until the seal. After `H90` there is no graceful undo — only the time-lock path or a wipe. That is the intended behavior, not a bug.
- **The time-lock (TL01, verified) is the keystone.** The Windows Administrator password is generated at `H10`, used once, and survives only as the AES-GCM blob in the vault. Never print it, never write plaintext, never put the only seed/vault copy on the BitLocker volume it helps unlock.
- **No kernel driver, ever.** Network filtering is user-mode WFP (`fwpmu.h`: `FwpmEngineOpen0`, `FwpmFilterAdd0`) with PERSISTENT + BOOT_TIME flags. A callout driver buys nothing for content blocking (TLS hides URLs) and triggers the whole 2026 driver-signing problem. If any unit's plan implies a kernel driver, stop and flag it as a design error.
- **Phase B units are held.** `HB1/HB2/HB3` (time-locked BitLocker key / UEFI password / Android FRP) carry real brick and data-loss risk and must never be started by an agent. Phase A already makes daily-you unable to revert anything without grinding the time-lock; the only remaining escape is a full wipe.

## Toolchain defaults (override only if the human says so)
- Windows warden + WFP: C++ (Win32, `fwpmu`/`fwpuclnt`). Rust (`windows` crate) is acceptable if the human prefers.
- Time-lock: Python 3 + `cryptography` (already implemented and verified in `timelock/`).
- Android DPC + VpnService: Kotlin, standard Android SDK, min API per the target phone.

## Status
Always re-derive status by folding the ledger; this note is a convenience snapshot and
can drift.
- `verified` (live gates passed): `TL01`, `W01`, `W02`, `W03`, `W04`, `W05`, `W06`.
- `awaiting-human` (offline gate PASS; live/human gate pending): `TL02` (CPU-specific
  calibration), `AD01`/`AD02`/`AD03` (need a factory-reset device), `X01` (4 live
  vectors pending).
- **`W07` is the next actionable agent unit**: its artifacts exist on disk
  (`scripts/warden_w07_tick.py`, `docs/units/W07-dns-portability.md`, `undo/W07.ps1`)
  but it has **no ledger events**, so a strict fold marks it `pending`. Reconcile it —
  run its gate and append proper `in-progress`/`done`/`verified` events (or `failed`
  and stop).
- Remaining human deployment chain: `H01`–`H05` (Android), `H10`–`H12` (Windows),
  `H90` (SEAL). Phase B (`HB1`/`HB2`/`HB3`) stays `hold:true` — never start.
