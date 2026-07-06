# CLAUDE.md — entry point for Claude Code

You are working in the **Valyrian** repo (a self-binding website blocker). This file
exists so Claude Code auto-discovers the real instructions. Do not act before reading
them.

**Read, in order, on every run (fresh context or not):**

1. **`AGENT_GUIDE.md`** — cross-tool orientation + environment/toolchain setup.
2. **`AGENTS.md`** — the authoritative build/resume protocol and hard rules. Follow it exactly.
3. **`orchestration/manifest.json`** (the plan) and **`orchestration/state.json`** (the append-only ledger of what's done).
4. **`IMPLEMENTATION.md`** and **`docs/`** — design brief and reference, as needed.

**Non-negotiables (full list in `AGENTS.md`):**
- Fold the ledger; work the first non-`verified` unit whose deps are all `verified`.
- Never start a `"hold": true` unit. Never fake a `"type": "human"` unit — print the
  command + expected output, append an `awaiting-human` event, and halt.
- Idempotent writes only; build-time rollback only (warden stays observe/dry-run until
  the `H90` seal). No kernel driver, ever.
- Never commit secrets (no real `vault.json`, seed, or plaintext admin password — this
  repo is public). Never touch a real target device before the seal; use a disposable
  VM / factory-reset test phone.
- The ledger is the source of truth — trust it over any summary, including this file.

If this file ever disagrees with `AGENTS.md` or the ledger, they win.
