# AGENT_GUIDE.md — cross-tool entry point for autonomous agents

**Read this first if you are a coding agent of any kind** (Claude Code, OpenAI Codex,
Google Antigravity, Cursor, or another). This is the tool-agnostic on-ramp to building,
resuming, and finishing **Valyrian** — a self-binding website blocker for one Windows
laptop and one Android phone. It orients you, tells you exactly which files are the
source of truth, sets up the environment those files assume, and hands you off to the
operational protocol.

This guide is intentionally short and points at the authoritative files rather than
duplicating them (duplication drifts). The hierarchy is:

| File | Role | Authority |
|------|------|-----------|
| `AGENT_GUIDE.md` (this file) | Orientation + environment setup for *any* agent tool | Onboarding |
| `AGENTS.md` | The operational build/resume protocol + hard rules | **Authoritative process** |
| `IMPLEMENTATION.md` | The full build brief (what/why of every layer + war stories) | **Authoritative design** |
| `orchestration/manifest.json` | *What* to build and in *what order* (deps). Immutable. | **Source of truth: plan** |
| `orchestration/state.json` | Append-only ledger. *What is done.* | **Source of truth: state** |
| `docs/` | Architecture, deployment, safety, build, troubleshooting | Reference |

If anything in this guide ever contradicts `AGENTS.md` or the ledger, **they win.**

---

## 0. The 60-second mental model

- Valyrian is a **personal commitment device**: it blocks distracting sites on the
  owner's *own* hardware so their *future impulsive self* cannot cheaply undo it. The
  "adversary" is the owner's own impulse — an actor with full admin/physical control.
- It is a **cooling-off device, not an inescapable cage.** Admin and a disk wipe always
  remain; the design only makes the cheapest path back *slow and deliberate* (a
  configurable ~24–72h time-lock, default 48h). Never document or build it as truly
  irreversible.
- It is built as a sequence of small **units** (see the manifest). Each unit is
  implemented, then proven by a concrete **verification gate**, then recorded in the
  **ledger**. You will hit context cutoffs mid-build; the manifest + ledger make a
  fresh agent with zero memory resume correctly.
- Some units are **human-only** (`"type": "human"`) — they need the live target device
  and must never be faked. Some are **held** (`"hold": true`) — brick / data-loss risk;
  never start them.

---

## 1. Which file does *your* tool auto-load?

Different agent runtimes look for different entry files. All roads lead here:

| Tool | Auto-loaded file | Notes |
|------|------------------|-------|
| **Cursor** | `AGENTS.md` (+ `.cursor/rules/*`) | `AGENTS.md` is applied as an always-on rule. |
| **OpenAI Codex** | `AGENTS.md` | Reads the nearest `AGENTS.md`. |
| **Google Antigravity** | `AGENTS.md` | Honors `AGENTS.md` conventions. |
| **Claude Code** | `CLAUDE.md` | `CLAUDE.md` is a thin pointer to this guide + `AGENTS.md`. |
| **Anything else** | — | Start with this file, then `AGENTS.md`. |

**Canonical read order for a cold start (every tool):**
1. `AGENT_GUIDE.md` (this file) — orientation + environment.
2. `AGENTS.md` — the resume protocol + hard rules. **Follow it exactly.**
3. `orchestration/manifest.json` and `orchestration/state.json` — plan + state.
4. `IMPLEMENTATION.md` and `docs/` — as needed for the unit you pick up.

---

## 2. The resume protocol (summary — `AGENTS.md` is authoritative)

Run this **every time you start**, fresh context or not:

1. Read `manifest.json` and `state.json`.
2. **Fold the ledger:** for each unit, its status is its *latest* event
   (`pending` → `in-progress` → `done` → `verified`, or `failed`). Units with no events
   are `pending` even if artifacts exist on disk.
3. Pick the **first** manifest unit whose latest status ≠ `verified` **and** all its
   `depends_on` are `verified`.
4. If that unit has `"hold": true` → **STOP.** Print its title; a human Phase-B
   decision is required. Never start it.
5. If `"type": "human"` → print the exact command(s) + expected output, append an
   `awaiting-human` event, and **halt.** The human runs it and appends `verified`.
   Do not fake it.
6. If `"type": "agent"` → run the full per-unit cycle (implement → verification gate →
   append `in-progress`/`done`/`verified` to the ledger → write `logs/<unit>.log`).
7. Repeat until every unit **and** the `acceptance_suite` (`ACC_W`, `ACC_A`) are
   `verified`.

**Never rewrite ledger history. Only append.** Never proceed past a `failed` unit.

---

## 3. Status snapshot (re-derive from the ledger — this can drift)

As of the latest recorded ledger events, the fold is:

| Status | Units |
|--------|-------|
| ✅ `verified` (live gates passed on real HW/VM) | `TL01`, `W01`, `W02`, `W03`, `W04`, `W05`, `W06` |
| ⏳ `awaiting-human` (offline gate PASS; live/human gate pending) | `TL02`, `AD01`, `AD02`, `AD03`, `X01` |
| ⚠️ `pending` — **artifacts exist on disk but NO ledger events** | `W07` (has `scripts/warden_w07_tick.py`, `docs/units/W07-dns-portability.md`, `undo/W07.ps1`) |
| ⏳ `pending` human deployment chain | `H01`–`H05` (Android), `H10`–`H12` (Windows), `H90` (SEAL) |
| ⛔ `held` — never start | `HB1`, `HB2`, `HB3` |

**Action for a resuming agent:** the next actionable *agent* work is `W07` — it has code
but is not recorded as `done`/`verified` in the ledger. Reconcile it: run its offline
gate, confirm the artifacts match, and append proper `in-progress`/`done`/`verified`
events (or `failed` + stop). After `W07`, `X01`'s offline portion is green but its 4
**live** vectors and full verification depend on live-hardware human units. Everything
else remaining is human (`TL02`, `AD0x` live, `H0x`, `H1x`, `H90`) or held (`HBx`).

**Always trust the folded ledger over this table.**

---

## 4. Environment & toolchain (what the protocol assumes exists)

You cannot compile the Windows/Android artifacts on an arbitrary CI box. Match the unit
to a host that has the toolchain, and **never mutate the real target device** — use a
disposable VM / test partition / factory-reset test phone until the human seal.

### 4.1 Windows units (`W0x`) — C++ / WFP / services
- **Windows 10/11 x64.**
- **Visual Studio 2022+** with "Desktop development with C++" (provides `cl`).
- **Windows SDK 10.0.26100+** (headers `fwpmu.h`, `fwpuclnt.h`; libs `fwpuclnt.lib`,
  `ole32.lib`, `rpcrt4.lib`, `advapi32.lib`, `ws2_32.lib`).
- Live WFP apply / service install require **elevation** and must run on a **test VM**.
- Build commands are in `docs/BUILD.md` (§Binaries). Gotcha: `/Foscratch\` must have
  **no space** after `/Fo` or the link silently breaks (TROUBLESHOOTING #5). Always
  confirm the binary's size + timestamp changed after a build.

### 4.2 Time-lock (`TL0x`) — Python
- **Python 3** with the `cryptography` package.
- `TL01` (library + tests) is pure logic — runs anywhere.
- `TL02` (calibration) is **human**: it must run on the **exact CPU** that will perform
  the override, because squarings/sec is CPU-specific. Record the rate + chosen `t`.

### 4.3 Android units (`AD0x`) — Kotlin DPC + VpnService
- **Android SDK + Gradle + `adb`** to build the APK (`gradle assembleRelease`).
- Becoming **Device Owner** requires a **factory-reset** test device
  (`dpm set-device-owner com.binder.dpc/.BinderAdminReceiver`).
- The offline logic gates (`android/test_*.py`, `accept/acceptance.py`) run anywhere.

### 4.4 End-user install runtime — embedded Python (no compiler on target)
- Releases ship **pre-built, checksummed** binaries + a bundled CPython in
  `release/python/` (see `docs/BUILD.md`). The guided installer verifies hashes at
  preflight via `installer_logic.verify_binaries()`.

---

## 5. Running verification gates (offline — safe anywhere)

These prove logic without touching a live machine. Run the relevant one before flipping
a unit to `verified`; the full set:

```bash
python tests/run_offline.py            # aggregate offline suite
```

Per-unit offline gates (from the ledger `gate`/`gate_offline` fields):

```bash
python src/gen/test_wfp_spec.py        # W02 spec
python src/gen/test_policy.py          # W03 browser policy
python src/gen/test_applocker.py       # W04 AppLocker
python src/gen/test_hosts.py           # W05 hosts sinkhole
python src/warden/test_warden_config.py# W01 seal-gating (pre-seal is ALWAYS dry-run)
python src/warden/test_heal_logic.py   # W06 heal/watchdog matrix
python src/timelock/test_timelock.py   # TL01 fast==slow answer; no plaintext in vault
python android/test_dns_sinkhole.py    # AD02 sinkhole contract
python android/test_provision.py       # AD03 ordering invariants
python accept/test_acceptance.py       # X01 harness
python accept/acceptance.py            # ACC_W + ACC_A offline vectors
```

Note: some paths also exist under legacy `windows/gen/`, `windows/warden/`. Canonical
source is `src/`; install scripts search `release/` → `src/` → `windows/`
(`docs/BUILD.md` §Legacy paths).

Live gates (WFP apply, service install/respawn, VPN sinkhole, seal) can only be proven
on real hardware and are governed by the human units — do not fabricate them.

---

## 6. Hard rules (condensed — `AGENTS.md` §Hard rules is authoritative)

- **No unit relies on in-context memory of another.** Everything needed lives in the
  manifest, ledger, logs, and on-disk artifacts.
- **Idempotent writes only.** Check the postcondition first. WFP filters keyed by fixed
  GUIDs (re-add replaces, never duplicates); registry set-to-target (not append);
  service install checks existence first.
- **Build-time rollback only.** Before the seal (`H90`), every change is reversible —
  each Windows installer ships a paired `undo/<unit>.ps1`; Android DO stays ADB-removable
  until `H05`. The warden runs **observe/dry-run** (logs intended heals, enforces
  nothing) until the seal. After `H90` there is no graceful undo — only the time-lock
  grind or a wipe. **That is intended, not a bug.**
- **The time-lock (`TL01`) is the keystone.** The admin password is generated at `H10`,
  used once, and survives only as the AES-GCM blob in the vault. Never print it, never
  write plaintext, never put the only seed/vault copy on the BitLocker volume it helps
  unlock.
- **No kernel driver, ever.** Filtering is user-mode WFP (`fwpmu.h`:
  `FwpmEngineOpen0`, `FwpmFilterAdd0`) with PERSISTENT flags. If any plan implies a
  kernel driver, stop and flag it as a design error.
- **Phase B units (`HB1/HB2/HB3`) are held.** Real brick / data-loss risk. Never start.
- **Never commit secrets.** No real `vault.json`, no seed, no plaintext admin password.
  Only `config/vault.json.example` (placeholder) belongs in git. This repo is public.
- **Never fake a human unit.** Print the command + expected output, write
  `awaiting-human`, and halt.

---

## 7. Definition of done

The build is complete when **every manifest unit** and the `acceptance_suite`
(`ACC_W`, `ACC_A`) show a latest ledger status of `verified` — including the human
deployment chain (`H01`–`H90`) run by the owner on real hardware. Phase B (`HBx`)
remains deliberately held and is **out of scope** for autonomous completion.

---

## 8. Repo map (see `README.md` for the full table)

```
docs/          architecture, deployment, safety, build, troubleshooting, blocklists
src/           wfp/ · warden/ · timelock/ · gen/     (canonical source)
tools/         build_blocklist.py, build_embedded_python.py
installer/     guided wizard (Install-Valyrian.ps1) + recovery_test.py
scripts/       apply_*.ps1, install_*.ps1, undo/*.ps1
config/        example blocklists/resolvers, warden.json, vault.json.example
release/       shipped binaries, embedded Python, SHA256SUMS.txt
android/       DPC app (Kotlin) + provisioning + sinkhole logic/tests
accept/        acceptance-suite harness (ACC_W, ACC_A)
orchestration/ manifest.json (plan) + state.json (ledger)
logs/          per-unit build logs
```

Runtime reads **`C:\ProgramData\binder\`** after install — never your clone path. Keep
this invariant.

---

## 9. TL;DR for a brand-new agent

1. Read `AGENTS.md`. Fold `state.json` against `manifest.json`.
2. Pick the first non-`verified` unit whose deps are all `verified`.
   - Right now that's **`W07`** (code exists, ledger events missing — reconcile it).
3. If it's `held` → stop. If it's `human` → print steps, write `awaiting-human`, halt.
4. If it's `agent` → implement idempotently on the right toolchain host, run its gate,
   append `in-progress`/`done`/`verified`, write `logs/<unit>.log`.
5. Never fake a gate, never commit a secret, never touch a real device pre-seal, never
   start a `hold:true` unit. Trust the ledger over any summary, including this one.
