# IMPLEMENTATION.md — Build the Valyrian open-source repo, docs, and installer

You are an autonomous build agent. This document is your full brief. It describes a
working, deployed system called **Valyrian** — a self-binding website blocker for
Windows — and instructs you to turn the existing working code plus the knowledge
captured here into a **publishable open-source repository**: documentation,
architecture writeup, a deployable directory structure, and a **guided installer**
that replaces the current ~40 manual terminal steps.

The code already exists and works on real hardware. Do not redesign it. Your job is
to **document, structure, and automate**, not to re-architect. Where you change code,
it is to wrap the existing pieces in a safe guided flow, not to alter what they do.

---

## 0. Deliverables (build all of these)

1. `README.md` — the front door: what it is, who it's for, the honest scope, quickstart, and the dual-use / safety warnings.
2. `docs/ARCHITECTURE.md` — the full technical writeup, layer by layer.
3. `docs/DEPLOYMENT.md` — the exact deployment sequence, reversible/irreversible map, and recovery story.
4. `docs/TROUBLESHOOTING.md` — the "things that will bite you" section, built from the war stories in §6. This is the highest-value doc for anyone deploying; treat it as first-class.
5. `docs/SAFETY.md` — scope, what's reversible vs irreversible, what can brick you, the dual-use warning, and the honest positioning (cooling-off device, not a cage; a support, not a cure).
6. A clean **repo directory structure** (§4) with the existing code organized into it.
7. The **guided installer** (§5) — the main new engineering work.
8. `CONTRIBUTING.md`, `LICENSE` (suggest MIT or GPLv3, explain the tradeoff, let the maintainer pick), and a short `CODE_OF_CONDUCT.md`.

Write all prose for an intelligent but not necessarily expert reader. Lead docs with
the *why* before the *how*.

---

## 1. What Valyrian is (use this framing in README + SAFETY)

Valyrian is a **personal commitment device**: it blocks a category of websites on the
user's own Windows machine in a way the user *themselves* cannot quickly undo. The
threat model is deliberately unusual and must be stated up front: **the adversary is
your own future impulse** — an actor with full physical and administrative control of
the machine.

The central honest truth, which every doc must repeat rather than hide: **you cannot
make this truly irreversible for a sole machine owner.** Admin/root is god, and a disk
wipe is always a floor escape. So Valyrian does not promise irreversibility. It is
designed for **cost asymmetry**: make the cheapest path back *slow and deliberate* —
long enough (a configurable 24–72h cooling-off, default 48h) that an impulse passes.

Positioning, to be stated plainly and repeatedly:
- It is a **cooling-off device, not an inescapable cage.**
- It is a **support for the hard work, not a replacement for it.** A blocker buys time and friction against impulse; it does not by itself resolve a compulsion. Do not let the README oversell it as a cure — the project is more trustworthy and more genuinely useful if it is modest about what a blocker can and can't do.

**Who it's for:** people with compulsive-browsing struggles who want to impose
structure on themselves and have found that ordinary, deletable blockers don't hold.

**Dual-use warning (must be prominent in README + SAFETY):** the same mechanism that
helps someone block sites for themselves could be misused to lock down *another
person's* device, or could strand a non-technical user who misconfigures the
time-lock and loses their vault or recovery key. The project must ship with loud
warnings, sane defaults, and a mandatory tested-recovery step before any irreversible
action.

---

## 2. Architecture — document each layer (source for ARCHITECTURE.md)

Valyrian is **layered defense-in-depth**: several independent layers, each blocking a
different way, so defeating one leaves the others standing. Reverting *any* layer
requires admin, and admin is behind the time-lock.

### 2.1 DNS layer — PRIMARY enforcement
Two cooperating parts:
- **A filtering resolver can apply DNS-side blocking.** Default: Cloudflare Families
  (`1.1.1.3` / `1.0.0.3`), a category-filtering resolver. Users may switch to a
  generic resolver and rely on local lists — see `docs/RESOLVER.md`.
- **A user-mode WFP filter pins the machine to that resolver.** `binder_wfp.exe`
  (from `wfp_filters.cpp` / `wfp_main.cpp`) inserts Windows Filtering Platform filters:
  permit DNS (UDP/TCP 53) only to approved resolver IPs, block 53 to everything else,
  block DoT (853), block known DoH IPs on 443, optionally block specific apps. It is
  **categorical** (~17 filters regardless of blocklist size) and uses **persistent**
  filters that survive reboot.
- **Design decision to document: NO kernel driver.** Filtering is user-mode WFP only.
  A kernel callout driver buys nothing for content blocking (TLS hides URLs on the
  wire; you block at DNS and by IP/port) and would trigger the entire Windows
  driver-signing problem. This was a deliberate "solve by deletion" choice.

### 2.2 Browser policy layer — SECONDARY
Registry policy for Chrome, Edge, and **Firefox separately**:
- DNS-over-HTTPS forced **off** (so browsers use the OS resolver where the lock lives,
  instead of tunneling their own DoH around it). **This is critical** — a browser's
  own DoH is the most realistic no-admin bypass.
- Built-in DNS client disabled; incognito/private browsing disabled; URL blocklist of
  the enforced domain set applied.
- **Firefox needs its own policy** (`firefox_policy_gen.py`) because it ignores
  Chrome/Edge policy and ships DoH on by default. Document this as a distinct layer.

### 2.3 Hosts layer — TERTIARY / redundant
A locked, read-only hosts file sinkholing the enforced domain set to `0.0.0.0`/`::`,
ACL'd so a standard user can't edit it.

### 2.4 Account split — THE KEYSTONE
- The user runs day-to-day as a **Standard (non-admin)** account.
- A separate **local Administrator** account (`binderadmin`) holds the only admin
  rights; its password is randomly generated, **never seen by the user**, and locked
  in the time-lock vault.
- **The admin account MUST be a local account, not a Microsoft account** — a Microsoft
  account password is resettable online, which would bypass the entire lock. The
  installer must enforce/verify this.

### 2.5 Time-lock — what makes it self-binding
`timelock.py` — a Rivest–Shamir–Wagner (RSW) sequential-squaring time-lock puzzle.
- Setup generates the admin password, computes the puzzle answer *instantly* using the
  secret factors (p, q), derives an encryption key from the answer, encrypts the
  password, then **destroys the plaintext and the factors.** The vault stores only
  `N, t, salt, nonce, ciphertext` — no plaintext.
- Recovery requires running `t` **sequential** modular squarings (non-parallelizable,
  no shortcut), calibrated to a real-world delay (default 48h). Calibration measures
  the specific machine's squarings/sec to set `t`.
- Honest caveat to document: faster single-thread hardware shrinks wall-clock time;
  calibrate on the machine that will run the override, with margin.

### 2.6 Warden + Guardian — self-healing & tamper resistance
Two mutually-respawning LocalSystem services:
- **Warden** (`binder_warden.exe`) re-checks every ~15s that layers are intact and
  re-applies drift.
- **Guardian** (`binder_guardian.exe`) respawns the warden if killed; the warden
  respawns the guardian. No single service to kill.
- They run in **observe/dry-run** (log only) until an explicit **seal**.
- Document the key insight: the warden's most important job is **re-asserting the
  Firefox DoH lock**, because a Firefox auto-update can silently reset it — a
  no-admin-required path to reopening the main bypass that nothing else closes.
- Accepted limit: stopping *both* services within one poll interval leaves both down;
  irrelevant post-seal because a Standard user can't stop services at all.

### 2.7 BitLocker — THE FLOOR
Full-disk encryption closes the cheapest bypass of all: boot a USB stick, mount the
unencrypted drive, and delete the warden / blank the WFP spec / reset the admin
password via the offline SAM — none of which needs the time-lock. Without BitLocker
the whole system has a **~15-minute offline-USB defeat**. The recovery key is stored
**offline (e.g. on the user's phone)** and **NOT time-locked**, so a firmware/TPM
glitch can never permanently brick the machine. Document the tradeoff honestly: skip
it and the determined-relapse path drops from a 48h grind to 15 minutes.

### 2.8 The seal — the one-way door
Demote the daily account to Standard, flip the warden to enforce, write the `SEALED`
marker. Everything before is reversible; after, only the time-lock grind or a disk
wipe undoes it.

---

## 3. Blocklist pipeline — document and keep
`build_blocklist.py` is a **pin-merge** tool:
- Ships a **neutral example list** by default (`local_example` in lockfile). Users
  edit curated/additions files or optionally pin a remote plain-text list with
  `--raw-url` + `--sha256` for reproducible builds.
- Emits two outputs: the **full record** (`blocklist.txt`) and the **enforced
  subset** (`blocklist_enforced.txt`) used by hosts + browser URLBlocklist.
- **Key design point to document:** the full list does NOT flow into every layer.
  WFP is categorical (reads no list). Hosts + browser URLBlocklist use only the
  enforced subset — keep it modest for performance; browsers enforce ~1000 entries.
  Optional resolver-side filtering complements local lists.
- Freeze-at-seal by default (no auto-update behind the lock); a manual
  "update → re-observe → re-seal" ritual refreshes it.

---

## 4. Repo structure to produce

```
valyrian/
  README.md
  LICENSE
  CONTRIBUTING.md
  CODE_OF_CONDUCT.md
  docs/
    ARCHITECTURE.md
    DEPLOYMENT.md
    TROUBLESHOOTING.md
    SAFETY.md
  src/
    wfp/            # wfp_filters.cpp/.h, wfp_main.cpp  (binder_wfp.exe)
    warden/         # warden.cpp, guardian.cpp, firefox_policy.cpp/.h
    timelock/       # timelock.py + tests
    gen/            # wfp_spec.py, policy_gen.py, firefox_policy_gen.py,
                    # hosts_gen.py, binderconfig.py, applocker_gen.py (optional/off)
    tools/          # build_blocklist.py + tests
  installer/        # the guided installer (see §5)
  config/           # sample approved_resolvers.txt, doh_endpoints.txt,
                    # allowlist.txt, additions.txt, warden.json (with sample paths)
  scripts/          # apply_*.ps1, install_*.ps1, undo/*.ps1 (the proven artifacts)
  tests/            # offline test suites
```
Preserve all existing tested code verbatim where possible; only relocate and wire.
Every runtime path the warden reads must resolve under a **permanent install dir**
(`C:\ProgramData\binder\` by default), never the repo. Make this a documented
invariant.

---

## 5. THE GUIDED INSTALLER (the main new build)

Goal: collapse the ~40 manual terminal commands into **one guided, resumable wizard**
whose primary purpose is **safety**, not just convenience. It must make every
irreversible step a deliberate, confirmed choice, and must refuse to proceed past
safety gates.

Recommended form: a **PowerShell-based interactive installer** (`installer/Install-Valyrian.ps1`)
with a clear step machine and a written progress ledger so it's resumable (the real
deployment spanned reboots and lost-admin situations; the installer must survive
those). A small Python helper is fine for the time-lock parts. Do NOT require the user
to hand-run cl/compilers: ship **pre-built, checksummed binaries** in a release, and
have the installer verify their hashes. (Document a separate `BUILD.md` for building
from source for those who want to.)

### Installer step machine (each step: precondition check → action → verification gate → ledger write)

1. **Preflight & consent.** Detect Windows edition, admin rights, current account type
   (warn if the daily account is a Microsoft account), free disk, existing install.
   Show a plain-language explanation of what will happen and the irreversible parts.
   Require explicit typed confirmation. Refuse on unsupported configs with clear
   guidance.

2. **Choose blocking source.** Offer: (a) filtering resolver only (Cloudflare Families
   — simplest, recommended), (b) resolver + enforced hosts/browser list, (c) custom
   resolver. Run `build_blocklist.py` if a list is selected. Let the user review/edit
   `allowlist.txt` and `additions.txt` before continuing.

3. **Calibrate the time-lock.** Measure squarings/sec on THIS machine; let the user
   pick the cooling-off delay (24/48/72h) with a plain explanation of the tradeoff.

4. **MANDATORY tested-recovery gate (non-negotiable).** Before generating the real
   vault, build a **throwaway vault with a ~5-second `t`**, bind it to a temporary
   test admin account, run the full grind → recover → actually log in cycle, and only
   proceed if it succeeds. Delete the test account/vault. **The installer must refuse
   to continue if this fails.** (This exact technique was used and validated in the
   real deployment; it is the single most important safety mechanism — it proves the
   recover-and-login path works before the user stakes real admin on it.)

5. **Create the account split.** Generate the random admin password, create a **local**
   admin account, bind the password into the real vault, then demote the daily account
   to Standard. Enforce local-not-Microsoft for the admin account. Verify the new admin
   works (functionally) before demoting the daily account, so the user is never
   stranded mid-step. Provide a clearly labeled **temporary re-elevation** option for
   the rest of setup (the daily account is restored to admin during deployment and
   demoted again as the final pre-seal step) — and make that final demotion explicit.

6. **Save the vault off-machine.** Force the user to copy the vault to a second
   location (phone/USB) and confirm, with an explanation that losing it removes the
   override path (wipe-only thereafter).

7. **Place config + apply layers.** Generate spec/policy/hosts into the permanent
   install dir from a single source of truth (warden reads the same files that were
   applied — this consistency is required or the warden reports false drift). Apply
   WFP, Chrome/Edge policy, Firefox policy, hosts. Handle the known failure modes
   automatically (see §6): hosts ACL takeown/reset ordering; correct DoH=off for all
   browsers; resolver/adapter consistency.

8. **Smart App Control gate.** Detect Smart App Control / WDAC. If on, explain clearly
   (it blocks the unsigned services; disabling is a one-click, system-wide security
   reduction) and walk the user through the choice. Do not silently disable it; make it
   an informed decision with the tradeoff stated.

9. **Install services (observe mode).** Copy binaries to the permanent dir, register
   services with **stable binPaths in the install dir (never the repo)**, start in
   observe/dry-run. Verify both RUNNING and the log shows OBSERVE.

10. **Reboot-survival test (gate).** Prompt a reboot, then verify both services
    auto-start from cold boot in observe mode and the block holds. **Required before
    seal.**

11. **Adversarial self-test (assisted).** Walk the user through the bypass/false-
    positive checklist (other browsers incl. DoH-capable ones, VPN, direct-IP, DNS
    change attempts; and normal sites/apps/dev-tools work). Collect findings; help
    triage allowlist additions before sealing.

12. **BitLocker (recommended, with honest opt-out).** Offer to enable BitLocker; force
    the recovery key to be saved **offline and NOT time-locked**, with confirmation.
    If the user opts out, show the explicit consequence (the ~15-minute offline-USB
    bypass remains open).

13. **THE SEAL (final, explicit one-way door).** Demote the daily account to Standard
    (remove the temporary re-elevation), flip the warden to enforce, write `SEALED`.
    Require a final typed confirmation that names the consequences (admin now costs the
    full cooling-off grind; only a wipe is faster). Refuse to seal unless steps 4, 10,
    and the vault-off-machine confirmation all passed.

### Installer non-negotiables
- Append-only progress ledger; resumable after reboot or lost admin.
- Never proceeds past a failed verification gate.
- Every irreversible action requires explicit typed confirmation naming the consequence.
- Ships an `Uninstall`/recovery doc and, pre-seal, working undo scripts per step.
- All runtime paths under the permanent install dir; no repo dependency post-install.

---

## 6. War stories → TROUBLESHOOTING.md (symptom → cause → fix)

Document each of these. They are the highest-value content for real deployers and the
exact failure modes the installer must handle.

1. **WFP applier exits 31, silently.** Cause: custom sentinel hiding discarded
   per-filter errors; structurally, no transaction, no provider, and
   `FWPM_FILTER_FLAG_BOOTTIME` set on persistent filters (contradictory, rejected).
   Fix: drop BOOTTIME, add a provider object, wrap provider+sublayer+filters in one
   `FwpmTransaction`, and surface real `FWP_E_*` codes instead of swallowing them.
2. **"invalid sublayer GUID."** Cause: GUID parser passed braced `{...}` strings to
   `UuidFromStringW`, which wants them bare. Fix: strip surrounding braces.
3. **Compile: Winsock 1/2 redefinition errors.** Cause: `windows.h` included before
   `winsock2.h`. Fix: `WIN32_LEAN_AND_MEAN`, include `winsock2.h`/`ws2tcpip.h` before
   `windows.h`, link `ws2_32`.
4. **Compile: stray syntax errors after a comment.** Cause: a `//` comment ending in
   `\` (line continuation) swallowing the next line. Fix: reword the comment.
5. **Rebuild produced no binary / linker LNK1181.** Cause: a space in `/Fo scratch\`
   made the compiler treat the path as an input file; the failed link had already
   cleared the old output. Fix: `/Foscratch\` (no space); always verify the rebuilt
   binary's size+timestamp changed.
6. **Guardian "service won't start," both services die on respawn test.** Cause:
   `guardian.cpp` was a bare console loop with no service plumbing, so the SCM killed
   it for never reporting RUNNING. Fix: implement `ServiceMain` /
   `StartServiceCtrlDispatcherW` / `SetServiceStatus` / stop-event like the warden.
7. **First real-machine apply killed ALL DNS (total lockout).** Cause: approved-
   resolver list still held the VM placeholder IP while the real network used a
   different one, so the filter blocked the actual resolver. Fix: pin a **fixed public
   resolver** and point the adapter at it (don't approve the per-network router). This
   led to the better architecture: use a **filtering** resolver (Cloudflare Families)
   so the category is blocked at the resolver and the WFP lock pins you to it.
8. **"It blocks with one DNS setting — was the rest pointless?"** Document the answer:
   the resolver setting is trivially reversible; the WFP lock + account split +
   time-lock are what make it non-reversible. The lock is the value, not the resolver.
9. **PowerShell scripts use wrong paths.** Cause: `$RepoRoot = $PSScriptRoot\..\..`
   resolves empty under `-File` or wrong when copied to ProgramData. Fix: explicit
   path params defaulting to the permanent install dir.
10. **Hosts file "Access is denied" on lockdown.** Cause: a prior partial run already
    locked the file. Fix order: `takeown` → `icacls /reset` → clear read-only →
    edit → re-lock.
11. **Service binPath points at the repo (`D:\...`).** Risk: warden breaks if the repo
    moves. Fix: copy binaries to the permanent install dir and register binPaths there;
    same for every file the warden reads at runtime.
12. **Service start fails 4551 "Application Control policy has blocked this file."**
    Cause: Windows 11 **Smart App Control** blocks unsigned binaries registering as
    services; AV exclusions can't override it. Fix/decision: sign the binaries (hard,
    needs a real cert) or disable Smart App Control (one-click, system-wide security
    reduction). Document prominently — most users will hit this.
13. **Chrome `DNS_PROBE_FINISHED_NO_INTERNET` while other browsers work.** Cause:
    policy set `DnsOverHttpsMode=secure` (DoH-only) + built-in DNS client off, leaving
    Chrome with no resolver. Fix: `DnsOverHttpsMode=off` so it uses the OS resolver
    (which also strengthens the block). Found via adversarial testing.

Frame the section's lesson: each fix surfaced the *next honest error* instead of a
swallowed mystery — that's the sign of good error handling, and it's why VM/observe
testing before sealing is non-negotiable.

---

## 7. Deployment order (for DEPLOYMENT.md) and the reversible/irreversible map

Order: build/verify binaries → finalize blocklist → time-lock vault → create local
admin + demote daily to Standard → place config/spec in install dir → apply WFP →
apply browser policies (Chrome/Edge/Firefox) → apply hosts → handle Smart App Control
→ install warden+guardian (observe) → reboot-survival test → adversarial test →
BitLocker → seal.

Reversible: everything through service install / observe mode (undo scripts per step).
Irreversible / high-regret: **the seal** (undo = 48h grind or wipe); **lost BitLocker
key** (data loss — hence offline, non-time-locked key); **lost vault** (no override but
wipe); a **time-locked UEFI password** (can brick laptops — Valyrian deliberately does
NOT do this; document as a known anti-pattern).

Always-present floor escapes (state honestly): a full disk wipe; without BitLocker, an
offline-USB edit. Valyrian never claims to remove these — it makes them the slowest,
most deliberate path.

---

## 8. Tone & safety for all docs
- Lead with the *why* and the threat model; be honest about limits everywhere.
- Repeat the "cooling-off device, not a cage / support, not a cure" framing.
- Make the dual-use and brick-risk warnings impossible to miss.
- Protect the 1% who'll misconfigure (mandatory tested-recovery, forced offline key,
  loud confirmations) without burying the 99% in friction.

---

## 9. Process rules for you, the agent
- Preserve existing tested code; relocate and wire, don't rewrite logic.
- Keep all offline tests green; add tests for the installer's pure logic (step machine,
  ledger, gate conditions) — not for steps that require a live machine.
- Work in small units with a progress ledger so you survive context cutoffs.
- Do not run anything that modifies a real machine; produce scripts the user runs.
- Where a decision is genuinely the maintainer's to make (license, default delay,
  resolver choice), surface it as a clearly-marked choice rather than silently picking.


Addendum: Beyond documenting what IMPLEMENTATION.md specifies, you have firsthand context I don't fully have — you wrote and debugged this code and you have the entire codebase in front of you. So:

1. Add anything you judge important that the brief misses. You saw the actual implementations, the real failure traces, the exact code structure. If there are gotchas, edge cases, fragile spots, or non-obvious design decisions in the code that a future deployer or contributor needs to know, document them — even if they're not in my list. Your direct observations are valuable; include them.

2. Audit the brief against the real codebase. Where IMPLEMENTATION.md describes something at a level that doesn't quite match the actual code (function names, file layout, config keys, behaviors), correct it to match reality rather than the summary. Flag any place where the summary and the code genuinely diverge.

3. Surface risks I may have understated. If you see something in the code that's more fragile, more dangerous, or more important than the brief implies — a layer that's weaker than it looks, an error path that's still swallowed somewhere, a place the warden could silently fail — call it out explicitly in TROUBLESHOOTING.md or SAFETY.md.

4. For the installer, propose the parts of the manual flow that are hardest to automate safely based on what you actually saw break, and flag any step where automating it could be dangerous (and should stay a deliberate human action).

Treat your own engineering judgment as a first-class input here, not just a transcription of this brief.