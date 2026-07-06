# Valyrian

**A precommitment device for compulsive browsing** — layered self-binding on Windows
so your future impulsive self cannot cheaply undo what present-you configured.

## The design problem

Sites engineered for engagement beat willpower. Ordinary blockers fail because
deleting an app or toggling a setting takes seconds. Valyrian asks a different
question: **how do you engineer a constraint your future self cannot talk itself
out of without paying a real cost?**

The answer is systems engineering + behavioral economics:

| Mechanism | Role |
|-----------|------|
| **Time-lock vault** | Admin password survives only as an encrypted puzzle; override ≈48h CPU grind (non-parallelizable) |
| **Layered DNS/WFP** | User-mode WFP pins DNS; optional hosts + browser policy backstop |
| **Account split** | Daily use is Standard; override holder is a separate local admin |
| **Warden + Guardian** | Mutually-respawning services heal policy drift until seal |
| **Guided installer** | Hash-chained ledger, mandatory recovery test, no silent irreversible steps |

> Valyrian is a **cooling-off device, not a cure.** Admin access and a disk wipe
> always remain possible. The intended override path is deliberately slow.

Full architecture: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)

## Who this is for

You install Valyrian on **your own hardware** to add friction against compulsive
browsing of distracting sites. It is not parental-control software and must not
be installed on someone else's machine without informed consent.

## Dual-use warning

Misuse can strand a non-technical user. **Do not install on another person's device.**
Read [docs/SAFETY.md](docs/SAFETY.md) before proceeding.

## Recovery (before you seal)

1. Run **`installer/recovery_test.py`** — proves grind → decrypt → login before the real vault.
2. Copy **`config/vault.json`** off-machine after account split.
3. After **seal**, override = time-lock grind or disk wipe only.

[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) · [docs/SAFETY.md](docs/SAFETY.md)

## Quickstart

**Requirements:** Windows 10/11, elevated PowerShell, artifacts in `release/`
(binaries, embedded Python, example blocklists — see [docs/BUILD.md](docs/BUILD.md)).

```powershell
cd C:\Tools\Valyrian

# Offline gates (no system changes)
release\python\python.exe tests\run_offline.py

# Guided installer (resumable; safety gates cannot be skipped)
powershell -ExecutionPolicy Bypass -File installer\Install-Valyrian.ps1 `
  -RepoRoot C:\Tools\Valyrian
```

**Blocklists:** the repo ships a small **example** list (social/news distractions).
Edit `config/blocklist_curated_example.txt` and `config/additions.txt`, then
`python tools/build_blocklist.py build`. See [docs/BLOCKLIST.md](docs/BLOCKLIST.md).

Handoff scripts print the **next installer step** when they finish successfully.

Stuck? [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md)

## Repository layout

| Path | Purpose |
|------|---------|
| `docs/` | Safety, deployment, architecture, blocklists, build |
| `src/` | WFP, warden/guardian, generators, time-lock |
| `scripts/` | Apply / install / undo PowerShell |
| `installer/` | Guided wizard + recovery test |
| `config/` | Example blocklists, resolvers, `warden.json` |
| `release/` | Shipped binaries, embedded Python, `SHA256SUMS.txt` |

Runtime reads **`C:\ProgramData\binder\`** after install — not your clone path.

## License

MIT — [LICENSE](LICENSE). [CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
