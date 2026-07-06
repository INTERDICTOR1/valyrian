# Architecture

Valyrian is **layered defense-in-depth** on Windows. Each layer blocks a different
bypass path; reverting any layer requires administrator rights, and admin is behind
the time-lock after seal.

## Threat model

The adversary is **your own future impulsive self** — someone with physical access
who will eventually run as a Standard user. Valyrian does not defend against a
determined attacker with unlimited time and a live admin session *before* seal, or
against a full disk wipe. It makes **non-destructive** bypass slow (default ~48h
cooling-off via sequential squarings).

## Layer stack

### 1. DNS — primary enforcement

**Filtering resolver (default):** Cloudflare Families (`1.1.1.3` / `1.0.0.3`) applies
resolver-side filtering for many categories. Optional — see [docs/RESOLVER.md](RESOLVER.md)
for generic resolver alternatives.

**WFP lock:** `binder_wfp.exe` inserts user-mode Windows Filtering Platform filters:

- Permit DNS (UDP/TCP 53) only to approved resolver IPs
- Block port 53 to everything else
- Block DoT (TCP 853)
- Block known DoH provider IPs on 443 (with W07 Families DoH permit + browser blocks)
- Optional per-app blocks

Filters use **fixed GUIDs**, **PERSISTENT** flags, a **provider object**, and a single
**FwpmTransaction**. **No kernel driver.**

**Config:** `config/approved_resolvers.txt`, generated spec at `C:\ProgramData\binder\wfp_spec.txt`.

### 2. Browser policy — secondary

Registry policy for **Chrome, Edge, and Firefox separately**:

| Policy | Chrome/Edge | Firefox |
|--------|-------------|---------|
| DoH | `DnsOverHttpsMode=off` | `DNSOverHTTPS Enabled=false Locked=true` |
| DNS client | `BuiltInDnsClientEnabled=0` | (uses OS resolver when DoH off) |
| Private mode | Incognito/InPrivate disabled | `DisablePrivateBrowsing=true` |
| URL list | `URLBlocklist` numbered entries | `WebsiteFilter` |

**Generators:** `src/gen/policy_gen.py`, `firefox_policy_gen.py`. **Apply:** `scripts/apply_policy.ps1`.

### 3. Hosts — tertiary / redundant

Locked merge of `hosts.binder` — **enforced subset only** from `blocklist_enforced.txt`.
Keep the enforced list modest for performance.

**Generator:** `src/gen/hosts_gen.py`. **Apply:** `scripts/apply_hosts.ps1`.

### 4. Account split — keystone

- Daily use: **Standard** account
- Override holder: local **`binderadmin`** — **must be local, not Microsoft account**
- Admin password: random, never shown, only in time-lock vault

Final demotion of the daily account happens at **seal**.

### 5. Time-lock

`src/timelock/timelock.py` — RSW sequential-squaring puzzle.

- **Setup:** encrypt secrets → destroy plaintext factors
- **Override:** `t` sequential squarings (~24–72h wall clock, CPU-specific)

Calibrate on the **exact machine** that will run override. Lost vault = wipe-only path.

### 6. Warden + Guardian

Two **LocalSystem** services, mutual respawn:

- **Warden** — heal drift (policy, hosts, WFP spec, W07 DNS/DoH, Firefox DoH)
- **Guardian** — restart warden if stopped

Pre-seal: **observe** mode (log only). Post-seal: **enforce**.

### 7. Seal

One-way transition: `mode=enforce`, SEALED marker, daily demoted, ledger `seal/verified`.
Installer exits terminal state; no further guided steps.

## Cross-layer invariant

Every layer reads the same config snapshot under `config/` (or `C:\ProgramData\binder\config\`
after install). Generators are deterministic; warden heal re-applies on drift.

## Further reading

- [BLOCKLIST.md](BLOCKLIST.md) — example lists + optional remote pin
- [RESOLVER.md](RESOLVER.md) — default resolver choice and W07 DoH
- [units/W07-dns-portability.md](units/W07-dns-portability.md) — hotspot / DoH engineering
