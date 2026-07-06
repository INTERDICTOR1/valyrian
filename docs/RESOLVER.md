# DNS resolvers and W07 DoH

## Default: Cloudflare Families (`1.1.1.3` / `1.0.0.3`)

The guided installer and W07 stack default to **Cloudflare Families** resolvers with
**Families DoH** on `:443` (`family.cloudflare-dns.com`). This is a **filtering**
resolver — it blocks many categories at the DNS layer without a huge local list.

**Tradeoff:** Technical readers recognize Families as a category-filtering product.
If you want a **generic non-filtering** default instead, changing the resolver is
a **wide refactor** (not done in the open-source tree by default). See blast radius below.

## Installer modes

| Mode | DNS | Local list |
|------|-----|------------|
| `resolver_only` | Approved resolver + WFP lock | Minimal / none |
| `resolver_plus_list` | Same | `blocklist_enforced.txt` via hosts + browser |
| Custom | Edit `config/approved_resolvers.txt` | Your lists |

## Optional: generic resolver (manual)

To use Cloudflare `1.1.1.1` / Quad9 `9.9.9.9` instead of Families:

1. Edit `config/approved_resolvers.txt` (and IPv6 equivalents if used).
2. Edit `scripts/configure_dns.ps1` `$FamiliesServers` / `$FamiliesTemplate` OR
   point DoH at a generic template you trust.
3. Regenerate WFP spec: `python src/gen/wfp_spec.py C:\ProgramData\binder\wfp_spec.json --config-dir config`
4. Re-run `configure_dns.ps1` and WFP apply.

You lose resolver-side categorical filtering; rely on `blocklist_enforced.txt` and policy.

## Families resolver — blast radius (if changing default)

These files encode Families IPs, DoH template, or Families-specific wording:

| Area | Files |
|------|-------|
| Config | `config/approved_resolvers.txt`, `config/doh_permitted.txt`, `config/warden.json` |
| W07 script | `scripts/configure_dns.ps1`, `scripts/undo/W07.ps1`, `scripts/warden_w07_tick.py` |
| WFP / gen | `src/gen/wfp_spec.py`, `src/gen/binderconfig.py`, tests in `src/gen/test_wfp_spec.py` |
| Warden | `src/warden/warden_dns_heal.py`, `src/warden/captive_logic.py` |
| Installer | `installer/Install-Valyrian.ps1` (blocking source step), `installer/installer_logic.py` |
| Docs | `docs/ARCHITECTURE.md`, `docs/SAFETY.md`, `docs/DEPLOYMENT.md`, `docs/TROUBLESHOOTING.md`, `docs/units/W07-dns-portability.md` |
| Acceptance | `accept/acceptance.py` (W07 vectors) |
| Release | `release/config/doh_permitted.txt` |

**Not changed in this release** — enforcement still uses Families so existing W07
hotspot/DoH behavior remains tested. Document your resolver choice at install time.

## W07 DoH (why it exists)

Plaintext DNS on `:53` fails on many hotspots. W07 registers **DoH on `:443`** to
the approved resolver backend so the OS can resolve when `:53` is blocked. Browser
app-id WFP rules prevent browsers from using DoH as a bypass.

Verify with `Resolve-DnsName` — not `nslookup` alone ([TROUBLESHOOTING.md](TROUBLESHOOTING.md)).
