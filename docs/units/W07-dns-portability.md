# W07 — DNS portability (Families DoH + captive bootstrap)

**Manifest id:** `W07`  
**Depends on:** `W02`, `W06`  
**Phase:** A  
**Target:** windows  

**Problem:** WFP pins plaintext DNS to Cloudflare Families (`1.1.1.3` / `1.0.0.3`).
Many networks (phone hotspots, some cafés) block or intercept outbound `:53` to public
resolvers → total DNS failure while blocking still holds.

**Solution:** Families **DoH on `:443`** as primary transport; plaintext `:53` kept as
fast path; browser **app_id** blocks on `:443` to Cloudflare anycast so OS DoH is not
a browser bypass; **warden-managed captive bootstrap** with minimal, abuse-resistant
window.

---

## Deliverables

| Artifact | Role |
|----------|------|
| `config/doh_permitted.txt` | Install-resolved IPs for `family.cloudflare-dns.com` (DoH backend) |
| `config/doh_browser_block_apps.txt` | Chrome/Edge/Firefox paths for app-scoped WFP blocks |
| `src/gen/wfp_spec.py` | Extended filter generation (W02 spec v2) |
| `src/gen/binderconfig.py` | Loaders for new config files |
| `src/gen/test_wfp_spec.py` | Offline gates for new filters |
| `scripts/configure_dns.ps1` | OS DNS + DoH registry (idempotent) |
| `scripts/undo/W07.ps1` | Revert DNS/DoH policy (pre-seal rollback) |
| `src/warden/captive_logic.py` | Pure bootstrap state machine (testable) |
| `src/warden/test_captive_logic.py` | Offline gate |
| `src/warden/warden.cpp` + heal hook | Poll connectivity; add/remove bootstrap filters |
| `config/warden.json` | New keys: `captive_bootstrap_path`, poll intervals |
| `docs/SAFETY.md` | Loud VPN full-tunnel limitation |
| `accept/test_acceptance.py` | Vectors: hotspot, captive sim, browser DoH still blocked |

**Human gate (post-build):** Live VM — hotspot `:53` dead, DoH works; captive portal
login completes; bootstrap filters absent after `InternetAccess`.

---

## WFP spec diff (W02 → W07)

### Weight ladder (unchanged base + new tier)

```
W_BLOCK_BROWSER  = 0xF300   # browser app_id blocks on DoH IPs :443
W_PERMIT         = 0xF000   # Families :53 + Families DoH :443 permit
W_BLOCK          = 0x1000   # global :53/:853/:443 blocks
```

Higher weight wins. Browser blocks outrank the Families `:443` permit.

### Config inputs

**`config/doh_permitted.txt`** (new)

```
# IPs for family.cloudflare-dns.com — resolved at install/heal, not hostnames.
# Generator: scripts/configure_dns.ps1 -WritePermittedIps
1.1.1.1
1.0.0.1
2606:4700:4700::1111
2606:4700:4700::1001
```

(Exact set is whatever `Resolve-DnsName family.cloudflare-dns.com` returns at apply
time; file is regenerated when anycast drift detected.)

**`config/doh_endpoints.txt`** (unchanged purpose)

- All public DoH/DoT IPs/hostnames to block **except** entries duplicated in
  `doh_permitted.txt` (generator subtracts permitted set from block list on `:443`).

**`config/doh_browser_block_apps.txt`** (new)

```
%ProgramFiles%\Google\Chrome\Application\chrome.exe
%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe
%ProgramFiles%\Mozilla Firefox\firefox.exe
```

### Filter rows added (deterministic GUIDs via uuid5 name)

**Keep (unchanged):**

1. `permit dns udp|tcp {approved_resolver}` — `:53` → `1.1.1.3`, `1.0.0.3`, IPv6 Families
2. `block dns udp|tcp all` — `:53` else
3. `block dot tcp 853`
4. `block doh ip {ip}` — `:443` → each `doh_endpoints` IP **not** in `doh_permitted`
5. `block app {app}` — `blocked_apps_wfp.txt`

**Add:**

6. **`permit doh families tcp {ip}`** — for each `doh_permitted` IP, TCP `:443`,
   weight `W_PERMIT`. Lets OS DNS Client (DoH) reach Families backend.

7. **`block browser doh tcp {ip} {browser}`** — for each `(doh_permitted ∪ doh_block)`
   IP × each browser in `doh_browser_block_apps.txt`, TCP `:443`, weight
   `W_BLOCK_BROWSER`, condition `app_id`. Stops Chrome/Edge/Firefox from using
   `:443` to any known DoH anycast even when Families permit exists.

### Example diff (conceptual)

```diff
  filters:
    # ... existing :53 permits/blocks, :853 block ...
+
+   # --- W07: Families DoH on :443 (OS path) ---
+   - name: permit doh families tcp 1.1.1.1
+     action: permit
+     weight: 0xF000
+     conditions: { protocol: tcp, remote_port: 443, remote_ip: 1.1.1.1 }
+
+   - name: block browser doh tcp 1.1.1.1 chrome.exe
+     action: block
+     weight: 0xF300
+     conditions: { protocol: tcp, remote_port: 443, remote_ip: 1.1.1.1,
+                    app_id: "%ProgramFiles%\\Google\\Chrome\\Application\\chrome.exe" }
+   # ... repeat browser block for edge, firefox; repeat permit/browser for each doh IP ...
+
    - name: block doh ip 8.8.8.8
      action: block
      # 1.1.1.1 REMOVED from global doh block list (now permitted + browser-scoped)
```

### Bootstrap filters (dynamic, not in static spec file)

Separate **fixed GUIDs** managed only by warden during captive bootstrap:

```
permit captive dns udp|tcp {dhcp_dns}   # weight 0xF400 (above normal permits)
```

- `{dhcp_dns}` = at most 2 addresses from active interface DHCP, **scoped** (see
  captive_logic below).
- Added via `binder_wfp.exe apply-bootstrap` or direct `FwpmFilterAdd0` in warden
  (TBD in implementation; prefer small C++ helper reusing W02 engine session).
- **Never** written to `wfp_spec.txt` on disk (prevents heal from persisting them).

---

## `configure_dns.ps1` contract

**Path:** `scripts/configure_dns.ps1`  
**Undo:** `scripts/undo/W07.ps1`  
**Invoked by:** installer (pre-seal), warden heal (enforce mode), manual admin pre-seal.

### Parameters

| Param | Required | Default | Description |
|-------|----------|---------|-------------|
| `-InstallDir` | no | `C:\ProgramData\binder` | ProgramData binder root |
| `-ConfigDir` | no | `{RepoRoot}\config` | Source config |
| `-WritePermittedIps` | no | `$false` | Resolve Families DoH IPs → `doh_permitted.txt` |
| `-RepoRoot` | no | parent of `scripts/` | Repo root for config copy |
| `-WhatIf` | no | `$false` | Print actions only |

### Preconditions

- Elevated (Admin). Exits `1` with message if not.
- Windows 10 20H1+ or Windows 11 (DoH client cmdlets). Exits `2` if
  `Get-Command Add-DnsClientDohServerAddress` missing.

### Actions (idempotent, set-to-target)

1. **Resolve Families DoH backend** (when `-WritePermittedIps` or file missing/stale):
   ```powershell
   Resolve-DnsName family.cloudflare-dns.com -DnsOnly -Type A,AAAA
   ```
   Write sorted unique IPs to `{InstallDir}\config\doh_permitted.txt` and
   `{RepoRoot}\config\doh_permitted.txt` if writable.

2. **Per active up interface** (`Get-NetAdapter | Where Status -eq Up`):
   ```powershell
   Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses @(
     '1.1.1.3','1.0.0.3','2606:4700:4700::1113','2606:4700:4700::1003'
   )
   Add-DnsClientDohServerAddress -ServerAddress '1.1.1.3' `
     -DohTemplate 'https://family.cloudflare-dns.com/dns-query' `
     -AllowFallbackToUdp $false
   # repeat for 1.0.0.3 and IPv6 server entries
   ```

3. **Regenerate WFP spec** if permitted IPs changed:
   ```powershell
   python "$RepoRoot\tools\..." # or release python
   python src/gen/wfp_spec.py "$InstallDir\wfp_spec.json"
   copy flat spec -> wfp_spec.txt
   ```

4. **Log** structured lines to stdout; warden captures in heal log.

### Postconditions (verification)

- `Get-DnsClientServerAddress -InterfaceIndex $idx` includes Families IPs.
- `Get-DnsClientDohServerAddress -ServerAddress 1.1.1.3` shows Families template,
  `AllowFallbackToUdp -eq $false`.
- `doh_permitted.txt` non-empty, all lines parse as IP addresses.
- Optional: `nslookup -type=A example.com 1.1.1.3` (may fail on :53-blocked net —
  that's OK if DoH path verified separately).

### Undo (`undo/W07.ps1`)

- Remove `Add-DnsClientDohServerAddress` entries for Families servers.
- Reset interface DNS to DHCP (`Set-DnsClientServerAddress -ResetServerAddresses`).
- Does **not** remove WFP filters (that's `undo/W02.ps1`).

### Failure modes

| Exit | Meaning |
|------|---------|
| 0 | Success |
| 1 | Not elevated |
| 2 | DoH cmdlets unavailable |
| 3 | DNS resolve of family.cloudflare-dns.com failed (no permitted IPs) |
| 4 | No active network interface |

---

## Captive bootstrap — `captive_logic.py` design

**Threat during bootstrap:** `:53` to the **local/DHCP resolver** is permitted.
That resolver typically has **no category filtering** → DNS blocking is **down** for the
bootstrap window. Minimize duration and abuse surface.

### State machine

```
                    ┌─────────────────┐
                    │  NORMAL         │
                    │  (DoH/Families) │
                    └────────┬────────┘
                             │
         ConstrainedInternetAccess ×2 consecutive polls (6s apart)
         AND NOT rate_limited
         AND NOT doh_recently_ok
         AND scoped_dns non-empty
                             ▼
                    ┌─────────────────┐
                    │  BOOTSTRAP      │◄── poll every 3s
                    │  :53 → scoped   │
                    └────────┬────────┘
                             │
         InternetAccess ×1 poll  OR  hard_cap (5 min)
                             ▼
                    ┌─────────────────┐
                    │  TEARDOWN       │  remove bootstrap filters immediately
                    └─────────────────┘
```

### Entry conditions (ALL required)

| # | Condition | Rationale |
|---|-----------|-----------|
| E1 | `connectivity == ConstrainedInternetAccess` (WinRT `NetworkConnectivityLevel`) **twice**, ≥6s apart | Ignore flapping; **not** `LocalAccess` alone (offline LAN ≠ captive) |
| E2 | `NOT internet_access_recently` | Don't re-enter if already online |
| E3 | `bootstrap_count_24h < 6` AND `minutes_since_last_bootstrap ≥ 10` | Rate limit impulse re-triggers |
| E4 | `scoped_dns_servers()` non-empty | Need concrete permit targets |
| E5 | `NOT doh_probe_ok_within(60s)` | If Families DoH already resolves, **skip bootstrap** — portal may be HTTP-only redirect |

**Explicit non-triggers:**

- `LocalAccess` only (connected to LAN/hotspot with no internet yet but not flagged captive)
- `InternetAccess` (already authenticated)
- User disconnects/reconnects rapidly (debounce + rate limit)

### Scoped DNS (`scoped_dns_servers`)

From `Get-DnsClientServerAddress` on the **single active default-route interface**:

- **Allow:** RFC1918, link-local (`169.254.0.0/16`), CGNAT `100.64.0.0/10`
- **Deny:** any public IP (8.8.8.8, 1.1.1.1, Families IPs, etc.) even if DHCP offers it
- Max 2 servers

Prevents bootstrap from opening `:53` to a public resolver the user chose.

### Exit conditions (first match wins — poll every **3s** during bootstrap)

| Priority | Condition | Action |
|----------|-----------|--------|
| X1 | `connectivity == InternetAccess` on **one** poll | **Immediate teardown** (primary path) |
| X2 | `elapsed_bootstrap ≥ 300s` (5 min) | Teardown (fallback cap; log `[captive-bootstrap] cap`) |
| X3 | `connectivity` no longer captive AND not `InternetAccess` for 60s | Teardown (user disconnected) |

**No 30-minute cap.** Hard cap is **5 minutes** only as stuck-portal fallback.

### Anti–self-trigger analysis (threat model: user's own impulse)

| Attack | Mitigation |
|--------|-----------|
| Connect phone hotspot for unfiltered `:53` | Personal hotspots usually report `InternetAccess` immediately → **no bootstrap**. `:53` to carrier still blocked by WFP; only DoH/Families path works. |
| Reconnect loop to farm bootstrap windows | **6 windows / 24h**, **10 min** cooldown; each window logged with start/end/duration |
| Stay on café captive all day | Bootstrap only ~seconds until portal login; after `InternetAccess`, DoH enforced. Extended café browsing uses filtered DoH, not bootstrap. |
| Fake captive via offline AP | Without `ConstrainedInternetAccess`, **no entry**. `LocalAccess` insufficient. |
| Edit DHCP to inject 8.8.8.8 | Scoped permit **rejects public IPs**; bootstrap won't permit them. |
| Kill warden during bootstrap | Service mutual-respawn; bootstrap filters use fixed GUIDs heal removes on next tick. Standard user can't stop SYSTEM services. |
| Use browser during bootstrap | Browser policy + hosts + URLBlocklist **still active**; only DNS path is unfiltered. Sites may resolve but HTTP layer blocks remain (weaker window — accepted cost of portal login). |

**Honest residual:** During bootstrap, a **non-browser app** using plaintext DNS to the
local resolver could resolve blocked domains for **seconds**. Browser layers still
apply. Window target: **median &lt;30s**, p99 &lt;5 min (cap).

### Logging (loud)

Every bootstrap:

```
[captive-bootstrap] START reason=ConstrainedInternetAccess servers=192.168.43.1,0.0.0.0
[captive-bootstrap] END duration_sec=12 trigger=InternetAccess
[captive-bootstrap] DENIED rate_limit count_24h=6
[captive-bootstrap] SKIPPED doh_ok=true
```

Installer acceptance: user must acknowledge bootstrap is a **brief filtering gap** in
SAFETY.md (new subsection).

### Warden integration

**Normal heal tick (15s):** `captive_logic.decide()` → if NORMAL, run existing heal;
if BOOTSTRAP, run fast poll path (3s timer thread or shorten wait).

**C++ warden** calls Python captive_logic via embedded script OR ports logic to C++
(implementation choice: **Python in heal package** invoked from PowerShell helper
`scripts/captive_bootstrap.ps1` called by warden.exe — keeps testability).

**Config keys in `warden.json`:**

```json
{
  "captive_bootstrap_enabled": true,
  "captive_poll_seconds": 3,
  "captive_hard_cap_seconds": 300,
  "captive_rate_limit_per_24h": 6,
  "captive_cooldown_minutes": 10
}
```

---

## Offline verification gates

```text
python src/gen/test_wfp_spec.py
  → Families :443 permit present
  → browser :443 blocks outrank permit for same IP
  → 1.1.1.1 not in global block-only list without browser blocks

python src/warden/test_captive_logic.py
  → entry requires ConstrainedInternetAccess ×2
  → InternetAccess on one poll → teardown
  → rate limit blocks 7th window
  → scoped_dns rejects 8.8.8.8
  → doh_ok skips entry

python accept/test_acceptance.py
  → ACC_W-hotspot-doh (pending-live)
  → ACC_W-captive-bootstrap (pending-live)
```

---

## Rollback

Pre-seal: `undo/W07.ps1` (DNS/DoH) + `undo/W02.ps1` (WFP). Bootstrap filters
removed by warden on teardown or `undo/W02.ps1` sublayer delete.

---

## Explicit non-goals (W07)

- VPN full-tunnel with non-filtering DNS (documented in SAFETY.md, not fixed)
- SNI-based DoH allowlist (no kernel driver)
- Per-network user profiles
