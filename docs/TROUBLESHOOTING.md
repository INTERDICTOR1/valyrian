# Troubleshooting

Symptom → cause → fix, from real deployment. Each fix surfaced the *next honest error*
instead of a swallowed mystery — that is why observe-mode testing before seal is
non-negotiable.

---

## 1. WFP applier exits 31, silently

**Symptom:** `binder_wfp.exe apply` returns 31 with little detail.

**Cause:** Custom sentinel hid per-filter errors; structurally: no transaction, no
provider, and `FWPM_FILTER_FLAG_BOOTTIME` on persistent filters (contradictory — rejected).

**Fix:** Drop `BOOTTIME` on persistent filters; add a WFP provider object; wrap
provider + sublayer + filters in one `FwpmTransaction`; surface real `FWP_E_*` codes.
See `src/wfp/wfp_filters.cpp`.

---

## 2. "Invalid sublayer GUID"

**Cause:** GUID parser passed braced `{...}` strings to `UuidFromStringW` (wants bare hex).

**Fix:** Strip surrounding braces in `ToGuid()`.

---

## 3. Compile: Winsock 1/2 redefinition

**Cause:** `windows.h` before `winsock2.h`.

**Fix:** `WIN32_LEAN_AND_MEAN`, include `winsock2.h` / `ws2tcpip.h` before `windows.h`, link `ws2_32`.

---

## 4. Compile: stray syntax after a comment

**Cause:** `//` comment ending in `\` (line continuation) swallowed the next line.

**Fix:** Reword the comment; no trailing backslash.

---

## 5. Rebuild produced no binary / linker LNK1181

**Cause:** Space in `/Fo scratch\` made `scratch\` an input file; failed link removed old output.

**Fix:** `/Foscratch\` (no space). Always verify rebuilt binary size + timestamp changed.

---

## 6. Guardian "service won't start"; respawn test kills both

**Cause:** `guardian.cpp` was a bare console loop — no `ServiceMain`, SCM killed it in `START_PENDING`.

**Fix:** Full SCM plumbing like warden (`StartServiceCtrlDispatcherW`, `SetServiceStatus`, stop event).

---

## 7. First apply killed ALL DNS (total lockout)

**Cause:** `approved_resolvers.txt` had VM placeholder IP; real network used different resolver → WFP blocked actual DNS.

**Fix:** Pin **fixed public filtering resolver** (Cloudflare Families `1.1.1.3` / `1.0.0.3`); set adapter DNS to match. Do not approve per-network router IP.

**Lesson:** Resolver setting alone is trivially reversible; WFP lock + account split + time-lock are the value.

---

## 8. "It blocks with one DNS setting — was the rest pointless?"

**Answer:** The adapter DNS setting is the weakest layer. WFP lock, browser DoH off, hosts, account split, time-lock, and warden heal are what make bypass *non-trivial*. Document this when explaining architecture to skeptics.

---

## 9. PowerShell scripts use wrong paths / "compile first" false error

**Cause:** `$RepoRoot = (Resolve-Path "$PSScriptRoot\..\..")` empty under `powershell -File`.

**Fix:** Explicit `-RepoRoot` and `-InstallDir`; defaults to `C:\ProgramData\binder`. Scripts live in `scripts/`; repo root is `$PSScriptRoot\..`.

---

## 10. Hosts file "Access is denied"

**Cause:** Prior partial run locked hosts; attrib fails before ACL reset.

**Fix order:** `takeown` → `icacls /reset` → clear read-only → edit → re-lock. See `scripts/apply_hosts.ps1`.

---

## 11. Service binPath points at repo (`D:\...`)

**Cause:** Old install scripts registered repo path.

**Fix:** Copy exes to `C:\ProgramData\binder\`; register binPath there. Same for all warden-read files (`warden.json` paths).

---

## 12. Service start fails 4551 — Smart App Control

**Cause:** Windows 11 Smart App Control blocks unsigned service registration.

**Fix:** Disable SAC (Settings → Privacy & Security → Windows Security → App & Browser Control) **or** sign binaries with a real cert. AV exclusions do not override SAC. Installer step 8 documents the tradeoff — do not disable silently.

---

## 13. Chrome `DNS_PROBE_FINISHED_NO_INTERNET`; other browsers work

**Cause:** `DnsOverHttpsMode=secure` (DoH-only) + `BuiltInDnsClientEnabled=0` → no resolver.

**Fix:** `DnsOverHttpsMode=off` in `policy_gen.py`; re-import policy. Firefox uses separate DoH-off policy.

---

## Additional fragility (from code audit)

### Warden false drift

If artifacts in `C:\ProgramData\binder\` differ from what generators would produce *now*,
warden logs drift in enforce mode and re-applies. **Generate and apply from the same
config snapshot at seal time** — do not apply from `scratch/` while warden reads ProgramData.

### Firefox DoH reset

Firefox updates can reset DoH. Warden heal re-imports `firefox_policy.reg` — this is the
most important post-seal heal. Watch `warden.log` for firefox_policy drift.

### Mutual respawn during reinstall

While reinstalling one service, the peer may respawn it. Run both undo scripts, or install
both back-to-back quickly.

### Time-lock hardware variance

Faster CPU → shorter grind. Calibrate on override machine with margin (`t_for_hours` uses 1.5× padding).

### AppLocker absent

`apply_policy.ps1` does not apply AppLocker — module missing on many editions. Do not assume exe blocking from W04.

### `$PSScriptRoot` in nested invokes

Calling `powershell -File` from installer passes `-RepoRoot` explicitly — never rely on `$PSScriptRoot` alone.

---

## 14. `nslookup` fails but the browser works (or vice versa)

**Symptom:** After WFP + Families DNS apply, `nslookup example.com` returns nothing
or times out; you fear “everything is blocked.” A browser may still resolve sites.

**Cause:** `nslookup` uses **plaintext DNS on `:53` only**. It does **not** use
Windows **DNS-over-HTTPS (DoH)**. On networks that block outbound `:53` to public
resolvers (phone hotspot, some cafés), plaintext lookup fails even when the OS is
correctly using Families DoH on `:443`.

**Verify the real path:**

```powershell
Resolve-DnsName example.com -Server 1.1.1.3
Get-DnsClientDohServerAddress -ServerAddress 1.1.1.3
```

Expect the Families template `https://family.cloudflare-dns.com/dns-query` and
`AllowFallbackToUdp = False`. Then test in a browser (with DoH off via policy).

**Do not** use `nslookup` alone to judge W07 hotspot/portability health.
See [docs/units/W07-dns-portability.md](units/W07-dns-portability.md).

---

## Getting help

1. `C:\ProgramData\binder\warden.log` — observe vs enforce, drift events
2. `sc.exe query binderwarden` / `binderguardian`
3. `netsh wfp show filters` — Binder filters present
4. Pre-seal: run undo scripts in reverse order
