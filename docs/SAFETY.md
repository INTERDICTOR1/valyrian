# Safety

Read this before installing Valyrian on any machine you care about.

## What Valyrian is — and is not

Valyrian is a **cooling-off device, not an inescapable cage.** It is **support for
the hard work, not a replacement for it.** A blocker buys time and friction against
impulse; it does not resolve compulsion by itself.

**You cannot make this truly irreversible for a sole machine owner.** Administrator
access is ultimate authority; a full disk wipe always works. Valyrian creates **cost
asymmetry**: the non-destructive override path takes hours (default ~48), long enough
that many impulses pass.

## Dual-use warning

The same software that helps **you** block sites on **your** machine could be misused to:

- Lock down **another person's** computer without meaningful consent
- Strand someone non-technical who misconfigures recovery

Valyrian includes loud warnings, mandatory tested-recovery, and pre-seal undo scripts.
**Do not install this on someone else's device without their fully informed consent.**

## What can brick or strand you

| Risk | Consequence | Mitigation |
|------|-------------|------------|
| **Lost time-lock vault** | No override except disk wipe | Copy vault off-machine; confirm in installer |
| **Lost BitLocker key** | Permanent data loss | Store recovery key offline; **never** time-lock it |
| **Seal without recovery test** | Admin password unrecoverable if vault wrong | Mandatory `recovery_test.py` gate |
| **Microsoft account as admin** | Online password reset bypasses lock | **Local account only** for `binderadmin` |
| **Time-locked UEFI password** | Laptop brick risk | Valyrian **does not** do this (known anti-pattern) |

## VPN full-tunnel — explicit bypass (read this)

**Valyrian does not promise VPN-proof blocking.**

If you run a **full-tunnel VPN** (all traffic, including DNS, routed through the
tunnel) and that VPN uses **its own DNS resolver** that is **not** a filtering
resolver (Cloudflare Families, etc.), **DNS blocking is bypassed** for traffic
inside the tunnel. Browser policy, hosts, and URLBlocklist may still apply to
managed browsers, but the DNS layer you installed Valyrian for **does not apply**
to tunneled DNS.

This is the same class of escape as booting from a USB stick or wiping the disk:
a deliberate, non-trivial path a determined user can take. Valyrian is honest
about it rather than implying completeness.

**What still holds without a VPN:** Families DoH on `:443`, plaintext DNS lock,
browser DoH off, hosts, AppLocker, account split, time-lock — on **normal
clearnet** paths (home wifi, phone hotspot, café after portal login).

**What we do not claim:** Blocking while a full-tunnel commercial VPN with custom
DNS is active. Optional hardening (blocking VPN client executables via AppLocker) is
a separate install-time choice, not a guarantee.

If VPN bypass is unacceptable for your threat model, do not rely on DNS-layer
blocking alone — and do not install a full-tunnel VPN alongside Valyrian expecting
both to hold simultaneously.

## Captive-portal bootstrap — brief filtering gap

On some networks (airport/hotel login pages), Valyrian may open a **short, automatic**
window where plaintext DNS to the **local portal resolver only** is permitted so
Windows can complete authentication. During that window, DNS is **not filtered**.
The warden closes this window **immediately** when full internet access is
confirmed (typically seconds), with a **5-minute hard cap** as fallback only.

This is not a user-controlled “off switch.” It is rate-limited, logged, and cannot
be triggered on demand by connecting to a normal phone hotspot (which usually skips
captive-portal state). See `docs/units/W07-dns-portability.md` for the full
threat analysis.

## Reversible vs irreversible

**Reversible (pre-seal):** WFP, browser policy, hosts, services — `scripts/undo/*.ps1`.

**Irreversible / high-regret:**

- **The seal** — undo = cooling-off grind or wipe
- **Lost vault** — wipe only
- **Lost BitLocker key** — data loss

**Always-present floor escapes (stated honestly):**

- Full disk wipe / reinstall
- Without BitLocker: boot USB, edit offline NTFS (~15 minutes)
- **Full-tunnel VPN with non-filtering DNS** (see above)

Valyrian never claims to remove these. It makes them the slowest, most deliberate paths.

## Smart App Control tradeoff

Unsigned service binaries may require disabling Smart App Control — a **system-wide**
reduction in app blocking. The installer explains this; it does not disable SAC silently.
Signing binaries avoids this but requires a real code-signing certificate.

## BitLocker tradeoff

**Recommended.** Without it, offline USB bypass remains quick. **Recovery key must live
offline (phone/USB) and must NOT be placed only inside the time-lock vault** — a TPM/firmware
glitch could otherwise brick access to encrypted data with no recovery.

## Mandatory tested-recovery

Before the real vault binds your admin password, run:

```powershell
python installer/recovery_test.py --repo-root C:\Tools\Valyrian
```

This proves grind → decrypt → account cycle works. **Do not skip.**

## Who should not use Valyrian

- Anyone who cannot complete the recovery test
- Shared/family machines without unanimous consent
- Work machines you do not own
- Anyone treating this as a substitute for professional support

## Getting out after seal

1. **Intended path:** Wait for time-lock grind → recover admin password → demote/reconfigure manually
2. **Destructive path:** Disk wipe / reinstall (data loss)

There is no "forgot password" email. That is by design.

## Reporting misuse

If you fork or deploy Valyrian, keep this document prominent. Consider refusing support
for deployments that skip safety gates.
