"""
timelock.py — Rivest-Shamir-Wagner time-lock puzzle for the self-binding blocker.

Keystone of the whole system. Holds the override secrets (Windows Administrator
password, optionally BitLocker recovery key / UEFI password / Android FRP
credential) encrypted under a key that can only be recovered by running an
inherently sequential, non-parallelizable computation calibrated to ~24-72h.

Primitive: y = 2^(2^t) mod N.
  - SETUP knows p,q (so phi(N)) and computes y INSTANTLY: e = 2^t mod phi(N); y = 2^e mod N.
    Then p,q,phi,y and all plaintext are destroyed.
  - OVERRIDE has only (N, t): the ONLY way to get y is t sequential squarings,
    each depending on the previous result. No parallel speedup exists.

Honest limits (see design doc):
  - A wipe/reinstall bypasses this entirely. The time-lock only governs the
    NON-destructive path. That is the design, not a flaw.
  - Faster single-thread hardware shrinks the wall-clock delay. Calibrate t
    against the EXACT machine you will run the override on, with margin.
  - Lost vault = no override path except a wipe. "Keep no plaintext" is the
    secure default and also the thing that can strand you. Chosen deliberately.

Dependencies: cryptography (AES-GCM + HKDF). The squaring loop itself is pure
stdlib so the override path stays maximally portable.
"""

from __future__ import annotations

import json
import os
import secrets
import time
from dataclasses import dataclass, asdict
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Miller-Rabin via sympy is avoided to keep deps minimal; we use a small
# deterministic-enough probable-prime generator from the os CSPRNG.

# Calibration: minimum measurable wall time and sample auto-grow bounds.
_CALIB_MIN_ELAPSED_S = 0.05
_CALIB_DEFAULT_SAMPLE = 2_000_000
_CALIB_MAX_SAMPLE = 256_000_000
_PROGRESS_MIN_ELAPSED_S = 1e-9


def _squarings_per_second(count: int, elapsed: float, *,
                          min_elapsed: float = _CALIB_MIN_ELAPSED_S) -> float:
    """Rate from a timed squaring run; never divides by zero."""
    return count / max(elapsed, min_elapsed)


def _run_squaring_benchmark(N: int, sample: int) -> float:
    """Run `sample` sequential squarings mod N; return elapsed seconds."""
    start = time.perf_counter()
    x = 2
    for _ in range(sample):
        x = (x * x) % N
    _ = x  # keep the loop observable
    return time.perf_counter() - start



def _is_probable_prime(n: int, rounds: int = 40) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = 2 + secrets.randbelow(n - 3)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _gen_prime(bits: int) -> int:
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if _is_probable_prime(candidate):
            return candidate


def gen_modulus(bits: int = 2048) -> tuple[int, int, int]:
    """Return (N, p, q) with N ~ `bits` bits. p,q are the trapdoor and MUST be
    destroyed after setup."""
    half = bits // 2
    p = _gen_prime(half)
    q = _gen_prime(half)
    while q == p:
        q = _gen_prime(half)
    return p * q, p, q


# ---------------------------------------------------------------------------
# Puzzle: fast (setup) vs slow (override) paths
# ---------------------------------------------------------------------------

def fast_answer(t: int, p: int, q: int) -> int:
    """Setup-only: compute y = 2^(2^t) mod N instantly using the trapdoor."""
    N = p * q
    phi = (p - 1) * (q - 1)
    e = pow(2, t, phi)          # reduce the huge exponent mod phi
    return pow(2, e, N)


def slow_answer(N: int, t: int, progress_every: int = 5_000_000,
                on_progress=None) -> int:
    """Override path: y = 2^(2^t) mod N by t sequential squarings. This is the
    multi-hour grind. Pure stdlib on purpose."""
    x = 2
    start = time.perf_counter()
    for i in range(t):
        x = (x * x) % N
        if on_progress and progress_every and (i + 1) % progress_every == 0:
            elapsed = time.perf_counter() - start
            rate = _squarings_per_second(
                i + 1, elapsed, min_elapsed=_PROGRESS_MIN_ELAPSED_S)
            remaining = (t - (i + 1)) / rate if rate else float("inf")
            on_progress(i + 1, t, remaining)
    return x


# ---------------------------------------------------------------------------
# Key derivation + AEAD vault
# ---------------------------------------------------------------------------

def _y_to_bytes(y: int, N: int) -> bytes:
    return y.to_bytes((N.bit_length() + 7) // 8, "big")


def derive_key(y: int, N: int, salt: bytes) -> bytes:
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt,
                info=b"binder-timelock-v1")
    return hkdf.derive(_y_to_bytes(y, N))


def _encrypt(key: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    nonce = os.urandom(12)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, b"binder-timelock-v1")


def _decrypt(key: bytes, nonce: bytes, ct: bytes) -> bytes:
    return AESGCM(key).decrypt(nonce, ct, b"binder-timelock-v1")


# ---------------------------------------------------------------------------
# Vault container
# ---------------------------------------------------------------------------

@dataclass
class Vault:
    version: int
    bits: int
    N: str           # hex
    t: int
    salt: str        # hex
    nonce: str       # hex
    ct: str          # hex (AES-GCM ciphertext of the secrets JSON)
    created_utc: str
    calib_machine: str
    calib_rate_sq_per_s: float
    target_seconds: int

    def save(self, path: str | Path) -> None:
        Path(path).write_text(json.dumps(asdict(self), indent=2))

    @staticmethod
    def load(path: str | Path) -> "Vault":
        return Vault(**json.loads(Path(path).read_text()))


# ---------------------------------------------------------------------------
# High-level operations
# ---------------------------------------------------------------------------

def calibrate(sample: int = _CALIB_DEFAULT_SAMPLE, bits: int = 2048) -> float:
    """Measure squarings/sec of THIS machine+binary. Returns rate (sq/s).
    Run on the exact CPU that will perform the override.

    Uses a monotonic high-resolution timer and auto-grows the sample until the
    benchmark runs long enough to measure (>= 50 ms), so fast CPUs never hit
    a zero elapsed time."""
    N, _, _ = gen_modulus(bits)
    n = max(1, sample)
    elapsed = 0.0
    while n <= _CALIB_MAX_SAMPLE:
        elapsed = _run_squaring_benchmark(N, n)
        if elapsed >= _CALIB_MIN_ELAPSED_S:
            rate = _squarings_per_second(n, elapsed)
            if rate > 0 and rate != float("inf"):
                return rate
        n = min(n * 2, _CALIB_MAX_SAMPLE)
        if n == _CALIB_MAX_SAMPLE:
            break
    return _squarings_per_second(n, elapsed)


def t_for_hours(rate_sq_per_s: float, hours: float, margin: float = 1.5) -> int:
    """Pick t so the grind lands around `hours`, padded by `margin` against a
    faster CPU you might point at it later."""
    return int(rate_sq_per_s * hours * 3600 * margin)


def setup(secrets_dict: dict, t: int, calib_machine: str,
          calib_rate: float, target_seconds: int, bits: int = 2048) -> Vault:
    """Build the vault. Computes the answer with the trapdoor, encrypts the
    secrets, and destroys p,q + plaintext. Returns the Vault (no secrets in it)."""
    N, p, q = gen_modulus(bits)
    y = fast_answer(t, p, q)
    # Destroy the trapdoor as early as possible.
    p = q = 0
    salt = os.urandom(16)
    key = derive_key(y, N, salt)
    plaintext = json.dumps(secrets_dict).encode()
    nonce, ct = _encrypt(key, plaintext)
    # Zeroize sensitive locals (best-effort in Python).
    y = 0
    key = b"\x00" * 32
    plaintext = b"\x00" * len(plaintext)
    return Vault(
        version=1, bits=bits, N=hex(N), t=t,
        salt=salt.hex(), nonce=nonce.hex(), ct=ct.hex(),
        created_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        calib_machine=calib_machine, calib_rate_sq_per_s=calib_rate,
        target_seconds=target_seconds,
    )


def unlock(vault: Vault, on_progress=None) -> dict:
    """Override path. Runs the full grind, derives the key, decrypts secrets.
    This is the ~24-72h cooling-off."""
    N = int(vault.N, 16)
    y = slow_answer(N, vault.t, on_progress=on_progress)
    key = derive_key(y, N, bytes.fromhex(vault.salt))
    pt = _decrypt(key, bytes.fromhex(vault.nonce), bytes.fromhex(vault.ct))
    return json.loads(pt.decode())
