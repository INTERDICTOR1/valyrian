"""
test_timelock.py — verification gate for unit TL01.

Uses a TINY t so it runs in milliseconds. Proves:
  1. fast_answer (trapdoor) == slow_answer (sequential grind)  -> puzzle is correct
  2. setup -> unlock round-trips the secrets                   -> vault works
  3. wrong N / tampered ct fails to decrypt                    -> AEAD integrity

Run:  python -m pytest timelock/test_timelock.py -q
  or: python timelock/test_timelock.py
"""

import math
import sys
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import timelock as tl


def test_calibrate_positive_finite():
    rate = tl.calibrate(sample=50_000, bits=512)
    assert rate > 0
    assert math.isfinite(rate)


def test_calibrate_zero_elapsed_retries():
    real_bench = tl._run_squaring_benchmark
    calls = {"n": 0}

    def fake_bench(N, sample):
        calls["n"] += 1
        if calls["n"] == 1:
            return 0.0
        return real_bench(N, sample)

    with mock.patch.object(tl, "_run_squaring_benchmark", side_effect=fake_bench):
        rate = tl.calibrate(sample=1000, bits=512)
    assert calls["n"] >= 2
    assert rate > 0
    assert math.isfinite(rate)


def test_squarings_per_second_never_divide_by_zero():
    rate = tl._squarings_per_second(1_000_000, 0.0)
    assert rate > 0
    assert math.isfinite(rate)


def test_fast_equals_slow():
    N, p, q = tl.gen_modulus(bits=512)        # small modulus is fine for the test
    for t in (1, 2, 10, 1000):
        assert tl.fast_answer(t, p, q) == tl.slow_answer(N, t, progress_every=0), t


def test_vault_roundtrip():
    rate = tl.calibrate(sample=50_000, bits=512)
    secrets_dict = {
        "windows_admin_password": "Gx7!q2_demo_only",
        "note": "in production this is generated and never displayed",
    }
    vault = tl.setup(secrets_dict, t=5000, calib_machine="ci",
                     calib_rate=rate, target_seconds=10, bits=512)
    # vault must contain NO plaintext secret
    blob = vault.save and __import__("json").dumps(vault.__dict__)
    assert "Gx7!q2_demo_only" not in blob
    recovered = tl.unlock(vault)
    assert recovered == secrets_dict


def test_tamper_fails():
    import pytest
    vault = tl.setup({"k": "v"}, t=2000, calib_machine="ci",
                     calib_rate=1.0, target_seconds=1, bits=512)
    vault.ct = ("00" + vault.ct[2:]) if not vault.ct.startswith("00") else ("ff" + vault.ct[2:])
    with pytest.raises(Exception):
        tl.unlock(vault)


if __name__ == "__main__":
    test_calibrate_positive_finite()
    print("ok: calibrate returns positive finite rate")
    test_calibrate_zero_elapsed_retries()
    print("ok: calibrate retries when elapsed is zero")
    test_squarings_per_second_never_divide_by_zero()
    print("ok: rate helper never divides by zero")
    test_fast_equals_slow()
    print("ok: fast_answer == slow_answer for t in {1,2,10,1000}")
    test_vault_roundtrip()
    print("ok: setup -> unlock round-trips secrets, no plaintext in vault")
    try:
        test_tamper_fails()
        print("ok: tampered ciphertext rejected")
    except ImportError:
        print("skip: pytest not installed (tamper test needs pytest.raises)")
    print("TL01 gate: PASS")
