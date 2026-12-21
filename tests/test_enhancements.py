"""Regression tests for engine reliability, hex parsing, rail-fence, PNG LSB,
incremental Pollard p-1, and accurate per-solver timing/deadline enforcement."""
import os
import re
import sys
import time
import struct
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from autocrypt.cli import solve_data
from autocrypt.core import Context
from autocrypt.solvers_more import _vals, _pm1
from autocrypt.stego import _decode_png_rgb


def test_vals_unprefixed_hex_and_decimal():
    ctx = Context(deadline=time.monotonic() + 5, flag_regex=re.compile(r"\w+\{.*?\}"))
    # Unprefixed hex (sumoprimes style) must NOT truncate at first a-f letter
    hex_blob = (
        b"x = 1429cf99b5dd5dde9f016095be650d5b\n"
        b"n = 64fc90f5ca6db24f7bfc6419de407596\n"
        b"c = 56ed81bbc149701110f0a15e2e6078ab\n"
        b"mode = cafe\n"
    )
    v = _vals(hex_blob, ctx)
    assert v["n"] == 0x64fc90f5ca6db24f7bfc6419de407596, f"Bad hex n: {hex(v.get('n', 0))}"
    assert v["x"] == 0x1429cf99b5dd5dde9f016095be650d5b
    assert v["c"] == 0x56ed81bbc149701110f0a15e2e6078ab
    assert "mode" not in v, "Short alphabetic word must not parse as hex"

    # Mixed hex modulus + decimal public exponent e = 65537 must keep e decimal
    mixed = (
        b"n = 64fc90f5ca6db24f7bfc6419de407596\n"
        b"e = 65537\n"
        b"c = 12345678901234567890123456789012\n"
    )
    vm = _vals(mixed, ctx)
    assert vm["e"] == 65537
    assert vm["n"] == 0x64fc90f5ca6db24f7bfc6419de407596
    assert vm["c"] == 0x12345678901234567890123456789012

    # Plain decimal must remain decimal
    dec = b"n = 1234567890123456789\ne = 65537\nc = 987654321\n"
    vd = _vals(dec, ctx)
    assert vd["n"] == 1234567890123456789
    assert vd["e"] == 65537
    assert vd["c"] == 987654321


def test_vals_rejects_truncated_alnum():
    ctx = Context(deadline=time.monotonic() + 5, flag_regex=re.compile(r"\w+\{.*?\}"))
    v = _vals(b"n = 12345xyz\n", ctx)
    assert "n" not in v, f"Should not truncate alphanumeric token: {v}"


def test_sumoprimes_real_challenge():
    path = os.path.join(ROOT, "real_challenges", "sumoprimes", "output.txt")
    data = open(path, "rb").read()
    _, res, ctx = solve_data(data, jobs=1, timeout=10)
    assert res, "sumoprimes should return a solution"
    assert "picoCTF{pl33z_n0_g1v3_c0ngru3nc3_0f_5qu4r35_24929c45}" in res[0]["plaintext"]
    assert max(ctx.solver_times.values()) > 0.0


def test_rail_fence_real_challenge_with_trailing_newline():
    path = os.path.join(ROOT, "real_challenges", "rail-fence", "message.txt")
    data = open(path, "rb").read()
    _, res, _ = solve_data(data, jobs=1, timeout=15)
    assert res, "rail-fence should return a solution"
    assert "WH3R3_D035_7H3_F3NC3_8361N_4ND_3ND_EB4C7D74" in res[0]["plaintext"]


def test_stdlib_png_decoder_and_lsb_fixture():
    # Minimal 2x1 RGB PNG with filter=0 (None)
    raw_scanline = b"\x00\x01\x02\x03\x04\x05\x06"
    def chunk(ctype, cdata):
        return (
            struct.pack(">I", len(cdata))
            + ctype
            + cdata
            + struct.pack(">I", zlib.crc32(ctype + cdata) & 0xFFFFFFFF)
        )
    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", 2, 1, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw_scanline))
        + chunk(b"IEND", b"")
    )
    assert _decode_png_rgb(png) == [(1, 2, 3), (4, 5, 6)]

    lsb_path = os.path.join(ROOT, "fixtures", "lsb_plane1.png")
    _, res, _ = solve_data(open(lsb_path, "rb").read(), jobs=1, timeout=10)
    assert res and "academy{lsb_plane1}" in res[0]["plaintext"]


def test_pm1_fast_and_interruptible():
    # Smooth prime p = 2 * 3 * 5 * 7 * 11 * 13 * 17 * 19 * 23 * 29 + 1 (not needed exact)
    n = 1000003 * 1000033
    ctx = Context(deadline=time.monotonic() + 5, flag_regex=re.compile(r"\w+\{.*?\}"))
    d = _pm1(n, B=200_000, ctx=ctx)
    assert d in (1000003, 1000033), f"Unexpected factor: {d}"
    # Expired context must return None promptly
    expired = Context(deadline=time.monotonic() - 1, flag_regex=re.compile(r"\w+\{.*?\}"))
    assert _pm1(n, B=200_000, ctx=expired) is None


def test_solver_times_measure_real_execution():
    data = open(os.path.join(ROOT, "atbash_flag_shaped.txt"), "rb").read()
    _, _, ctx = solve_data(data, jobs=1, timeout=8)
    total = sum(ctx.solver_times.values())
    assert total >= 0.5, f"Expected real solver execution time, got {total:.4f}s"


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"PASS  {name}")
    print("ALL ENHANCEMENT TESTS PASSED")
