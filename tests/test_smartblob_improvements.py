"""Phase 7.1: Smartblob Identifier improvements.

Covers:
  - hyphen-hex (MAC-style) byte strings are actually SOLVED by the pipeline
    (the '-'-separator was missing from the free fixpoint and solve_hex), in
    both ON and OFF modes — the chain reports the hex layer.
  - richer strict unwrap decoders on the identifier: URL-safe base64, Ascii85
    (Adobe-wrapped), octal bytes, decimal bytes — all diagnostic-only.
  - the enriched decoder set must NOT corrupt labeled challenges or plaintext
    (still unpeelable), and ON vs OFF must stay bit-identical.
"""
import base64
import binascii
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

os.environ["AUTOCRYPT_NO_FAILURES_LOG"] = "1"
if "AUTOCRYPT_SMARTBLOB" in os.environ:
    del os.environ["AUTOCRYPT_SMARTBLOB"]

from autocrypt import blobidentifier as bi
from autocrypt.cli import solve_data


def _try_solve(blob, smartblob=True, top=5, budget=2500):
    fp, res, ctx = solve_data(blob, smartblob=smartblob, top=top, jobs=1,
                               timeout=60, node_budget=budget)
    return fp, res, ctx


def test_hyphen_hex_solves():
    """A MAC-style hyphen-hex byte string must be solved to its plaintext by
    ON mode (the '-' separator fix in the fixpoint / solve_hex)."""
    inner = b"flag{hyphen_hex_now_solves}"
    blob = b"-".join(f"{b:02x}".encode() for b in inner)
    _, res_on, _ = _try_solve(blob, smartblob=True)
    want = inner.decode("latin-1").lower()
    assert any(want in str(r.get("plaintext", "")).lower()
               for r in res_on), [r["chain"] for r in res_on[:3]]
    assert any("hex" in r["chain"] for r in res_on), \
        [r["chain"] for r in res_on[:3]]


def test_hyphen_hex_solves_off_too():
    inner = b"the quick brown fox jumps over the lazy dog"
    blob = b"-".join(f"{b:02x}".encode() for b in inner)
    _, res_off, _ = _try_solve(blob, smartblob=False)
    want = inner.decode("latin-1").lower()
    assert any(want in str(r.get("plaintext", "")).lower()
               for r in res_off), [r["chain"] for r in res_off[:3]]


def test_unwrap_urlsafe_b64():
    # payloads whose URL-safe base64 forms actually contain '-' and '_'
    # (bytes whose low 6 bits are 62/63 map to '-'/'_' in the url-safe alphabet)
    for inner, expect in ((b"\x00\x00\xfe", "AAD-"),
                          (b"\x00\x00\xff", "AAD_")):
        blob = base64.urlsafe_b64encode(inner)
        assert blob.decode("ascii") == expect, (blob, expect)
        root, chain = bi.unwrap(blob)
        assert chain == ("base64url",), (blob, chain)
        assert root == inner


def test_unwrap_ascii85_adobe():
    inner = b"flag{ascii85_adobe}"
    blob = b"<~" + base64.a85encode(inner) + b"~>"
    root, chain = bi.unwrap(blob)
    assert chain == ("base85",)
    assert root == inner


def test_unwrap_octal_bytes_fallback():
    # octal is the fallback: it wins only when decimal values exceed 255
    # (377_8 == 255 is invalid as a decimal byte, so it must decode as octal)
    inner = bytes([255, 254, 128])
    blob = b" ".join(f"{b:03o}".encode() for b in inner)
    root, chain = bi.unwrap(blob)
    assert chain == ("octal",)
    assert root == inner


def test_unwrap_decimal_bytes():
    inner = b"flag{decimal_bytes}"
    blob = b" ".join(str(b).encode() for b in inner)
    root, chain = bi.unwrap(blob)
    assert chain == ("decimal",)
    assert root == inner


def test_new_decoders_do_not_corrupt_labeled():
    from tests.test_lfsr_fields import make_challenge
    txt, _ = make_challenge()
    root, chain = bi.unwrap(txt.encode())
    assert chain == ()
    assert root == txt.encode()


def test_new_decoders_do_not_corrupt_plaintext():
    root, chain = bi.unwrap(b"hello world, this is just plaintext")
    assert chain == ()
    assert root == b"hello world, this is just plaintext"


def test_parity_preserved_with_new_decoders():
    """ON vs OFF stay bit-identical even with the enriched decoder set."""""
    inner = b"the quick brown fox jumps over the lazy dog 12345"
    blob = base64.b64encode(binascii.hexlify(inner))
    _, res_on, _ = _try_solve(blob, smartblob=True)
    _, res_off, _ = _try_solve(blob, smartblob=False)
    assert [r["chain"] for r in res_on] == [r["chain"] for r in res_off]
    assert [r["plaintext"] for r in res_on] == [r["plaintext"] for r in res_off]


def main():
    test_hyphen_hex_solves()
    test_hyphen_hex_solves_off_too()
    test_unwrap_urlsafe_b64()
    test_unwrap_ascii85_adobe()
    test_unwrap_octal_bytes_fallback()
    test_unwrap_decimal_bytes()
    test_new_decoders_do_not_corrupt_labeled()
    test_new_decoders_do_not_corrupt_plaintext()
    test_parity_preserved_with_new_decoders()
    print("SMARTBLOB_IMPROVEMENTS: ALL OK")


if __name__ == "__main__":
    main()
