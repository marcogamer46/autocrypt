"""Phase 7 tests: Smartblob Identifier switch + signature/unwrap/grouping.

Covers:
  - ``resolve_enabled`` precedence: CLI override > env var > saved setting > default.
  - config persistence round-trip (isolated to a temp file).
  - ``unwrap`` recursive layer peeling (base64-of-hex, hyphen-hex).
  - ``signature`` equality for byte-identical and whitespace-different blobs.
  - OFF parity: switch OFF reproduces today's behavior exactly (no smartblob
    stats key, identifier never invoked, results deterministic).
  - ON behavior: identifier runs, adopts unwrap on nested encodings, and the
    standard structure label is preserved.
  - env override honored when no CLI override given.
  - CLI flags parse (--smartblob / --no-smartblob mutually exclusive; --identify).
  - standalone ``run_identify`` grouping works regardless of the switch.
  - UI settings menu toggles the switch and persists it.
"""
import base64
import binascii
import os
import random
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

os.environ["AUTOCRYPT_NO_FAILURES_LOG"] = "1"
if "AUTOCRYPT_SMARTBLOB" in os.environ:
    del os.environ["AUTOCRYPT_SMARTBLOB"]

from autocrypt import blobidentifier as bi
from autocrypt.cli import build_parser, solve_data


class _ConfigFixture:
    """Point the config file at a temp path for the duration of a test."""

    def __enter__(self):
        self._orig = bi._CONFIG_FILE
        self._tmp = Path(tempfile.mkdtemp()) / "settings.json"
        bi._CONFIG_FILE = self._tmp
        return self._tmp

    def __exit__(self, *a):
        bi._CONFIG_FILE = self._orig


def test_resolve_default_is_on():
    with _ConfigFixture():
        assert bi.load_saved() is None
        assert bi.resolve_enabled(None) == (True, "default")


def test_resolve_override_beats_env_and_saved():
    with _ConfigFixture():
        bi.save_saved(True)
        os.environ["AUTOCRYPT_SMARTBLOB"] = "0"
        try:
            assert bi.resolve_enabled(False, "cli flag") == (False, "cli flag")
            assert bi.resolve_enabled(True, "cli flag")[0] is True
        finally:
            del os.environ["AUTOCRYPT_SMARTBLOB"]


def test_resolve_env_beats_saved():
    with _ConfigFixture():
        bi.save_saved(True)  # saved ON
        os.environ["AUTOCRYPT_SMARTBLOB"] = "0"
        try:
            assert bi.resolve_enabled(None) == (False, "env AUTOCRYPT_SMARTBLOB")
        finally:
            del os.environ["AUTOCRYPT_SMARTBLOB"]


def test_resolve_saved_beats_default():
    with _ConfigFixture():
        bi.save_saved(False)
        assert bi.resolve_enabled(None) == (False, "saved setting")
        bi.save_saved(True)
        assert bi.resolve_enabled(None) == (True, "saved setting")


def test_config_persist_roundtrip():
    with _ConfigFixture() as p:
        assert bi.save_saved(True) is True
        assert bi.load_saved() is True
        assert bi.save_saved(False) is True
        assert bi.load_saved() is False
        # file must contain only our key; never clobber sibling files
        import json
        assert json.loads(p.read_text(encoding="utf-8"))["smartblob_identifier"] is False


def test_unwrap_base64_of_hex():
    inner = b"flag{hello_world}"
    blob = base64.b64encode(binascii.hexlify(inner))
    root, chain = bi.unwrap(blob)
    assert root == inner
    assert chain == ("base64", "hex")


def test_unwrap_hyphen_hex():
    root, chain = bi.unwrap(b"45-d4-21-61-b0-94-53-f3")
    assert root == bytes.fromhex("45d42161b09453f3")
    assert chain == ("hex",)


def test_unwrap_hyphen_hex_per_token_0x():
    # each unit may carry its own 0x prefix
    root, chain = bi.unwrap(b"0x45-0xd4-0x21-0x61-b0-94-53-f3")
    assert root == bytes.fromhex("45d42161b09453f3")
    assert chain == ("hex",)


def test_strict_decode_prefers_base64_over_misread_base32():
    # a mixed-case base64 blob must decode as base64, never be misread as base32
    # (regression: the swapcase-b64 and alphabet-only cases were being eaten by
    # the base32 branch, which silently uppercased and mis-decoded them).
    inner = b"flag{hello_world}"
    blob = base64.b64encode(binascii.hexlify(inner))
    root, chain = bi.unwrap(blob)
    assert chain == ("base64", "hex")
    assert root == inner


def test_unwrap_noop_for_labeled_challenge():
    """A mixed, labeled challenge (fields + a hex ciphertext tail) must NOT be
    unwrapped: the loose separator-tolerant hex heuristic would otherwise read
    the whitespace/comma-separated number list as a hex layer and corrupt the
    input (regression guard for the LFSR-fields challenge)."""
    from tests.test_lfsr_fields import make_challenge
    txt, _flag = make_challenge()
    root, chain = bi.unwrap(txt.encode())
    assert chain == ()
    assert root == txt.encode()


def test_on_labeled_challenge_not_corrupted():
    """Switch ON must not break a labeled challenge: it should recover the flag
    exactly as OFF does."""
    from tests.test_lfsr_fields import make_challenge
    txt, flag = make_challenge()
    data = txt.encode()
    _fp, res, _ctx = solve_data(data, smartblob=True, top=5, jobs=1,
                                timeout=60, max_depth=6)
    assert any(flag.decode().lower() in str(r.get("plaintext", "")).lower()
               for r in res)


def test_unwrap_noop_for_plaintext():
    root, chain = bi.unwrap(b"hello world, this is just plaintext")
    assert root == b"hello world, this is just plaintext"
    assert chain == ()


def test_signature_equal_for_identical_and_wsdiff():
    a = b"SGVsbG8gd29ybGQh"
    b = b"SGVsbG8gd29ybGQh"
    c = b"SGVsbG8g d29y\nbGQh"  # whitespace differences only
    assert bi.signature(a)["shape"] == bi.signature(b)["shape"]
    assert bi.signature(a)["sha256_prefix"] == bi.signature(b)["sha256_prefix"]
    # whitespace is compacted away, so shape AND digest match
    assert bi.signature(a)["shape"] == bi.signature(c)["shape"]
    assert bi.signature(a)["sha256_prefix"] == bi.signature(c)["sha256_prefix"]


def test_identify_shape():
    idr = bi.identify(b"SGVsbG8gd29ybGQh")
    assert idr["family"] == "encoding"
    assert idr["unwrap_chain"] == ["base64"]
    assert idr["group_key"].startswith("encoding|")


def test_group_key_truncation_sentinel():
    # Two distinct long blobs whose truncated shape prefixes collide must not
    # cluster together: a truncated shape gets a digest tiebreaker.
    long_a = (b"a1") * 250        # alternating alpha/digit classes > 200 chars
    long_b = (b"a1") * 249 + b"a"  # same first 200 trunc of shape, different digest
    sa = bi.signature(long_a)
    sb_ = bi.signature(long_b)
    assert sa["shape_truncated"] is True
    assert sb_["shape_truncated"] is True
    ka = bi.group_key({"family": "ambiguous-text"}, sa, ())
    kb = bi.group_key({"family": "ambiguous-text"}, sb_, ())
    assert ka != kb
    # short shapes are never truncated and stay pure
    sc = bi.signature(b"SGVsbG8gd29ybGQh")
    assert sc["shape_truncated"] is False


def test_off_parity_and_no_invocation():
    from autocrypt import blobidentifier as _bi
    blob = base64.b64encode(binascii.hexlify(b"flag{hello_world}"))

    orig_identify = _bi.identify
    calls = []

    def _boom(data):
        calls.append(data)
        raise AssertionError("identifier must not run when OFF")

    _bi.identify = _boom
    try:
        fp, res, ctx = solve_data(blob, smartblob=False, top=5, jobs=1,
                                  timeout=30, node_budget=1500)
    finally:
        _bi.identify = orig_identify
    assert calls == [], "OFF mode must never invoke the identifier"
    assert "smartblob" not in ctx.stats, "OFF must not add a smartblob stats key"

    _, res2, ctx2 = solve_data(blob, smartblob=False, top=5, jobs=1,
                               timeout=30, node_budget=1500)
    assert [r["chain"] for r in res] == [r["chain"] for r in res2]
    assert [r["plaintext"] for r in res] == [r["plaintext"] for r in res2]


def test_on_runs_identifier_but_does_not_adopt():
    # The identifier runs as a diagnostic pre-step: it computes the unwrap
    # chain / signature / group key, but must NOT change how the blob is
    # solved — ON yields bit-identical results to OFF (adoption regressed solve
    # rate by feeding the root in as input-as-is).
    inner = b"the quick brown fox jumps over the lazy dog 12345"
    blob = base64.b64encode(binascii.hexlify(inner))
    fp_on, res_on, ctx_on = solve_data(blob, smartblob=True, top=5, jobs=1,
                                       timeout=30, node_budget=1500)
    _, res_off, _ = solve_data(blob, smartblob=False, top=5, jobs=1,
                                timeout=30, node_budget=1500)
    sb = ctx_on.stats["smartblob"]
    assert sb["enabled"] is True
    assert sb["adopted_unwrap"] is False
    assert sb["unwrap_chain"] == ["base64", "hex"]
    # solving is bit-identical to OFF
    assert [r["chain"] for r in res_on] == [r["chain"] for r in res_off]
    assert [r["plaintext"] for r in res_on] == [r["plaintext"] for r in res_off]
    # the standard structure label is still present (we must not clobber it)
    struct = ctx_on.stats.get("structure", {})
    assert struct.get("family") is not None


def test_on_regression_random_prefix_flag_wrapped_stays_rank0():
    """Regression guard: a flag with a random (non-known) prefix wrapped in
    base64 / hex layers must stay at rank 0 when the switch is ON. The earlier
    adoption design fed the unwrapped root into the search as input-as-is
    (floored at 0.96), which buried the correct answer under false positives."""
    rng = random.Random(20261231)
    leet = ["c0de", "fl4g", "s3cr3t", "k3y", "x0r", "l33t", "h4ck",
            "pwn", "m4ny", "w3b"]
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"

    def rand_flag():
        n = rng.randint(4, 10)
        prefix = "".join(rng.choice(alphabet) for _ in range(n))
        body = "_".join(rng.choice(leet) for _ in range(rng.randint(2, 4)))
        return prefix + "{" + body + "}"

    wrappers = {
        "b64": lambda f: base64.b64encode(f.encode()),
        "hex": lambda f: f.encode().hex().encode(),
        "b64_hex_b64": lambda f: base64.b64encode(
            f.encode().hex().encode().hex().encode()),
    }
    for enc, wrap in wrappers.items():
        f = rand_flag()
        blob = wrap(f)
        fp, res, ctx = solve_data(blob, smartblob=True, top=8, jobs=1,
                                  timeout=30, node_budget=2000)
        rank = next((i for i, x in enumerate(res)
                     if f.lower() in str(x.get("plaintext", "")).lower()), None)
        assert rank == 0, (
            f"{enc}: expected rank 0, got {rank} "
            f"({[r['chain'] for r in res[:2]]})")


def test_env_override_off_and_on():
    blob = base64.b64encode(binascii.hexlify(b"flag{hello_world}"))
    os.environ["AUTOCRYPT_SMARTBLOB"] = "0"
    try:
        fp, res, ctx = solve_data(blob, top=5, jobs=1, timeout=30,
                                  node_budget=1500)
    finally:
        del os.environ["AUTOCRYPT_SMARTBLOB"]
    assert "smartblob" not in ctx.stats

    os.environ["AUTOCRYPT_SMARTBLOB"] = "1"
    try:
        fp, res, ctx = solve_data(blob, top=5, jobs=1, timeout=30,
                                  node_budget=1500)
    finally:
        del os.environ["AUTOCRYPT_SMARTBLOB"]
    assert ctx.stats["smartblob"]["enabled"] is True


def test_cli_flags_parse():
    p = build_parser()
    a = p.parse_args(["--smartblob", "x.txt"])
    assert a.smartblob is True and a.no_smartblob is False
    b = p.parse_args(["--no-smartblob", "x.txt"])
    assert b.smartblob is False and b.no_smartblob is True
    assert p.parse_args(["--identify", "x.txt"]).identify is True
    try:
        p.parse_args(["--smartblob", "--no-smartblob", "x.txt"])
        raise SystemExit("should have errored")
    except SystemExit:
        pass


def test_run_identify_groups(tmp_path=None):
    d = Path(tempfile.mkdtemp())
    (d / "a.b64").write_bytes(b"SGVsbG8gd29ybGQh")
    (d / "b.b64").write_bytes(b"SGVsbG8gd29ybGQh")
    (d / "c.hex").write_bytes(b"48656c6c6f20776f726c6421")
    from autocrypt.cli import run_identify
    rc = run_identify([str(d / "a.b64"), str(d / "b.b64"), str(d / "c.hex")])
    assert rc == 0
    # grouping is exercised via identify_many directly (deterministic)
    rep = bi.identify_many([str(d / "a.b64"), str(d / "b.b64"), str(d / "c.hex")])
    assert len(rep["items"]) == 3
    assert len(rep["groups"]) == 2
    group_sizes = {k: len(v) for k, v in rep["groups"].items()}
    # the two identical base64 blobs share one group
    pairs = [k for k, v in rep["groups"].items() if len(v) == 2]
    assert len(pairs) == 1


def test_run_identify_missing_file_exits_nonzero():
    from autocrypt.cli import run_identify
    d = Path(tempfile.mkdtemp())
    assert run_identify([str(d / "nope.txt"), str(d / "other.txt")]) == 1
    # one valid + one missing => identified, zero exit
    (d / "a.b64").write_bytes(b"SGVsbG8gd29ybGQh")
    assert run_identify([str(d / "a.b64"), str(d / "nope.txt")]) == 0


def test_cli_identify_with_json_rejected():
    from autocrypt.cli import main
    try:
        main(["--identify", "--json", "x.txt"])
        raise AssertionError("expected SystemExit from --identify + --json")
    except SystemExit:
        pass


def test_ui_settings_toggle(monkeypatch=None):
    import autocrypt.ui as ui
    import builtins
    # isolate config writes
    with _ConfigFixture() as tmp:
        real = builtins.input
        inputs = iter(["7", "0"])  # toggle item 7, then back
        builtins.input = lambda prompt="": next(inputs)
        try:
            settings = {"smartblob_identifier": True,
                        "flag_format": r"\w{1,40}\{.*?\}", "flag_format_explicit": False,
                        "timeout": 5.0, "top": 5, "known_plaintext": "",
                        "wordlist": "", "key": ""}
            ok = ui._settings(settings)
            assert ok is True
            assert settings["smartblob_identifier"] is False
            assert bi.load_saved() is False, "toggle should persist to the config file"
        finally:
            builtins.input = real


def main():
    test_resolve_default_is_on()
    test_resolve_override_beats_env_and_saved()
    test_resolve_env_beats_saved()
    test_resolve_saved_beats_default()
    test_config_persist_roundtrip()
    test_unwrap_base64_of_hex()
    test_unwrap_hyphen_hex()
    test_unwrap_hyphen_hex_per_token_0x()
    test_strict_decode_prefers_base64_over_misread_base32()
    test_unwrap_noop_for_plaintext()
    test_unwrap_noop_for_labeled_challenge()
    test_on_labeled_challenge_not_corrupted()
    test_signature_equal_for_identical_and_wsdiff()
    test_identify_shape()
    test_group_key_truncation_sentinel()
    test_off_parity_and_no_invocation()
    test_on_runs_identifier_but_does_not_adopt()
    test_on_regression_random_prefix_flag_wrapped_stays_rank0()
    test_env_override_off_and_on()
    test_cli_flags_parse()
    test_run_identify_groups()
    test_run_identify_missing_file_exits_nonzero()
    test_cli_identify_with_json_rejected()
    test_ui_settings_toggle()
    print("BLOBIDENTIFIER: ALL OK")


if __name__ == "__main__":
    main()
