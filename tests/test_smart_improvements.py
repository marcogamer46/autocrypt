"""Regression tests for smart-mode improvements (Phase 6).

Covers the exact gaps found in the smart-mode audit:
  1. Short flag-body dictionary scoring: genuine bodies like `sphinx_of`
     must score high (they were 0.0 because `_leet_word_variants` dropped
     short words and `_COMMON` misses words like "sphinx"), while junk
     bodies must stay at 0.
  2. Transposition retention: a short scytale-encoded flag must be
     recovered (it was dropped by the retention gate when the input body
     accidentally scored as high as the genuine decode).
  3. Morse with a flag shell must be recovered.
  4. Junk flag-shaped decodes must not crowd out genuine recoveries.

Morse decoding is case-ambiguous (the code has no case), so all recoveries
are compared in normalized (lowercased, non-alphanumeric-stripped) form.
"""
import base64
import re
import sys as _sys
from pathlib import Path as _Path

_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))

import pytest

from autocrypt.cli import solve_data
from autocrypt.scoring import leet_body_dict_fraction

_MORSE = {
    "a": ".-", "b": "-...", "c": "-.-.", "d": "-..", "e": ".",
    "f": "..-.", "g": "--.", "h": "....", "i": "..", "j": ".---",
    "k": "-.-", "l": ".-..", "m": "--", "n": "-.", "o": "---",
    "p": ".--.", "q": "--.-", "r": ".-.", "s": "...", "t": "-",
    "u": "..-", "v": "...-", "w": ".--", "x": "-..-", "y": "-.--",
    "z": "--..", "0": "-----", "1": ".----", "2": "..---",
    "3": "...--", "4": "....-", "5": ".....", "6": "-....",
    "7": "--...", "8": "---..", "9": "----.",
}


def _morse(s):
    return " ".join(_MORSE.get(ch.lower(), ch) for ch in s)


def _scytale(s, rows):
    cols = (len(s) + rows - 1) // rows
    s = s + " " * (cols * rows - len(s))
    return "".join(s[r * cols + c] for c in range(cols) for r in range(rows)).rstrip(" ")


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def _smart_solve(ct):
    _fp, res, _ctx = solve_data(ct, top=8, jobs=2, timeout=25.0,
                                 max_depth=8, node_budget=1500)
    return [_norm(str(r.get("plaintext") or "")) for r in res]


# -------------------------------------------------------- scoring correctness --

def test_leet_body_short_words_now_count():
    # Genuine short bodies were 0.0 before the fix ('sphinx' not in _COMMON,
    # 'of' dropped by the len>=3 variant filter).
    assert leet_body_dict_fraction("picoCTF{sphinx_of}") >= 0.5
    assert leet_body_dict_fraction("flag{pack_my_box}") >= 0.5


def test_leet_body_junk_stays_low():
    # Junk bodies must stay ~0. In particular the naive fix made the short
    # token 'fs' (from the large wordlist) count, which would have broken the
    # differential evidence gate.
    assert leet_body_dict_fraction("ppihcionCxT_Fo{fs}") == 0.0
    assert leet_body_dict_fraction("picoCTF{qzxwe_ieaeb}") == 0.0
    assert leet_body_dict_fraction("ctf{jhf_lkd_qp}") < 0.35
    assert leet_body_dict_fraction("flag{x$}") == 0.0


# ------------------------------------------------------ transposition retention --

def test_scytale_short_flag_recovered():
    plain = "picoCTF{sphinx_of}"
    for rows in (2, 3):
        ct = _scytale(plain, rows).encode()
        top = _smart_solve(ct)
        assert _norm(plain) in top, (rows, top)


def test_scytale_long_flag_recovered():
    plain = "uiuctf{two_driven_jocks_help}"
    ct = _scytale(plain, 4).encode()
    assert _norm(plain) in _smart_solve(ct)


def test_scytale_medium_flag_recovered():
    plain = "ctf{crazy_fredrick}"
    ct = _scytale(plain, 3).encode()
    assert _norm(plain) in _smart_solve(ct)


def test_flag_retention_not_crowded_out_by_junk():
    # The genuine decode must survive, not just a junk flag-shaped result. The
    # historical failure was the genuine decode being dropped entirely while a
    # junk flag-shaped row was the only result.
    plain = "picoCTF{sphinx_of}"
    ct = _scytale(plain, 2).encode()
    top = _smart_solve(ct)
    assert _norm(plain) in top


# -------------------------------------------------------------- morse + shell --

def test_morse_flag_shell_recovered():
    plain = "picoCTF{sphinx_of}"
    ct = _morse(plain).encode()
    top = _smart_solve(ct)
    assert _norm(plain) in top, top


def test_morse_plain_english_recovered():
    plain = "the quick brown fox jumps over the lazy dog"
    ct = _morse(plain).encode()
    top = _smart_solve(ct)
    assert _norm(plain) in top, top


if __name__ == "__main__":
    _fns = [v for k, v in sorted(globals().items())
             if k.startswith("test_") and callable(v)]
    _bad = 0
    for _fn in _fns:
        try:
            _fn()
            print("PASS", _fn.__name__)
        except Exception as _e:
            _bad += 1
            print("FAIL", _fn.__name__, repr(_e))
    _sys.exit(1 if _bad else 0)
