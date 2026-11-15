"""Smartblob Identifier — canonical blob identity, recursive unwrap, grouping.

The identifier is a pre-solver-routing step that answers *what is this blob*:
  - a canonical **signature** (shape + digest) so identical / near-identical
    blobs (e.g. a batch of similar base64 blobs) can be compared and grouped,
  - a recursive **unwrap** chain of outer encoding layers, and
  - a **group key** so blobs sharing the same construction cluster together.

It is gated by a settings switch (default ON) read in exactly one place, the
pipeline entry point (`autocrypt.cli.solve_data`). When OFF the pipeline runs
exactly as before this module existed -- it is never imported or consulted.
The standalone `autocrypt --identify` command uses this module regardless of the
switch (it is a debugging tool).

Precedence for the switch (highest first):
  1. CLI override passed to ``resolve_enabled`` (--smartblob / --no-smartblob)
  2. env var AUTOCRYPT_SMARTBLOB = 1/0/true/false/yes/no/on/off
  3. saved value in ~/.autocrypt/autocrypt_settings.json (key
     ``smartblob_identifier``)
  4. default ON
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from pathlib import Path

DEFAULT_ENABLED = True
ENV_VAR = "AUTOCRYPT_SMARTBLOB"
_CONFIG_FILE = None


# ------------------------------------------------------------------ config ---

def _config_path() -> Path:
    global _CONFIG_FILE
    if _CONFIG_FILE is None:
        _CONFIG_FILE = Path.home() / ".autocrypt" / "autocrypt_settings.json"
    return _CONFIG_FILE


def load_saved() -> bool | None:
    """Return the persisted switch value (bool) or None if unset/unreadable."""
    try:
        o = json.loads(_config_path().read_text(encoding="utf-8"))
        v = o.get("smartblob_identifier")
        if isinstance(v, bool):
            return v
    except Exception:
        pass
    return None


def save_saved(value: bool) -> bool:
    """Persist the switch value; returns True on success. Never touches the
    github_push_token file in the same directory."""
    p = _config_path()
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        try:
            o = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
        except Exception:
            o = {}
        o["smartblob_identifier"] = bool(value)
        p.write_text(json.dumps(o, indent=2) + "\n", encoding="utf-8")
        return True
    except OSError:
        return False


def _env_value() -> bool | None:
    v = os.environ.get(ENV_VAR)
    if v is None:
        return None
    v = v.strip().lower()
    if v in ("1", "true", "yes", "on"):
        return True
    if v in ("0", "false", "no", "off"):
        return False
    return None


def resolve_enabled(override: bool | None = None, override_source: str = "") -> tuple[bool, str]:
    """Resolve the effective switch state and where it came from.

    ``override`` is the CLI flag value (True/False) or None to auto-resolve.
    Returns ``(enabled, source)`` where source is a short human string.
    """
    if override is not None:
        return bool(override), (override_source or "cli flag")
    ev = _env_value()
    if ev is not None:
        return ev, f"env {ENV_VAR}"
    sv = load_saved()
    if sv is not None:
        return sv, "saved setting"
    return DEFAULT_ENABLED, "default"


# ------------------------------------------------------------ signatures -----

def _charcls(ch: str) -> str:
    if ch.isalpha():
        return "a"
    if ch.isdigit():
        return "0"
    return "p"


def _shape_of(s: str, cap: int = 200) -> tuple[str, bool]:
    """Canonical layout signature: run-length encoded char-class tokens, e.g.
    "a4,0,2,p1" -- stable across whitespace (already compacted by caller) so
    formatting-cosmetic differences compare equal while layout differences do
    not. Returns ``(shape, truncated)``; ``truncated`` is True when the joined
    shape exceeded ``cap`` and was cut (so callers can avoid clustering distinct
    long blobs under one truncated shape)."""
    out = []
    run = 0
    prev = None
    for ch in s:
        c = _charcls(ch)
        if c == prev:
            run += 1
        else:
            if prev is not None:
                out.append(f"{prev}{run}")
            prev, run = c, 1
    if prev is not None:
        out.append(f"{prev}{run}")
    full = ",".join(out)
    if len(full) <= cap:
        return full, False
    return full[:cap], True


def signature(data: bytes) -> dict:
    """Canonical identity of a blob: length, compact shape, and a short digest.

    ``shape`` ignores whitespace so the 30 "identical-looking" base64 blobs
    (which may differ only in line-wrapping) share one signature; the digest
    discriminates byte-identical members within a shape group.
    """
    txt = data.decode("latin-1")
    compact = re.sub(r"\s+", "", txt)
    dig = hashlib.sha256(compact.encode("latin-1")).hexdigest()[:16]
    shape, shape_truncated = _shape_of(compact)
    return {
        "length": len(data),
        "compact_length": len(compact),
        "sha256_prefix": dig,
        "shape": shape,
        "shape_truncated": shape_truncated,
    }


# -------------------------------------------------------------- unwrap ------

def _hyphen_hex_decode(data: bytes) -> bytes | None:
    """Decode a hyphen-separated hex byte string (MAC-address style, or
    0x-prefixed units) to bytes, or None if it is not one."""
    try:
        txt = data.decode("ascii").strip()
    except Exception:
        return None
    # allow an optional 0x prefix on each token: "45-d4-…", "0x45-0xd4-…",
    # or a mixture of the two styles.
    if not re.fullmatch(
        r"(?:(?:0x)?[0-9a-fA-F]{2}-)+(?:(?:0x)?[0-9a-fA-F]{2})", txt):
        return None
    parts = txt.split("-")
    if len(parts) < 4:
        return None
    try:
        return bytes(int(p[2:] if p.lower().startswith("0x") else p, 16)
                     for p in parts)
    except ValueError:
        return None


def _urlsafe_b64_decode(s: str) -> bytes | None:
    """Strict whole-buffer URL-safe base64 (alphabet +/ replaced by -_).
    Only applies when a '-' or '_' is actually present — a pure standard-
    alphabet string is handled by the plain base64 branch."""
    if "-" not in s and "_" not in s:
        return None
    if not re.fullmatch(r"[A-Za-z0-9_-]*={0,2}", s) or len(s) % 4 != 0:
        return None
    try:
        return base64.urlsafe_b64decode(s + "=" * ((-len(s)) % 4))
    except Exception:
        return None


def _base85_decode(s: str) -> bytes | None:
    """Strict whole-buffer Ascii85 decode. Only the Adobe <~ ~> framing is
    accepted: raw Ascii85 / RFC-1924 base85 alphabets cover most printable
    ASCII, so an un-framed decode would misread ordinary text (e.g. a
    'flag{...}' string) as a spurious layer and corrupt an unwrap chain. The
    Adobe wrapper is unambiguous. Returns bytes or None."""
    core = s.strip()
    m = re.fullmatch(r"<~(.+)~>", core)
    if not m or len(core) < 7:
        return None
    try:
        # Hand the untouched <~ ~> string to a85decode, which expects the
        # framing when adobe=True.
        return base64.a85decode(core, adobe=True)
    except Exception:
        return None


def _octal_bytes_decode(s: str) -> bytes | None:
    """Strict whole-buffer octal byte list (e.g. '151 156 164 145')."""
    if not re.fullmatch(r"(?:[0-7]{1,3})(?:[\s,;]+[0-7]{1,3})+", s):
        return None
    toks = [t for t in re.split(r"[\s,;]+", s.strip()) if t]
    if len(toks) < 3:
        return None
    try:
        return bytes(int(t, 8) for t in toks)
    except ValueError:
        return None


def _decimal_bytes_decode(s: str) -> bytes | None:
    """Strict whole-buffer decimal byte list (e.g. '105 110 116 101')."""
    if not re.fullmatch(r"(?:[0-9]{1,3})(?:[\s,;]+[0-9]{1,3})+", s):
        return None
    toks = [t for t in re.split(r"[\s,;]+", s.strip()) if t]
    if len(toks) < 3:
        return None
    vals = [int(t, 10) for t in toks]
    if any(v > 255 for v in vals):
        return None
    return bytes(vals)


def _strict_decode_one(data: bytes) -> tuple[bytes, str] | None:
    """Attempt one WHOLE-BUFFER strict encoding decode. Returns ``(bytes, name)``
    or None.

    Conservative by design: only unambiguous, full-buffer decodes are accepted
    (binary, hyphen-separated hex, hex, base32, base64). The core search's
    *separator-tolerant* hex heuristic is deliberately NOT used: it treats
    whitespace/comma-separated single/double-digit tokens (e.g. a labeled list
    like `[15, 13, 12, 10]`) as hex and yields junk, which would corrupt a
    labeled challenge input if adopted as a root.
    """
    try:
        txt = data.decode("ascii").strip()
    except Exception:
        return None
    s = txt
    if re.fullmatch(r"[01\s]+", s):
        bits = re.sub(r"\s", "", s)
        if len(bits) >= 8 and len(bits) % 8 == 0:
            return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8)), "binary"
    hh = _hyphen_hex_decode(data)
    if hh is not None:
        return hh, "hex"
    if re.fullmatch(r"[0-9a-fA-F]+", s) and len(s) % 2 == 0 and len(s) >= 8 \
            and not re.fullmatch(r"[01]+", s):
        try:
            return bytes.fromhex(s), "hex"
        except ValueError:
            pass
    # base32: RFC 4648 canonical form — uppercase alphabet only. A string with
    # any lowercase letter cannot be base32 and is deferred to base64 below, so
    # a mixed-case base64 blob is never misread as base32.
    if re.fullmatch(r"[A-Z2-7]+=*", s):
        core = s.rstrip("=")
        if len(core) >= 8 and len(core) % 8 == 0:
            try:
                pad = s + "=" * ((-len(s)) % 8)
                return base64.b32decode(pad), "base32"
            except Exception:
                pass
    if re.fullmatch(r"[A-Za-z0-9+/]*={0,2}", s) and len(s) % 4 == 0 and len(s) >= 8:
        try:
            pad = s + "=" * ((-len(s)) % 4)
            return base64.b64decode(pad, validate=True), "base64"
        except Exception:
            pass
    us = _urlsafe_b64_decode(s)
    if us is not None:
        return us, "base64url"
    b85 = _base85_decode(s)
    if b85 is not None:
        return b85, "base85"
    # Byte lists are conventionally decimal; try decimal first, then octal as a
    # fallback for values > 255 (which are invalid decimal but legal octal).
    de = _decimal_bytes_decode(s)
    if de is not None:
        return de, "decimal"
    oc = _octal_bytes_decode(s)
    if oc is not None:
        return oc, "octal"
    return None


def unwrap(data: bytes, max_layers: int = 12) -> tuple[bytes, tuple[str, ...]]:
    """Recursively peel strict, unambiguous whole-buffer encoding layers
    (binary / hyphen-hex / hex / base32 / base64).

    Returns ``(inner_bytes, layer_names)``. Only clean decodes are peeled;
    nothing is guessed. An unpeelable blob returns ``(data, ())``. Labeled or
    mixed content (e.g. a pasted challenge with fields) is never unwrapped.
    """
    cur = data
    chain: list[str] = []
    for _ in range(max_layers):
        d = _strict_decode_one(cur)
        if d is None:
            break
        newdata, name = d
        if newdata == cur or not newdata or len(newdata) >= len(cur):
            break
        cur = newdata
        chain.append(name)
        if len(cur) <= 4 or len(chain) >= max_layers:
            break
    return cur, tuple(chain)


# --------------------------------------------------------------- identify ----

def group_key(fp: dict, sig: dict, chain: tuple[str, ...]) -> str:
    fam = fp.get("family") or "unknown"
    shape = sig.get("shape") or ""
    if sig.get("shape_truncated"):
        # A truncated shape must not over-cluster distinct long blobs: append a
        # short digest tiebreaker so only genuinely identical constructions share
        # a group.
        shape += "~" + (sig.get("sha256_prefix") or "")
    # A blob's unwrap chain is part of its construction: two blobs with the same
    # family/shape but different outer encodings are not the same construction.
    layers = "|".join(chain) if chain else "-"
    return f"{fam}|{shape}|{layers}"


def identify(data: bytes) -> dict:
    """Full single-blob identity: fingerprint + signature + unwrap chain +
    group key + unwrapped payload."""
    from autocrypt.core import fingerprint
    fp = fingerprint(data)
    root, chain = unwrap(data)
    sig = signature(data)
    return {
        "fingerprint": fp,
        "signature": sig,
        "unwrap_chain": list(chain),
        "unwrapped": root,
        "group_key": group_key(fp, sig, chain),
        "family": fp.get("family"),
    }


def identify_many(paths) -> dict:
    """Identify several files and cluster them by group key (the "a batch of
    identical blobs" case). Returns a report with items, groups, and errors
    (unreadable / directory / missing paths, each with a reason)."""
    items = []
    errors = []
    for raw in paths:
        p = Path(raw)
        if p.is_dir():
            errors.append(f"{p} (is a directory)")
            continue
        try:
            blob = p.read_bytes()
        except OSError as e:
            errors.append(f"{p}: {e}")
            continue
        idr = identify(blob)
        idr["path"] = str(p)
        items.append(idr)
    groups = {}
    for r in items:
        groups.setdefault(r["group_key"], []).append(r["path"])
    return {"items": items, "groups": groups, "errors": errors}
