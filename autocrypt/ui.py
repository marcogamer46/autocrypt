"""Interactive terminal UI for autocrypt; kept separate from search and solvers."""
from __future__ import annotations

import glob
import json
import os
import re
import shutil
import sys
import textwrap
import threading
import time
from pathlib import Path

from ._version import __version__ as VERSION

_ANSI = {
    "cyan": "\033[36m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "red": "\033[31m",
    "magenta": "\033[35m",
    "blue": "\033[34m",
    "white": "\033[97m",
    "dim": "\033[90m",
    "bold": "\033[1m",
    "bold_cyan": "\033[1;36m",
    "bold_green": "\033[1;32m",
    "bold_yellow": "\033[1;33m",
    "bold_red": "\033[1;31m",
    "reset": "\033[0m",
}

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

def _width():
    return max(1, shutil.get_terminal_size((80, 24)).columns)

# Set by autocrypt.py from the CLI: None = auto-detect (default), True/False
# = force on/off (e.g. `--no-color`). `--no-color` and the NO_COLOR env var
# always win over auto-detection.
COLOR_ENABLED = None

def _color_on():
    if COLOR_ENABLED is not None:
        return bool(COLOR_ENABLED)
    if "NO_COLOR" in os.environ:
        return False
    if os.environ.get("FORCE_COLOR", "").strip() not in ("", "0"):
        return True
    return bool(getattr(sys.stdout, "isatty", lambda: False)())

def paint(text, color):
    if not _color_on() or color not in _ANSI:
        return str(text)
    return f"{_ANSI[color]}{text}{_ANSI['reset']}"

def _strip_ansi(text):
    return _ANSI_RE.sub("", str(text))

def _vis_len(text):
    return len(_strip_ansi(text))

def _pad_right(text, width):
    pad = max(0, width - _vis_len(text))
    return f"{text}{' ' * pad}"

def _safe(text, encoding=None):
    """Coerce text to something the console can encode; never raise on a
    legacy (e.g. cp1252) terminal even in non-color mode."""
    enc = encoding or getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        return str(text).encode(enc, "replace").decode(enc)
    except (LookupError, UnicodeEncodeError):
        return str(text)

def _unicode():
    try:
        "╭╮╰╯─│█░⠋⠙".encode(getattr(sys.stdout, "encoding", None) or "utf-8")
        return True
    except (LookupError, UnicodeEncodeError):
        return False

def _fit(text, width):
    width = max(0, width)
    s = str(text)
    if "\x1b[" not in s:
        return s[:width]
    out, vis, i = [], 0, 0
    while i < len(s) and vis < width:
        m = _ANSI_RE.match(s, i)
        if m:
            out.append(m.group(0))
            i = m.end()
            continue
        out.append(s[i])
        vis += 1
        i += 1
    if _color_on():
        out.append(_ANSI["reset"])
    return "".join(out)

def _glyphs():
    if _unicode():
        return {
            "tl": "╭", "tr": "╮", "bl": "╰", "br": "╯", "h": "─", "v": "│",
            "full": "█", "empty": "░",
            "ok": "✔", "warn": "!", "dot": "·", "arrow": "›", "tree": "└─",
            "spin": ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"),
        }
    return {
        "tl": "+", "tr": "+", "bl": "+", "br": "+", "h": "-", "v": "|",
        "full": "#", "empty": ".",
        "ok": "[OK]", "warn": "[!]", "dot": "*", "arrow": ">", "tree": "`-",
        "spin": ("|", "/", "-", "\\"),
    }

def _solver_count():
    try:
        from autocrypt.core import REGISTRY
        return len(REGISTRY)
    except Exception:
        return 0

def banner(width=None):
    width = max(1, width or _width())
    g = _glyphs()
    n_solvers = _solver_count()
    meta = f"v{VERSION}" + (f" {g['dot']} {n_solvers} solvers" if n_solvers else "")
    sub = "CTF Crypto Auto-Solver " + g["dot"] + " Best-First Search"
    if width >= 58 and _unicode():
        art = [
            " █████╗ ██╗   ██╗████████╗ ██████╗  ██████╗██████╗ ██╗   ██╗██████╗ ████████╗",
            "██╔══██╗██║   ██║╚══██╔══╝██╔═══██╗██╔════╝██╔══██╗╚██╗ ██╔╝██╔══██╗╚══██╔══╝",
            "███████║██║   ██║   ██║   ██║   ██║██║     ██████╔╝ ╚████╔╝ ██████╔╝   ██║   ",
            "██╔══██║██║   ██║   ██║   ██║   ██║██║     ██╔══██╗  ╚██╔╝  ██╔═══╝    ██║   ",
            "██║  ██║╚██████╔╝   ██║   ╚██████╔╝╚██████╗██║  ██║   ██║   ██║        ██║   ",
            "╚═╝  ╚═╝ ╚═════╝    ╚═╝    ╚═════╝  ╚═════╝╚═╝  ╚═╝   ╚═╝   ╚═╝        ╚═╝   ",
        ]
        if width < 78:
            art = [
                "   ___  __  ____________  ____________  _____  ______",
                "  / _ |/ / / /_  __/ __ \\/ ___/ _ \\ \\/ / _ \\/_  __/",
                " / __ / /_/ / / / / /_/ / /__/ , _/\\  / ___/ / /   ",
                "/_/ |_\\____/ /_/  \\____/\\___/_/|_| /_/_/    /_/    ",
            ]
        lines = [paint(_fit(ln, width), "bold_cyan") for ln in art]
        lines.append(paint(_fit(f" {meta}  {g['h'] * 3}  {sub}", width), "dim"))
        return "\n".join(lines)
    if width >= 40:
        art = [
            "   ___  __  ____________  ____________  _____  ______",
            "  / _ |/ / / /_  __/ __ \\/ ___/ _ \\ \\/ / _ \\/_  __/",
            " / __ / /_/ / / / / /_/ / /__/ , _/\\  / ___/ / /   ",
            "/_/ |_\\____/ /_/  \\____/\\___/_/|_| /_/_/    /_/    ",
        ]
        lines = [paint(_fit(ln, width), "bold_cyan") for ln in art]
        lines.append(paint(_fit(f" {meta}  --  {sub}", width), "dim"))
        return "\n".join(lines)
    return "\n".join([
        paint(_fit(f"AUTOCRYPT {meta}", width), "bold_cyan"),
        paint(_fit(sub, width), "dim"),
    ])

def confidence_bar(value, width=10):
    value = max(0.0, min(1.0, float(value)))
    filled = round(value * width)
    g = _glyphs()
    bar = f"[{g['full'] * filled}{g['empty'] * (width - filled)}] {value:.2f}"
    color = "bold_green" if value >= .75 else "yellow" if value >= .4 else "red"
    return paint(bar, color)

def _meter(value, max_value=8.0, width=10):
    ratio = max(0.0, min(1.0, float(value) / float(max_value or 1.0)))
    filled = round(ratio * width)
    g = _glyphs()
    color = "red" if ratio >= 0.90 else "yellow" if ratio >= 0.65 else "green"
    return paint(g["full"] * filled, color) + paint(g["empty"] * (width - filled), "dim")

def _wrap_lines(lines, width):
    width = max(1, width)
    output = []
    for line in lines:
        s = str(line)
        if not s:
            output.append("")
        elif "\x1b[" in s:
            if _vis_len(s) <= width:
                output.append(s)
            else:
                # Strip ANSI only when an overlong pre-colored line must wrap,
                # so escape codes are never sliced mid-sequence.
                output.extend(textwrap.wrap(_strip_ansi(s), width=width,
                                            break_long_words=True, break_on_hyphens=False) or [""])
        else:
            output.extend(textwrap.wrap(s, width=width,
                                        break_long_words=True, break_on_hyphens=False) or [""])
    return output

def box(title, lines, width=None, color="cyan"):
    width = max(1, width or _width())
    inner = max(1, width - 4)
    contents = _wrap_lines(lines, inner)
    if width < 6:
        return "\n".join(_fit(s, width) for s in [title, *contents])
    g = _glyphs()
    clean_title = _strip_ansi(str(title))
    max_title = max(0, width - 5)
    if len(clean_title) > max_title:
        clean_title = clean_title[:max_title]
    lead = f"{g['tl']}{g['h']} "
    tail_len = max(0, width - len(lead) - len(clean_title) - 2)
    head = (
        paint(lead, color)
        + paint(clean_title, "bold" if _color_on() else color)
        + paint(f" {g['h'] * tail_len}{g['tr']}", color)
    )
    side = paint(g["v"], color)
    rows = [head]
    for line in contents:
        rows.append(f"{side} {_pad_right(line, inner)} {side}")
    rows.append(paint(f"{g['bl']}{g['h'] * (width - 2)}{g['br']}", color))
    return "\n".join(rows)

def _highlight_flag(text, flag_regex=None):
    if not _color_on() or not text:
        return text
    pat = flag_regex if flag_regex is not None else re.compile(r"\w{1,40}\{[^}\r\n]{1,200}\}")
    try:
        return pat.sub(lambda m: paint(m.group(0), "bold_green"), text)
    except Exception:
        return text

def _format_chain(chain):
    s = str(chain)
    if not _color_on() or " -> " not in s:
        return s
    parts = s.split(" -> ")
    styled = [paint(p, "white") if i == len(parts) - 1 else paint(p, "cyan")
              for i, p in enumerate(parts)]
    sep = paint(" -> ", "dim")
    return sep.join(styled)

def format_timing(ctx, elapsed, budget=None):
    parts = [f"Elapsed {elapsed:.2f}s" + (f" / {budget:.0f}s" if budget else "")]
    st = getattr(ctx, "solver_times", None) or {}
    top_t = [(n, dt) for n, dt in sorted(st.items(), key=lambda kv: -kv[1]) if dt >= 0.01][:4]
    if top_t:
        parts.append(" · ".join(f"{n}: {dt:.2f}s" for n, dt in top_t))
    return paint("  " + "  |  ".join(parts), "dim")

def fingerprint_panel(fp, width=None):
    width = max(1, width or _width())
    ent = float(fp.get("entropy", 0.0))
    ent_bar = _meter(ent, 8.0, 10)
    lines = [
        f"{paint('Length :', 'dim')} {fp['length']} bytes   {paint('Charset:', 'dim')} {fp['charset']}",
        f"{paint('Entropy:', 'dim')} {ent:.3f} b/B {ent_bar}   {paint('IC     :', 'dim')} {fp['ic']:.4f}",
    ]
    hyps = fp.get("hypotheses") or []
    if hyps:
        lines.append(paint("Detected encodings (prior):", "dim"))
        for name, prior in hyps[:6]:
            lines.append(f"  {name:<18} {confidence_bar(prior, 8)}")
    else:
        lines.append("Detected encodings (prior): none detected")
    if fp.get("magic"):
        lines.append(f"{paint('Tells  :', 'dim')} " + paint(", ".join(fp["magic"]), "yellow"))
    if fp.get("hashes"):
        lines.append(f"{paint('Hashes :', 'dim')} " + paint(", ".join(fp["hashes"]), "magenta"))
    return box("Fingerprint", lines, width, "cyan")

def empty_panel(status, width=None):
    messages = {
        "TIMEOUT": ("Timed out", [
            "Time budget expired before a result was recovered.",
            "Tip: raise Timeout in Settings (option 4) and try again.",
        ]),
        "TOO_SHORT": ("Input too short to judge", [
            "Not enough text for reliable statistical evidence.",
        ]),
        "SOLVER_FAILED": ("Solver failed", [
            "A solver failed or was cut short, so this result is unreliable.",
        ]),
        "NOT_FOUND": ("No weakness found", [
            "Looks like properly encrypted or random data.",
            "Tip: if you know a key or crib, add it in Settings (option 4).",
        ]),
    }
    title, lines = messages.get(status, messages["NOT_FOUND"])
    color = "yellow" if status in ("TIMEOUT", "TOO_SHORT", "SOLVER_FAILED") else "green"
    return box(title, lines, width, color)

def verdict_banner(results):
    """A compact headline verdict for the ranked results."""
    if not results:
        return ""
    top = results[0]
    conf = float(top.get("confidence", 0.0))
    plain = str(top.get("plaintext", "")).strip()
    if top.get("is_flag") and conf >= 0.80:
        msg = f"[OK] Flag-like result at rank 1 (confidence {conf:.2f})"
        if plain and len(plain) <= 200 and "\n" not in plain:
            return _safe(paint(msg, "bold_green") + "\n  " + paint(plain, "green"), "cp1252")
        return _safe(paint(msg, "bold_green"), "cp1252")
    if conf >= 0.80:
        return _safe(paint(f"[!] Best guess at rank 1 (confidence {conf:.2f})", "bold_yellow"), "cp1252")
    return _safe(paint("[!] Low-confidence candidates only - treat with caution.", "yellow"), "cp1252")

def results_panel(results, width=None, preview_boxes=3, flag_regex=None):
    width = max(1, width or _width())
    inner = max(1, width - 4)
    lines, plaintext_boxes = [], []
    for rank, item in enumerate(results, 1):
        badge = paint(" [FLAG]", "bold_green") if item.get("is_flag") else ""
        rank_lbl = paint(f"#{rank}", "bold_cyan" if rank == 1 else "dim")
        lines.append(f"{rank_lbl} {confidence_bar(item.get('confidence', 0), 10)}{badge}")
        chain = item.get("chain", "")
        if _vis_len("  Chain: " + chain) <= inner:
            lines.append("  " + paint("Chain: ", "dim") + _format_chain(chain))
        else:
            lines.extend("  " + part for part in _wrap_lines(["Chain: " + chain], max(1, inner - 2)))
        reason = item.get("_reason", "")
        if reason:
            color = ("yellow" if reason.startswith(("LOW CONFIDENCE", "Partial solve:"))
                     else "dim")
            lines.extend("  " + paint(part, color) for part in _wrap_lines([reason], max(1, inner - 2)))
        plain = str(item.get("plaintext", ""))
        shown = plain[:2400]
        chunks = _wrap_lines(shown.splitlines() or [""], max(1, width - 6))
        if item.get("is_flag") and _color_on():
            chunks = [_highlight_flag(ch, flag_regex) for ch in chunks]
        if len(plain) > len(shown):
            chunks.append(paint("[preview truncated; save results for full plaintext]", "dim"))
        pcolor = "green" if item.get("is_flag") else "cyan"
        plaintext_boxes.append(box(f"Plaintext #{rank}", chunks, width, pcolor))
    sections = [box(f"Ranked results ({len(results)})", lines, width, "cyan")]
    # By default only preview the top few full plaintexts; the summaries above
    # always list every rank, and "save" writes all of them regardless.
    limit = max(1, preview_boxes)
    sections.extend(plaintext_boxes[:limit])
    if len(plaintext_boxes) > limit:
        sections.append(paint(f"(... {len(plaintext_boxes) - limit} more plaintexts; "
                              "use save to write them all)", "dim"))
    # A higher timeout budget can surface additional lower-ranked candidates
    # (best-first search runs more solvers) — never changes the top result.
    sections.append(paint("Raising the timeout may reveal more lower-ranked candidates "
                          "(never changes the top).", "dim"))
    return "\n".join(sections)

def _valid_regex(pattern):
    try:
        re.compile(pattern, re.DOTALL)
        return True, ""
    except re.error as exc:
        return False, str(exc)

def _tab_completion():
    try:
        import readline
        readline.set_completer(
            lambda t, s: (lambda m: m[s] if s < len(m) else None)(glob.glob(t + "*"))
        )
        readline.parse_and_bind("tab: complete")
    except (ImportError, AttributeError):
        pass

def _settings(settings):
    profiles = ("flag", "token", "readable", "none")
    while True:
        print(box("Settings", [
            f"{paint('1.', 'bold_cyan')} Flag format         : {settings['flag_format']}",
            f"{paint('2.', 'bold_cyan')} Timeout             : {settings['timeout']} seconds",
            f"{paint('3.', 'bold_cyan')} Top-N               : {settings['top']}",
            f"{paint('4.', 'bold_cyan')} Known-plaintext crib: {settings['known_plaintext'] or paint('(none)', 'dim')}",
            f"{paint('5.', 'bold_cyan')} Wordlist            : {settings['wordlist'] or paint('(none)', 'dim')}",
            f"{paint('6.', 'bold_cyan')} Cipher key          : {settings['key'] or paint('(blank = auto-crack)', 'dim')}",
            f"{paint('7.', 'bold_cyan')} Smartblob Identifier: {paint('ON', 'green') if settings.get('smartblob_identifier', True) else paint('OFF', 'yellow')}",
            f"{paint('8.', 'bold_cyan')} Scoring profile     : {settings.get('profile', 'flag')}",
            f"{paint('0.', 'dim')} Back",
        ]))
        try:
            choice = input(paint("Change setting: ", "cyan")).strip().lower()
        except EOFError:
            return False
        if choice in ("0", "b", "back"):
            return True
        try:
            if choice in ("1", "f"):
                value = input("Flag regex: ")
                valid, error = _valid_regex(value)
                if not valid:
                    print(paint(f"Invalid regex: {error}", "red"))
                else:
                    settings["flag_format"] = value
                    settings["flag_format_explicit"] = True
            elif choice in ("2", "t"):
                value = float(input("Timeout seconds: "))
                if value <= 0:
                    raise ValueError("timeout must be positive")
                settings["timeout"] = value
            elif choice in ("3", "n"):
                value = int(input("Top-N: "))
                if value < 0:
                    raise ValueError("top-N must be nonnegative")
                settings["top"] = value
            elif choice in ("4", "k"):
                settings["known_plaintext"] = input("Known plaintext (empty clears): ")
            elif choice in ("5", "w"):
                settings["wordlist"] = input("Wordlist path (empty clears): ").strip()
            elif choice in ("6", "key"):
                settings["key"] = input("Cipher key (empty clears): ").strip()
            elif choice in ("7", "sb"):
                settings["smartblob_identifier"] = not settings.get("smartblob_identifier", True)
                try:
                    from autocrypt import blobidentifier as _bi
                    _bi.save_saved(settings["smartblob_identifier"])
                    print(paint(f"Smartblob Identifier -> "
                                f"{'ON' if settings['smartblob_identifier'] else 'OFF'} (saved)", "green"))
                except Exception:
                    print(paint("Smartblob Identifier toggled (could not persist to disk).", "yellow"))
            elif choice in ("8", "profile", "p"):
                cur = settings.get("profile", "flag")
                nxt = input(f"Profile ({'/'.join(profiles)}) [{cur}]: ").strip().lower()
                if nxt:
                    if nxt not in profiles:
                        raise ValueError(f"choose one of {', '.join(profiles)}")
                    settings["profile"] = nxt
            else:
                print(paint("Choose 0–8.", "yellow"))
        except (ValueError, EOFError) as exc:
            if isinstance(exc, EOFError):
                return False
            print(paint(f"Invalid value: {exc}", "red"))

_HELP = {
    "base16": ("Hex bytes", "48656c6c6f"), "base32": ("RFC 4648 base32", "JBSWY3DP"),
    "base64": ("Base64/base64url", "SGVsbG8="), "base58": ("Bitcoin base58", "JxF12TrwUP45BMd"),
    "base85": ("Base85/ASCII85", "NM&qn"), "url": ("Percent URL encoding", "hello%20world"),
    "binary": ("Eight-bit binary bytes", "01001000 01101001"), "octal": ("Octal byte values", "110 145 154"),
    "decimal": ("Decimal byte values", "72 101 108"), "morse": ("Morse letters/words", ".... . .-.. .-.. ---"),
    "quoted-printable": ("Quoted-printable bytes", "hello=20world"), "a1z26": ("A1Z26 mapping", "8-5-12-12-15"),
    "bacon": ("Bacon A/B groups", "AABBA ABBAA"), "polybius": ("Polybius coordinate pairs", "23 15"),
    "PEM": ("PEM body/base64 extraction", "-----BEGIN PUBLIC KEY-----"), "zlib/gzip": ("Decompress gzip/zlib streams (magic 1f8b / 78)", "789ccb48cdc9c90700062c0215"),
    "reverse": ("Reverse text", "!dlrow olleH"), "caesar": ("All Caesar shifts", "synt{...}"),
    "ROT13": ("ROT13 transformation", "synt{...}"), "ROT47": ("Printable-ASCII ROT47", "w6==@"),
    "atbash": ("Alphabet reversal", "zgyzhs"), "affine": ("Brute-force affine keys", "Ihhwvc swfrcpu"),
    "vigenere-family": ("Vigenere/Beaufort variants", "ciphertext; optional crib"),
    "autokey": ("Autokey, optionally cribbed", "ciphertext + known plaintext"),
    "rail-fence": ("Rail-fence transposition", "Wrivdlaneaedsoee"), "scytale": ("Scytale (route) transposition", "acdtkatawatn"),
    "columnar-transposition": ("Columnar transposition", "TCTWTKDNAAAA"),
    "monoalphabetic-substitution": ("Monoalphabetic substitution (hill-climb)", "gtm psalw jvbxh ybz iseuf bqmv gtm cnor kbd"),
    "playfair": ("Playfair square hill-climb", "BMODZBXDNABEKUDMUIXMMOUVIFABCDEFGHIJKLMNOP"),
    "xor-single-byte": ("Single-byte XOR", "BOFFE"),
    "xor-repeating": ("Repeating-key XOR", "1e2b2027... (hex bytes)"),
    "known-plaintext-XOR": ("XOR crib recovery", "ciphertext + --known-plaintext"),
    "many-time-pad": ("Crib-drag multiple hex ciphertexts", "hex-cipher-1\\nhex-cipher-2"),
    "JWT": ("Decode JWT; try none/HS256 wordlist", "header.payload.signature"),
    "hash-identification": ("Identify/crack hash with wordlist", "5ebe2294ecd0e0f08eab7690d2a6ee69"),
    "RSA": ("Small-e, factoring, related attacks (optional p/q/d)", "n=...,e=3,c=..."),
}

_HELP.update({
    "3des-key": ("Triple-DES with a known key", "key=... hex ciphertext"),
    "RSA-dp-leak": ("RSA dp/dq leak to factor n", "n=..., c=..., dp=..."),
    "RSA-extra": ("RSA extra-information attacks", "n=..., e=..., c=..., extra bits"),
    "RSA-related-message": ("RSA related-message (Franklin-Reiter)", "two (n,c) pairs, related m"),
    "RSA-shared-prime": ("RSA shared-prime gcd(n_i,n_j)", "n1=..., n2=..., c1=..., c2=..."),
    "RSA-sum-leak": ("RSA p+q leak", "n=..., s=p+q, c=..."),
    "a1z26-hex": ("A1Z26 hex index values", "08 05 0c 0c 0f"),
    "adfgvx": ("ADFGVX cipher", "ADFGVX pairs + key square"),
    "aes-key": ("AES-CBC/CTR with a provided key", "key=... iv=... hex ciphertext"),
    "aes-known-key": ("AES decrypt with known key+mode", "key hex + IV hex + ciphertext"),
    "appended-data": ("Extract trailing/appended bytes", "file with a hidden tail"),
    "b16-shift-vigenere": ("Base16 + shift-vigenere combo", "hex text + vigenere shift"),
    "base-variants": ("Decode base32/base64 variants (base32hex, Crockford, swapcase/reversed base64)", "mixed base32hex or case-shifted base64 text"),
    "base36": ("Base36 decode", "zz12abc"),
    "base36-caesar": ("Base36 + Caesar double encode", "base36 digits then letter shift"),
    "base45": ("Base45 decode", "GG%UTJ"),
    "base62": ("Base62 decode", "7Rjk3q"),
    "base91": ("Base91 decode", "RJ0DWi0"),
    "base92": ("Base92 decode", "X=~!w"),
    "baudot-ita2": ("Baudot/ITA2 decode", "5-bit codes or symbol shells"),
    "beaufort": ("Beaufort cipher", "ciphertext in plain letters"),
    "bifid": ("Bifid cipher", "polybius-encoded text"),
    "binary-strings": ("Extract printable string runs / flag-like text embedded in binary data", "binary blob containing readable text"),
    "block-transposition": ("Block transposition", "text reordered in blocks"),
    "blowfish-key": ("Blowfish with a known key", "key=... hex ciphertext"),
    "braille": ("Braille six-bit encoding", "⠓⠕⠕⠕⠙"),
    "brainfuck": ("Brainfuck interpreter", "+[----->+++<]>++.+."),
    "byte-transforms": ("Byte rol/ror/add/sub transforms", "binary blob; transform guessing"),
    "bytes-literal": ("Python bytes literal parse", "b'\\x48\\x69'"),
    "carved-file": ("Carve an embedded file signature", "header magic + trailer"),
    "chacha20-key": ("ChaCha20 with known key/nonce", "key hex + nonce + ciphertext"),
    "columnar-brute": ("Columnar transposition brute force", "transposed text; key search"),
    "crt": ("Chinese Remainder Theorem combine", "congruences x mod m"),
    "custom-alphabet-base": ("Custom-alphabet base decode", "alphabet string + value"),
    "decimal-ascii": ("Decimal ASCII codes", "72 101 108 108 111"),
    "des-key": ("DES with a known key", "key=... hex ciphertext"),
    "dh-dlp": ("Diffie-Hellman discrete log", "g, p, A, B"),
    "diffie-hellman-xor": ("DH + XOR keystream", "g, p, public, XORed ciphertext"),
    "discrete-log": ("Discrete log g^x=h mod p", "g=..., p=..., h=..."),
    "dlp-composite-smooth": ("DLP with smooth composite modulus", "g, h, n with small factors"),
    "dna-2bit": ("DNA 2-bit encoding", "ACGT sequence"),
    "docx-text": ("DOCX text extraction", "package zip bytes"),
    "dsa-nonce-reuse": ("Recover DSA private key from nonce (k) reuse", "q=... r=... s1=... s2=... h1=... h2=..."),
    "ebcdic": ("EBCDIC decode", "EBCDIC bytes to ASCII"),
    "ecb-detect": ("Detect ECB repeated blocks", "16-byte block repeats"),
    "ecb-repeated-blocks": ("ECB repeated-block analysis", "ciphertext 16-byte blocks"),
    "ecdlp": ("Elliptic-curve DLP small order", "curve params + point"),
    "ecdsa-nonce-reuse": ("ECDSA k-reuse to private key", "(r,s) pairs"),
    "elliptic-curve-dlog": ("Elliptic-curve discrete log", "p, a, b, G, Q"),
    "enigma-m3": ("Enigma M3 settings", "rotors + plugboard ciphertext"),
    "extra-encodings": ("Miscellaneous encodings", "unusual encoded text"),
    "fernet-key": ("Fernet token with key", "key + token"),
    "flag-body-decode": ("Decode a flag body payload", "flag{...} inner encoding"),
    "four-square": ("Four-square cipher over built-in key squares", "ciphertext letters only (e.g. XKQYWVBLCDPG)"),
    "franklin-reiter": ("Franklin-Reiter related messages", "two ciphertexts, same n"),
    "gray-code": ("Gray-code decode", "gray bitstring"),
    "gronsfeld": ("Gronsfeld cipher (numeric key recovered automatically)", "ciphertext letters only"),
    "hash-crack": ("Identify/crack a hash with wordlist", "md5/sha1 hash hex"),
    "hex+rot13": ("Hex then ROT13", "hex bytes -> ROT13 text"),
    "hex-in-text": ("Hex tokens inside text", "text with 0xff.. tokens"),
    "hex-le": ("Little-endian hex bytes", "DE AD BE EF reversed"),
    "hill-2x2": ("Hill cipher 2x2 (key brute-forced)", "ciphertext letters only (even length)"),
    "hill3-crib": ("Hill 3x3 with crib", "9-letter known plaintext"),
    "hint-caesar": ("Caesar decrypt using an explicit shift marker", "shift=13\\nfrperg"),
    "hint-keystream-xor": ("Keystream XOR using a provided keystream marker", "keystream_hex=0x..\\nct=0x.."),
    "hint-secret-xor": ("Repeating-key XOR using a hint secret marker", "secret_bytes=0x..\\nct=0x.."),
    "hint-vigenere": ("Vigenere decrypt using the key_bytes marker", "key_bytes=0x6c656d6f6e\\n(hex ciphertext)"),
    "html-entities": ("HTML entity decode", "&#72;&#105;"),
    "image-metadata": ("Image EXIF/metadata extraction (flag-like strings found in metadata)", "full PNG/JPEG image"),
    "integer-to-bytes": ("Integer/bigint to bytes", "large decimal int"),
    "keyboard-shift": ("Keyboard-layout shift", "shifted-typing text"),
    "lcg-recover": ("LCG parameter recovery", ">=6 consecutive outputs"),
    "lcg-recovery": ("LCG recovery", "consecutive outputs"),
    "lfsr-known-fields": ("LFSR with known taps/init", "ciphertext + fields"),
    "lfsr-known-plaintext": ("LFSR keystream from plaintext", "ciphertext + known PT"),
    "linear-recurrence-hash-xor": ("G2-style Python source: linear recurrence + hash + XOR-decrypt flag", "challenge source with ENCRYPTED_FLAG"),
    "lsb-steganography": ("LSB steganography in PNG images", "PNG image bytes"),
    "merkle-hellman": ("Merkle-Hellman knapsack", "pubkey + ciphertext"),
    "mt19937-predict": ("MT19937 state recovery", "624 consecutive 32-bit outputs"),
    "multi-base64": ("Nested base64 layers", "repeated Base64"),
    "nato-phonetic": ("NATO phonetic-alphabet decode", "Alpha Bravo Charlie Delta Echo"),
    "new-caesar-b16": ("New-Caesar b16 (shift over 16-letter alphabet)", "abcdefghijklmnop"),
    "nihilist": ("Nihilist cipher (Polybius + additive key)", "342 568 432 678 123 456"),
    "ook": ("Ook! esolang decode (to brainfuck)", "Ook. Ook. Ook! Ook?"),
    "pdf-text": ("PDF text extraction", "PDF stream bytes"),
    "porta": ("Porta cipher (recovers key)", "HPMSSGRJPLQGPRQGO"),
    "punycode": ("Punycode/IDN hostname decode", "xn--bcher-kva"),
    "qr-code": ("QR code decode", "QR image bytes"),
    "radix-ascii": ("Interpret numbers in any base (2..36) as ASCII bytes", "72 101 108 108 111"),
    "rc4": ("RC4 with candidate key", "key guess + ciphertext"),
    "rc4-key": ("RC4 given key", "key=... ciphertext"),
    "reverse-each-word": ("Reverse letters per word", "olleh dlrow"),
    "reverse-words": ("Reverse word order", "world hello"),
    "reversed-text": ("Overall text reversal", "!dlrow olleH"),
    "rot-n-brute": ("Brute-force all ROT-N shifts", "Uryyb Jbeyq"),
    "rot18": ("ROT18 (ROT13 letters + ROT5 digits)", "Uryyb 12345"),
    "rot5": ("ROT5 digits", "12345 -> 67890"),
    "rsa-dp-dq-leak": ("RSA dp/dq CRT leak", "p, dp, dq, c"),
    "sample-keystream-xor": ("Sample keystream XOR", "keystream snippet + ciphertext"),
    "straddling-checkerboard": ("Straddling checkerboard", "digit rows; ciphertext"),
    "substitution-wordlist": ("Substitution with wordlist", "ciphertext + dictionary"),
    "t9-phone": ("Decode T9 multi-tap phone keypad numbers", "44 33 555 555 666"),
    "tap-code": ("Decode tap code (Polybius 5x5) from digit pairs", "12 15 31 24"),
    "trifid": ("Crack Trifid cipher (cube auto-guessed)", "ciphertext letters only"),
    "two-symbol-binary": ("Two-symbol encoding", "AB AAB ABB..."),
    "unicode-escapes": ("Decode Unicode escape sequences (\\u, \\x, %u, &#…)", "\\u0048\\u0069"),
    "uuencode": ("uuencode decode", "begin ... end"),
    "vigenere-brute": ("Vigenere IC brute force", "30+ letters"),
    "vigenere-dictionary": ("Vigenere with a dictionary-searched key", "ciphertext (dictionary key searched)"),
    "wav-lsb": ("WAV LSB stego", "WAV PCM samples"),
    "whitespace-stego": ("Zero-width/whitespace stego", "invisible chars"),
    "xor-literal-pads": ("XOR literal pad guessing", "ciphertext + pad strings"),
    "xor-short": ("Short repeating-key XOR", "short key guess"),
    "z85": ("Z85 (ZeroMQ) decode", "Z85 symbol stream"),
    "zip-archive": ("ZIP archive listing/extract", "PK.. archive bytes"),
})

def _help(query=""):
    import autocrypt.solvers  # noqa: F401
    from autocrypt.core import REGISTRY
    q = query.strip().lower()
    items = []
    for x in sorted(REGISTRY, key=lambda s: s.name.lower()):
        desc, ex = _HELP.get(x.name, ("Registered solver.", "unknown ciphertext"))
        if q and q not in x.name.lower() and q not in desc.lower():
            continue
        items.append(f"{paint(f'{x.name:<28}', 'cyan')} {desc} {paint(f'(e.g. {ex})', 'dim')}")
    title = f"Solver help ({len(items)} shown)" if not q else f"Solver help: '{q}' ({len(items)} matches)"
    if not items:
        items = [paint("No solvers matched your filter.", "yellow")]
    print(box(title, items, color="cyan"))

def _save(results):
    try:
        path = input("Save path (.txt or .json): ").strip()
    except EOFError:
        return
    if not path:
        return
    public = [{k: row[k] for k in ("chain", "plaintext", "confidence", "is_flag")}
              for row in results]
    try:
        out = Path(path).expanduser()
        # Auto-create missing parent directories instead of failing.
        if out.parent and not out.parent.exists():
            try:
                out.parent.mkdir(parents=True, exist_ok=True)
            except OSError:
                pass  # surfaced below by write_text
        if out.suffix.lower() == ".json":
            out.write_text(json.dumps(public, ensure_ascii=False, indent=2) + "\n",
                           encoding="utf-8")
        else:
            text = "\n\n".join(
                f"{i}. {row['chain']}\nConfidence: {row['confidence']:.2f}"
                f"{' FLAG' if row['is_flag'] else ''}\n{row['plaintext']}"
                for i, row in enumerate(results, 1))
            out.write_text(text + "\n", encoding="utf-8")
        print(paint(f"Saved full results to {path}", "green"))
    except OSError as exc:
        print(paint(f"Could not save: {exc}", "red"))

def _solve(data, settings, params=""):
    import autocrypt
    from autocrypt.failures import DEFAULT_FILE
    active = ["starting"]
    stop = threading.Event()
    tty = bool(getattr(sys.stdout, "isatty", lambda: False)())
    g = _glyphs()
    budget = float(settings.get("timeout", 20.0))
    nb = settings.get("node_budget")

    def progress(name):
        active[0] = name or "searching"

    def animate():
        start = time.monotonic()
        frames = g["spin"]
        i = 0
        while not stop.wait(0.10):
            elapsed = time.monotonic() - start
            tail = f"budget {nb} nodes" if nb else f"{elapsed:4.1f}s / {budget:.0f}s"
            raw = f" {frames[i % len(frames)]} Solving: {active[0]}  ({tail})"
            line = _fit(raw, _width())
            prefix = "\r\033[2K" if _color_on() else "\r"
            sys.stdout.write(prefix + paint(line, "cyan"))
            sys.stdout.flush()
            i += 1

    thread = None
    if tty:
        thread = threading.Thread(target=animate, daemon=True)
        thread.start()
    try:
        # Smartblob switch precedence (CLI > env > saved > default) must hold
        # from the UI too: pass smartblob=None so resolve_enabled consults the
        # env var, then the saved setting. Only fall back to the in-memory
        # toggle when no saved value could be read (e.g. persistence unavailable).
        _sb_saved = None
        try:
            from autocrypt import blobidentifier as _bi
            _sb_saved = _bi.load_saved()
        except Exception:
            _sb_saved = None
        _use_inmem = _sb_saved is None
        return autocrypt.solve_data(
            data, flag_format=settings["flag_format"], timeout=settings["timeout"],
            top=settings["top"], known_plaintext=settings["known_plaintext"],
            wordlist_path=settings["wordlist"], params=params,
            progress_callback=progress, flag_format_explicit=settings["flag_format_explicit"],
            key=settings.get("key", ""),
            profile=settings.get("profile", "flag"),
            node_budget=settings.get("node_budget"),
            smartblob=(settings.get("smartblob_identifier") if _use_inmem else None),
            smartblob_source=("ui settings" if _use_inmem else ""),
            failure_log_path=DEFAULT_FILE,
        )
    finally:
        if thread:
            stop.set()
            thread.join()
            clear = "\r\033[2K" if _color_on() else ("\r" + " " * _width() + "\r")
            sys.stdout.write(clear)
            sys.stdout.flush()

def _show(data, settings, params=""):
    _t0 = time.monotonic()
    fp, results, ctx = _solve(data, settings, params)
    _elapsed = time.monotonic() - _t0
    print(fingerprint_panel(fp))
    verdict = verdict_banner(results)
    if verdict:
        print(verdict)
    for f in dict.fromkeys(ctx.findings):
        print(paint("  Finding: " + f, "yellow"))
    for f in dict.fromkeys(ctx.failures):
        print(paint("  Solver failure: " + f, "red"))
    if results:
        flag_re = None
        try:
            flag_re = re.compile(settings["flag_format"], re.DOTALL)
        except re.error:
            pass
        print(results_panel(results, flag_regex=flag_re))
        # Phase 7: for RSA recoveries, also show the raw bytes as hex/byte
        # counts so non-printable or binary plaintexts are still inspectable.
        for r in results:
            if r.get("chain", "").startswith("RSA"):
                pt = r.get("plaintext", "")
                try:
                    raw = pt.encode("utf-8", "replace")
                except Exception:
                    raw = b""
                if raw:
                    print(paint(f"  RSA bytes ({len(raw)}): {raw.hex()}", "dim"))
    else:
        print(empty_panel(results.status))
    print(format_timing(ctx, _elapsed, settings["timeout"]))
    return results

def _paste():
    print(paint("Paste ciphertext; finish with an empty line or Ctrl-D.", "dim"))
    lines = []
    while True:
        try:
            line = input()
        except EOFError:
            break
        if not line:
            break
        lines.append(line)
    return "\n".join(lines).encode("utf-8")

def _rsa_num(prompt, required):
    """Read one RSA numeric field as a decimal string. Auto-detects hex."""
    while True:
        v = input(prompt).strip().replace(" ", "").replace("_", "")
        if not v:
            if required:
                print(paint("Required.", "yellow"))
                continue
            return ""
        try:
            if v.lower().startswith("0x"):
                return str(int(v, 16))
            if any(c in "abcdefABCDEF" for c in v) and all(
                    c in "0123456789abcdefABCDEF" for c in v):
                return str(int(v, 16))
            int(v, 10)  # validate decimal
            return v
        except ValueError:
            print(paint(f"Not a valid number: {v}", "red"))


_RSA_KEY_ALIASES = {
    "modulus": "n", "exponent": "e",
    "cyphertext": "c", "ciphertext": "c", "cypher": "c", "cipher": "c",
    "encrypted": "c", "message": "c", "msg": "c", "ct": "c", "enc": "c",
    "priv": "d", "private": "d", "private_exponent": "d",
}


def _rsa_value_to_decimal(v):
    """Validate/normalize one RSA value as a decimal string (auto-detects hex:
    0x prefix or any [a-f] digit implies hex). Returns '' when unusable."""
    v = v.strip().replace(" ", "").replace("_", "")
    if not v:
        return ""
    try:
        if v.lower().startswith("0x"):
            return str(int(v, 16))
        if any(c in "abcdefABCDEF" for c in v) and all(
                c in "0123456789abcdefABCDEF" for c in v):
            return str(int(v, 16))
        int(v, 10)
        return v
    except ValueError:
        return ""


def _parse_rsa_spec(text):
    """Parse n/e/c/p/q/d key=value pairs from multi-line / comma / semicolon
    text. Returns (fields, unrecognized)."""
    fields = {}
    unknown = []
    for raw in re.split(r"[\n,;]+", text):
        line = raw.strip()
        if not line:
            continue
        m = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*(.+)", line)
        if not m:
            unknown.append(line)
            continue
        key = m.group(1).lower()
        k = _RSA_KEY_ALIASES.get(key, key)
        if k in ("n", "e", "c", "p", "q", "d"):
            dv = _rsa_value_to_decimal(m.group(2))
            if dv:
                fields[k] = dv
            else:
                unknown.append(line)
        else:
            unknown.append(line)
    return fields, unknown


def _rsa_input():
    """Phase 7 RSA mode: paste a labeled spec (multi-line or comma-separated)."""
    print(paint(
        "RSA mode — paste parameters as n=..., e=..., c=... lines "
        "(optional p=..., q=..., d=...). Finish with a blank line.", "dim"))
    lines = []
    while True:
        try:
            line = input()
        except EOFError:
            break
        if not line.strip():
            break
        lines.append(line)
    text = "\n".join(lines)
    if not text.strip():
        print(paint("No input; returning to the menu.", "yellow"))
        return None, None
    fields, unknown = _parse_rsa_spec(text)
    for u in unknown:
        print(paint(f"Unrecognized/unusable line (skipped): {u!r}", "red"))

    if "n" not in fields:
        v = _rsa_num("n: ", True)
        if v:
            fields["n"] = v
    if "c" not in fields:
        v = _rsa_num("c: ", True)
        if v:
            fields["c"] = v
    if "e" not in fields and "d" not in fields:
        v = _rsa_num("e: (or provide d) ", False)
        if v:
            fields["e"] = v
        elif "d" not in fields:
            print(paint("Need either e or d to decrypt.", "red"))
            return None, None

    if "p" not in fields:
        v = _rsa_num("p: (blank to skip) ", False)
        if v:
            fields["p"] = v
    if "q" not in fields:
        v = _rsa_num("q: (blank to skip) ", False)
        if v:
            fields["q"] = v
    if "d" not in fields:
        v = _rsa_num("d: (blank to skip) ", False)
        if v:
            fields["d"] = v

    echo = [f"{k}=<{len(fields[k])} digits>" for k in ("n", "e", "c", "p", "q", "d") if k in fields]
    print(paint("Parsed RSA parameters: " + ", ".join(echo), "green"))
    spec = ",".join(f"{k}={fields[k]}" for k in ("n", "e", "c", "p", "q", "d") if k in fields)
    return spec, spec.encode()

_DEMO_SAMPLE = b"NjE2MzYxNjQ2NTZkNzk3YjY2NzI2OTY1NmU2NDZjNzk1ZjZkNmY2NDY1NWY2ZjZiN2Q="


def _copy_text(text):
    """Best-effort clipboard copy via OSC 52 plus native clipboard tools."""
    import base64
    import subprocess
    data = str(text).encode("utf-8", "replace")
    b64 = base64.b64encode(data).decode("ascii")
    if len(b64) < 60_000 and getattr(sys.stdout, "isatty", lambda: False)():
        try:
            sys.stdout.write(f"\033]52;c;{b64}\a")
            sys.stdout.flush()
        except OSError:
            pass
    for cmd in (["pbcopy"], ["wl-copy"], ["xclip", "-selection", "clipboard"],
                ["xsel", "--clipboard", "--input"], ["clip"]):
        if shutil.which(cmd[0]):
            try:
                subprocess.run(cmd, input=data, check=True, timeout=2,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return f"Copied to clipboard ({cmd[0]})."
            except Exception:
                continue
    return "Sent clipboard copy sequence (OSC 52)."


def _print_hex_preview(text, width=None):
    data = str(text).encode("utf-8", "replace")
    bpr = 16 if (width or _width()) >= 72 else 8
    rows = []
    for off in range(0, min(len(data), bpr * 24), bpr):
        chunk = data[off:off + bpr]
        hx = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        rows.append(f"{paint(f'{off:04x}', 'dim')}  {hx:<{bpr * 3 - 1}}  {paint(asc, 'cyan')}")
    if len(data) > bpr * 24:
        rows.append(paint(f"... ({len(data) - bpr * 24} more bytes)", "dim"))
    print(box(f"Hex preview ({len(data)} bytes)", rows or ["(empty)"], width, "cyan"))


def _print_explain(chain, width=None):
    g = _glyphs()
    try:
        from autocrypt.explain import explain_chain
        steps = list(explain_chain(chain))
    except Exception:
        steps = []
    if not steps:
        steps = ["No step-by-step explanation available for this chain."]
    lines = [paint("Chain: ", "dim") + _format_chain(chain)]
    lines.extend(f"  {paint(g['tree'], 'dim')} {s}" for s in steps)
    print(box("How it was solved", lines, width, "cyan"))


def _print_history(history, width=None):
    if not history:
        print(box("Recent solves", [paint("No solves yet in this session.", "dim")], width, "cyan"))
        return
    g = _glyphs()
    lines = []
    for i, rec in enumerate(reversed(history[-10:]), 1):
        tag = paint("[FLAG]", "bold_green") if rec["is_flag"] else paint(f"[{rec['status']}]", "cyan")
        lines.append(f"{paint(f'{i}.', 'dim')} {rec['time']}  {tag}  {rec['preview']}  "
                     + paint(f"({rec['elapsed']:.2f}s)", "dim"))
        if rec.get("chain"):
            lines.append(paint(f"     {g['tree']} {rec['chain']}", "dim"))
    print(box(f"Recent solves ({len(history)})", lines, width, "cyan"))


def _looks_like_rsa(text):
    fields, _ = _parse_rsa_spec(text)
    if "n" in fields and "c" in fields and ("e" in fields or "d" in fields):
        return ",".join(f"{k}={fields[k]}" for k in ("n", "e", "c", "p", "q", "d") if k in fields)
    return ""


def _post_solve(results, settings):
    while True:
        print(paint("Next: [1] solve  [2] re-run top  [3] save  [4] settings  [5] quit  "
                    "[c] copy  [e] explain  [x] hex", "dim"))
        try:
            choice = input(paint("> ", "bold_cyan")).strip().lower()
        except EOFError:
            return "quit"
        if choice in ("1", "s", "solve"):
            return "menu"
        if choice in ("2", "r", "rerun"):
            return ("rerun", results[0]["plaintext"].encode("utf-8")) if results else "menu"
        if choice in ("3", "w", "save"):
            _save(results)
        elif choice in ("4", "settings"):
            if not _settings(settings):
                return "quit"
        elif choice in ("5", "q", "quit"):
            return "quit"
        elif choice in ("c", "copy"):
            if results:
                print(paint(_copy_text(results[0]["plaintext"]), "green"))
            else:
                print(paint("Nothing to copy.", "yellow"))
        elif choice in ("e", "explain"):
            if results:
                _print_explain(results[0].get("chain", ""))
            else:
                print(paint("No result to explain.", "yellow"))
        elif choice in ("x", "hex"):
            if results:
                _print_hex_preview(results[0]["plaintext"])
            else:
                print(paint("No result to inspect.", "yellow"))
        else:
            print(paint("Choose 1–5, or c/e/x.", "yellow"))

def _status_line(settings):
    g = _glyphs()
    sep = f" {g['dot']} "
    parts = [
        f"timeout {settings['timeout']:g}s",
        f"top {settings['top']}",
        f"profile {settings.get('profile', 'flag')}",
        f"key {settings['key'] or 'auto'}",
        f"smartblob {'ON' if settings.get('smartblob_identifier', True) else 'OFF'}",
    ]
    return paint("  " + sep.join(parts), "dim")

def interactive(force_tui=None):
    if force_tui:
        from autocrypt.tui import run_tui
        return run_tui()
    if os.name == "nt":
        try:
            os.system("")
            import colorama
            colorama.just_fix_windows_console()
        except (ImportError, AttributeError):
            pass
    settings = {
        "flag_format": r"\w{1,40}\{.*?\}",
        "flag_format_explicit": False,
        "timeout": 20.0,
        "top": 5,
        "known_plaintext": "",
        "wordlist": "",
        "key": "",
        "profile": "flag",
        "node_budget": None,
        "smartblob_identifier": True,
    }
    # Phase 7: persist the Smartblob Identifier switch across runs.
    try:
        from autocrypt import blobidentifier as _bi
        _sv = _bi.load_saved()
        if _sv is not None:
            settings["smartblob_identifier"] = _sv
    except Exception:
        pass
    last = {}
    history = []
    first_menu = True
    print(banner())
    _tab_completion()
    while True:
        print(_status_line(settings))
        print(box("Main menu", [
            f"{paint('[1/p]', 'bold_cyan')} Paste ciphertext         {paint('[4/s]', 'bold_cyan')} Settings",
            f"{paint('[2/f]', 'bold_cyan')} Load from file           {paint('[5/h]', 'bold_cyan')} Solver help / search",
            f"{paint('[3/r]', 'bold_cyan')} RSA mode (n, e, c)       {paint('[6/q]', 'bold_cyan')} Quit",
            f"{paint('[7/m]', 'bold_cyan')} Smart search (budget)    {paint('[d]', 'bold_cyan')} Sample  {paint('[l]', 'bold_cyan')} History",
        ]))
        if first_menu:
            print(paint("  Tip: You can also paste ciphertext or a file path directly below.", "dim"))
            first_menu = False
        try:
            raw_choice = input(paint("Select 1–7 (or letter): ", "cyan")).strip()
        except EOFError:
            return 0
        except KeyboardInterrupt:
            try:
                quit_now = input("\nQuit autocrypt? [y/N] ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                return 0
            if quit_now in ("y", "yes"):
                return 0
            continue
        choice = raw_choice.lower()
        try:
            params = ""
            if choice in ("1", "p"):
                data = _paste()
                if not data.strip():
                    print(paint("No input entered.", "yellow"))
                    continue
                settings["node_budget"] = None
                text_in = data.decode("utf-8", "ignore").strip()
                cand_path = os.path.expanduser(text_in.strip("'\""))
                if "\n" not in cand_path and os.path.isfile(cand_path):
                    import autocrypt.challenge as challenge
                    try:
                        data, notes, source = challenge.load([cand_path])
                        print(paint(f"Detected file path -> loaded {source or cand_path}", "green"))
                        for n in notes:
                            print(paint("Challenge: " + n, "yellow"))
                        last.update(notes=notes, source=source)
                    except (OSError, ValueError) as exc:
                        print(paint(f"Cannot load file: {exc}", "red"))
                        continue
                else:
                    rsa_spec = _looks_like_rsa(text_in)
                    if rsa_spec:
                        params = rsa_spec
                        data = rsa_spec.encode("utf-8")
                        print(paint("Detected RSA parameters -> running RSA attacks.", "green"))
                    else:
                        try:
                            key_in = input("Optional cipher key (blank = auto-crack): ").strip()
                            if key_in:
                                settings["key"] = key_in
                        except EOFError:
                            pass
                    last.update(notes=[], source="")
            elif choice in ("2", "f"):
                settings["node_budget"] = None
                import shlex
                import autocrypt.challenge as challenge
                raw = input("File path(s) — data .txt and/or challenge .py (space-separated): ").strip()
                try:
                    data, notes, source = challenge.load(shlex.split(raw))
                except (OSError, ValueError) as exc:
                    print(paint(f"Cannot load file: {exc}", "red"))
                    continue
                last.update(notes=notes, source=source)
                for n in notes:
                    print(paint("Challenge: " + n, "yellow"))
            elif choice in ("3", "r"):
                settings["node_budget"] = None
                params, data = _rsa_input()
                if data is None:
                    continue
            elif choice in ("4", "s"):
                if not _settings(settings):
                    return 0
                continue
            elif choice in ("5", "h"):
                try:
                    q = input(paint("Filter solvers (blank = all): ", "dim")).strip()
                except EOFError:
                    q = ""
                _help(q)
                continue
            elif choice in ("6", "q"):
                return 0
            elif choice in ("7", "m"):
                try:
                    nb = input("Node budget (iterations; blank = 2500): ").strip()
                except EOFError:
                    nb = ""
                settings["node_budget"] = int(nb) if nb.isdigit() else 2500
                data = _paste()
                try:
                    key_in = input("Optional cipher key (blank = auto-crack): ").strip()
                    if key_in:
                        settings["key"] = key_in
                except EOFError:
                    pass
                last.update(notes=[], source="")
            elif choice in ("d", "demo"):
                settings["node_budget"] = None
                data = _DEMO_SAMPLE
                print(paint("Running built-in sample (Base64 -> Hex -> Flag)...", "dim"))
                last.update(notes=[], source="demo")
            elif choice in ("l", "history"):
                _print_history(history)
                continue
            else:
                # Smart fallback: if the user pasted a file path or ciphertext right
                # at the main menu prompt, solve it immediately!
                cand_path = os.path.expanduser(raw_choice.strip("'\""))
                if cand_path and os.path.isfile(cand_path):
                    import autocrypt.challenge as challenge
                    try:
                        data, notes, source = challenge.load([cand_path])
                        print(paint(f"Loaded file: {source or cand_path}", "green"))
                        last.update(notes=notes, source=source)
                    except (OSError, ValueError) as exc:
                        print(paint(f"Cannot load file: {exc}", "red"))
                        continue
                elif len(raw_choice) >= 6:
                    rsa_spec = _looks_like_rsa(raw_choice)
                    if rsa_spec:
                        params = rsa_spec
                        data = rsa_spec.encode("utf-8")
                        print(paint("Detected RSA parameters -> running RSA attacks.", "green"))
                    else:
                        data = raw_choice.encode("utf-8")
                    settings["node_budget"] = None
                    last.update(notes=[], source="")
                else:
                    print(paint("Choose 1–7 (or d for sample, l for history).", "yellow"))
                    continue
            while True:
                try:
                    _t0 = time.monotonic()
                    results = _show(data, settings, params)
                    _dt = time.monotonic() - _t0
                    last.update(data=data, results=results)
                    if results:
                        top = results[0]
                        pv = str(top.get("plaintext", "")).replace("\n", " ").strip()[:48]
                        history.append({
                            "time": time.strftime("%H:%M"),
                            "status": getattr(results, "status", "FOUND"),
                            "is_flag": bool(top.get("is_flag")),
                            "chain": top.get("chain", ""),
                            "preview": pv,
                            "elapsed": _dt,
                        })
                    else:
                        history.append({
                            "time": time.strftime("%H:%M"),
                            "status": getattr(results, "status", "NOT_FOUND"),
                            "is_flag": False,
                            "chain": "",
                            "preview": f"(no match — {getattr(results, 'status', 'NOT_FOUND')})",
                            "elapsed": _dt,
                        })
                except KeyboardInterrupt:
                    print(paint("\nSolve cancelled; returning to the menu.", "yellow"))
                    break
                action = _post_solve(results, settings)
                if action == "quit":
                    return 0
                if action == "menu":
                    break
                _, data = "rerun", action[1]
                params = ""
        except EOFError:
            return 0
        except KeyboardInterrupt:
            print(paint("\nCancelled; returning to the menu.", "yellow"))
        except Exception as exc:
            print(paint(f"Error: {exc}", "red"))
