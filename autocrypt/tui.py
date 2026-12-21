"""Claude Code-style interactive terminal UI for autocrypt (stdlib-only).

Open, conversational, mouse-clickable workspace:
- Scrollable transcript stream (welcome card, user entries, live tool steps,
  accented answer cards with clickable inline action buttons)
- Always-ready rounded bottom input composer (type or Ctrl+V paste anything,
  drop a file path, paste RSA n/e/c params, or type '/' for commands)
- Floating clickable slash-command palette above the input bar
- Clickable bottom status pills (time limit, answer style, known key, clear)
- Full SGR mouse click & wheel support alongside keyboard shortcuts
- Alternate screen buffer restored cleanly on exit / Ctrl+C
"""
from __future__ import annotations

import base64
import glob
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import textwrap
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from ._version import __version__ as VERSION
from . import ui

ENTER_ALT = "\033[?1049h\033[?25l\033[?2004h\033[?1000h\033[?1006h"
EXIT_ALT = "\033[?1006l\033[?1000l\033[?2004l\033[?25h\033[?1049l"
HOME_POS = "\033[H"
CLR_EOL = "\033[K"

# Claude Code-inspired restrained warm-cyan / slate / emerald palette
_ACCENT = "\033[38;5;209m"      # warm terracotta/coral accent
_ACCENT_BOLD = "\033[1;38;5;209m"
_SOFT_CYAN = "\033[38;5;81m"
_SOFT_GREEN = "\033[38;5;114m"
_GREEN_BOLD = "\033[1;38;5;114m"
_MUTED = "\033[38;5;244m"
_BORDER = "\033[38;5;240m"
_USER_BG = "\033[48;5;236m\033[97m"
_CHIP = "\033[48;5;237m\033[38;5;252m"
_CHIP_GREEN = "\033[48;5;22m\033[38;5;157m"
_PALETTE_SEL = "\033[48;5;238m\033[1;97m"
_RESET = "\033[0m"

PROFILES = ("flag", "token", "readable", "none")
PROFILE_LABELS = {
    "flag": "Flag",
    "token": "Code",
    "readable": "Readable",
    "none": "Any",
}
TIMEOUT_PRESETS = (5.0, 10.0, 20.0, 30.0, 60.0, 120.0)

DEMO_SAMPLE = b"NjE2MzYxNjQ2NTZkNzk3YjY2NzI2OTY1NmU2NDZjNzk1ZjZkNmY2NDY1NWY2ZjZiN2Q="

SLASH_COMMANDS = [
    ("/demo",    "Try a sample puzzle right now"),
    ("/open",    "Decode a file, image, audio, or .py challenge"),
    ("/rsa",     "Show RSA parameter guide (n, e, c)"),
    ("/copy",    "Copy the latest decoded answer"),
    ("/again",   "Decode the latest answer again (peel next layer)"),
    ("/details", "Toggle details on the latest result"),
    ("/hex",     "Toggle hex byte view on the latest result"),
    ("/save",    "Save the latest result to a file (.txt or .json)"),
    ("/timeout", "Set time limit in seconds (e.g. /timeout 60)"),
    ("/key",     "Set a known password/key (or /key clear)"),
    ("/profile", "Set answer style: flag, token, readable, none"),
    ("/ciphers", "Search supported ciphers (e.g. /ciphers caesar)"),
    ("/clear",   "Clear the conversation"),
    ("/help",    "Show quick tips and shortcuts"),
    ("/exit",    "Quit AutoCrypt"),
]


# ---------------------------------------------------------------------------
# Color / width helpers (exact cell math)
# ---------------------------------------------------------------------------
def _c(code: str, text: str) -> str:
    return f"{code}{text}{_RESET}" if ui._color_on() else str(text)


def _size() -> tuple[int, int]:
    ts = shutil.get_terminal_size((96, 28))
    return max(46, ts.columns), max(14, ts.lines)


def _clip_ansi(text: str, width: int) -> str:
    if width <= 0:
        return ""
    s = str(text)
    if "\x1b[" not in s:
        return s[:width]
    out, vis, i = [], 0, 0
    while i < len(s) and vis < width:
        m = ui._ANSI_RE.match(s, i)
        if m:
            out.append(m.group(0))
            i = m.end()
            continue
        out.append(s[i])
        vis += 1
        i += 1
    out.append(_RESET)
    return "".join(out)


def _pad(text: str, width: int) -> str:
    clipped = _clip_ansi(text, width)
    gap = max(0, width - ui._vis_len(clipped))
    return clipped + (" " * gap)


def _wrap(text: str, width: int) -> list[str]:
    width = max(1, width)
    out: list[str] = []
    for raw in str(text).splitlines() or [""]:
        if not raw:
            out.append("")
        elif "\x1b[" in raw:
            if ui._vis_len(raw) <= width:
                out.append(raw)
            else:
                out.extend(textwrap.wrap(ui._strip_ansi(raw), width=width,
                                         break_long_words=True, break_on_hyphens=False) or [""])
        else:
            out.extend(textwrap.wrap(raw, width=width,
                                     break_long_words=True, break_on_hyphens=False) or [""])
    return out


def _g() -> dict:
    if ui._unicode():
        return {
            "tl": "╭", "tr": "╮", "bl": "╰", "br": "╯", "h": "─", "v": "│",
            "bar": "┃", "prompt": "❯", "dot": "●", "mid": "·", "tree": "└",
            "full": "█", "empty": "░",
            "spin": ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"),
        }
    return {
        "tl": "+", "tr": "+", "bl": "+", "br": "+", "h": "-", "v": "|",
        "bar": "|", "prompt": ">", "dot": "*", "mid": ".", "tree": "`",
        "full": "#", "empty": ".",
        "spin": ("|", "/", "-", "\\"),
    }


def _cycle(value, presets, delta):
    if value in presets:
        return presets[(presets.index(value) + delta) % len(presets)]
    return presets[0] if delta > 0 else presets[-1]


def _copy_to_clipboard(text: str) -> str:
    data = text.encode("utf-8", "replace")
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
                return "Copied to clipboard"
            except Exception:
                continue
    return "Copied"


def _hex_dump(data: bytes, width: int, max_rows: int = 12) -> list[str]:
    bpr = 16 if width >= 72 else 8
    out = []
    for off in range(0, min(len(data), bpr * max_rows), bpr):
        chunk = data[off:off + bpr]
        hx = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        out.append(f"{_c(_MUTED, f'{off:04x}')}  {hx:<{bpr * 3 - 1}}  {_c(_SOFT_CYAN, asc)}")
    if len(data) > bpr * max_rows:
        out.append(_c(_MUTED, f"… {len(data) - bpr * max_rows} more bytes"))
    return out


def _solver_catalog() -> list[tuple[str, str, str]]:
    try:
        import autocrypt.solvers  # noqa: F401
        from autocrypt.core import REGISTRY
        names = sorted({s.name for s in REGISTRY}, key=str.lower)
    except Exception:
        names = sorted(ui._HELP.keys(), key=str.lower)
    return [(n, *ui._HELP.get(n, ("Built-in decoder.", "ciphertext"))) for n in names]


# ---------------------------------------------------------------------------
# Clickable transcript line helper
# ---------------------------------------------------------------------------
@dataclass
class _Line:
    text: str
    # List of (x_start, x_end, action_tuple) relative to rendered row
    buttons: list[tuple[int, int, tuple]] = field(default_factory=list)


def _btn_line(indent: str, specs: list[tuple[str, tuple, bool]]) -> _Line:
    """Build a row of clickable pill buttons with exact column hitboxes."""
    parts = [indent]
    x = ui._vis_len(indent)
    buttons: list[tuple[int, int, tuple]] = []
    for i, (label, action, primary) in enumerate(specs):
        if i > 0:
            parts.append(" ")
            x += 1
        chip = f" {label} "
        cw = len(chip)
        buttons.append((x, x + cw, action))
        parts.append(_c(_CHIP_GREEN if primary else _CHIP, chip))
        x += cw
    return _Line("".join(parts), buttons)


# ---------------------------------------------------------------------------
# Transcript entries & State
# ---------------------------------------------------------------------------
@dataclass
class Entry:
    kind: str  # welcome | user | info | error | result | help | ciphers
    text: str = ""
    # For kind == "result":
    results: list[dict] = field(default_factory=list)
    selected: int = 0
    show_details: bool = False
    show_hex: bool = False
    elapsed: float = 0.0
    status: str = ""
    fp: dict | None = None
    data: bytes = b""
    params: str = ""
    # For kind == "ciphers":
    ciphers: list[tuple[str, str, str]] = field(default_factory=list)
    query: str = ""


@dataclass
class TUIState:
    settings: dict
    entries: list[Entry] = field(default_factory=list)
    catalog: list[tuple[str, str, str]] = field(default_factory=list)

    # Bottom composer input
    buf: str = ""
    cursor: int = 0
    input_history: list[str] = field(default_factory=list)
    hist_pos: int | None = None

    # Slash command palette selection
    palette_idx: int = 0
    scroll_offset: int = 0  # 0 = pinned to bottom

    # Live solving state (rendered inline at bottom of transcript)
    solving: bool = False
    solve_started: float = 0.0
    solve_active: str = ""
    solve_frame: int = 0
    solve_steps: list[str] = field(default_factory=list)

    # Toast notification (auto-expires)
    toast: str = ""
    toast_color: str = "green"
    toast_until: float = 0.0

    # Screen-space clickable hitboxes refreshed each frame: (y, x0, x1, action)
    hitboxes: list[tuple[int, int, int, tuple]] = field(default_factory=list)
    _last_view_h: int = 16

    def set_toast(self, msg: str, color: str = "green", secs: float = 2.8) -> None:
        self.toast = msg
        self.toast_color = color
        self.toast_until = time.monotonic() + secs

    def last_result_entry(self) -> Entry | None:
        for e in reversed(self.entries):
            if e.kind == "result":
                return e
        return None

    def palette_matches(self) -> list[tuple[str, str]]:
        if not self.buf.startswith("/") or " " in self.buf:
            return []
        q = self.buf.lower()
        return [it for it in SLASH_COMMANDS if it[0].startswith(q)]


# ---------------------------------------------------------------------------
# Entry -> renderable lines (with embedded clickable button hitboxes)
# ---------------------------------------------------------------------------
def _render_entry(entry_idx: int, e: Entry, w: int, n_ciphers: int) -> list[_Line]:
    g = _g()
    cw = max(24, w - 6)
    lines: list[_Line] = []

    if e.kind == "welcome":
        bw = min(76, max(46, w - 4))
        inner = bw - 4
        lines.append(_Line("  " + _c(_BORDER, f"{g['tl']}{g['h']} ") + _c(_ACCENT_BOLD, f"AutoCrypt v{VERSION}") + _c(_BORDER, f" {g['h'] * max(1, bw - len(f'AutoCrypt v{VERSION}') - 5)}{g['tr']}")))
        body = [
            f"Paste any secret message, drop a file path, or type {_c(_SOFT_CYAN, '/')} for commands.",
            _c(_MUTED, f"{n_ciphers} ciphers & math attacks ready {g['mid']} click any button below."),
        ]
        for ln in body:
            lines.append(_Line("  " + _c(_BORDER, g["v"]) + " " + _pad(ln, inner) + " " + _c(_BORDER, g["v"])))
        lines.append(_Line("  " + _c(_BORDER, f"{g['bl']}{g['h'] * (bw - 2)}{g['br']}")))
        lines.append(_Line(""))
        lines.append(_btn_line("  ", [
            ("Try sample", ("cmd", "/demo"), True),
            ("Open file", ("prefill", "/open "), False),
            ("RSA puzzle", ("cmd", "/rsa"), False),
            ("Ciphers", ("cmd", "/ciphers"), False),
            ("Help", ("cmd", "/help"), False),
        ]))
        lines.append(_Line(""))

    elif e.kind == "user":
        raw = e.text.replace("\r\n", "\n").replace("\r", "\n")
        if len(raw) > 260:
            shown = raw[:140].replace("\n", " ") + f"  … ({len(raw)} chars)"
        else:
            shown = raw.replace("\n", " ↵ ")
        wrapped = _wrap(shown, cw)
        for i, ln in enumerate(wrapped[:4]):
            pfx = f" {g['prompt']} " if i == 0 else "   "
            lines.append(_Line(_c(_USER_BG, _pad(pfx + ln, w))))
        lines.append(_Line(""))

    elif e.kind == "info":
        for ln in _wrap(e.text, cw):
            lines.append(_Line(f"  {_c(_SOFT_CYAN, g['dot'])} {ln}"))
        lines.append(_Line(""))

    elif e.kind == "error":
        for ln in _wrap(e.text, cw):
            lines.append(_Line(f"  {ui.paint(g['dot'], 'red')} {ui.paint(ln, 'red')}"))
        lines.append(_Line(""))

    elif e.kind == "help":
        lines.append(_Line(f"  {_c(_ACCENT_BOLD, 'Quick tips')}"))
        tips = [
            "Paste any encoded text (Base64, hex, Caesar, Vigenère, XOR…) and press Enter.",
            "Type or drag a file path (text, PNG/WAV image/audio, or .py script) and press Enter.",
            "Paste RSA numbers like  n=..., e=..., c=...  to solve RSA puzzles automatically.",
            "Type / to open the clickable command menu, or click any button or status pill.",
            "Scroll the conversation with your mouse wheel or PgUp / PgDn.",
        ]
        for t in tips:
            for ln in _wrap(t, cw - 2):
                lines.append(_Line(f"    {_c(_MUTED, g['mid'])} {ln}"))
        lines.append(_Line(""))

    elif e.kind == "ciphers":
        hdr = f"Supported ciphers ({len(e.ciphers)})" + (f" matching '{e.query}'" if e.query else "")
        lines.append(_Line(f"  {_c(_SOFT_CYAN, g['dot'])} {ui.paint(hdr, 'bold')}"))
        for name, desc, _ex in e.ciphers[:12]:
            lines.append(_Line(f"    {_c(_SOFT_CYAN, f'{name:<26}')} {_c(_MUTED, _clip_ansi(desc, max(12, cw - 28)))}"))
        if len(e.ciphers) > 12:
            lines.append(_Line(f"    {_c(_MUTED, f'… and {len(e.ciphers) - 12} more (try /ciphers <word>)')}"))
        lines.append(_Line(""))

    elif e.kind == "result":
        res = e.results
        if not res:
            lines.append(_Line(f"  {ui.paint(g['dot'], 'yellow')} {ui.paint('Could not decode this yet', 'bold_yellow')}  {_c(_MUTED, f'({e.elapsed:.2f}s)')}"))
            lines.append(_Line(f"    {_c(_MUTED, 'Try raising the time limit (/timeout 60) or adding a key (/key mypass).')}"))
            lines.append(_btn_line("    ", [
                ("Try 60s", ("timeout_set", 60.0), False),
                ("Set key", ("prefill", "/key "), False),
                ("Try sample", ("cmd", "/demo"), False),
            ]))
            lines.append(_Line(""))
            return lines

        idx = max(0, min(e.selected, len(res) - 1))
        e.selected = idx
        cur = res[idx]
        plain = str(cur.get("plaintext", ""))
        is_flag = bool(cur.get("is_flag"))
        pct = int(round(float(cur.get("confidence", 0.0)) * 100))

        # Status line (like Claude Code tool completion)
        badge = _c(_GREEN_BOLD, "Solved!") if is_flag else _c(_SOFT_CYAN, "Best guess")
        chain = cur.get("chain", "")
        meta = _c(_MUTED, f"({pct}% sure {g['mid']} {e.elapsed:.2f}s {g['mid']} {chain})")
        lines.append(_Line(f"  {_c(_SOFT_GREEN if is_flag else _SOFT_CYAN, g['dot'])} {badge} {meta}"))

        # Accented answer body
        bar = _c(_SOFT_GREEN if is_flag else _SOFT_CYAN, g["bar"])
        if e.show_hex:
            for hx in _hex_dump(plain.encode("utf-8", "replace"), cw - 4):
                lines.append(_Line(f"    {bar} {hx}"))
        else:
            wrapped = _wrap(plain[:3000], max(20, cw - 4))
            for ln in wrapped[:14]:
                rendered = _c(_GREEN_BOLD, ln) if is_flag else ui.paint(ln, "white")
                lines.append(_Line(f"    {bar} {rendered}"))
            if len(wrapped) > 14 or len(plain) > 3000:
                lines.append(_Line(f"    {bar} {_c(_MUTED, '… (trimmed — click Save for full answer)')}"))

        # Optional technical details drawer
        if e.show_details:
            try:
                from autocrypt.explain import explain_chain
                for step in list(explain_chain(chain))[:4]:
                    lines.append(_Line(f"    {_c(_MUTED, g['tree'])} {_c(_MUTED, step)}"))
            except Exception:
                pass
            if e.fp:
                fp_len = e.fp.get("length", 0)
                fp_cs = e.fp.get("charset", "?")
                fp_ent = float(e.fp.get("entropy", 0.0))
                fp_info = f"Input: {fp_len} bytes, type={fp_cs}, entropy={fp_ent:.2f}/8"
                lines.append(_Line(f"    {_c(_MUTED, g['tree'])} {_c(_MUTED, fp_info)}"))

        # Clickable alternate candidates when > 1
        if len(res) > 1:
            alt_specs = []
            for i, item in enumerate(res[:4]):
                ipct = int(round(float(item.get("confidence", 0.0)) * 100))
                lbl = f"#{i + 1} {'FLAG' if item.get('is_flag') else f'{ipct}%'}"
                alt_specs.append((lbl, ("pick_result", entry_idx, i), i == idx))
            lines.append(_btn_line("    ", alt_specs))

        # Clickable inline action buttons
        lines.append(_btn_line("    ", [
            ("Copy", ("copy", entry_idx), True),
            ("Decode again", ("again", entry_idx), False),
            ("Hide details" if e.show_details else "Details", ("details", entry_idx), False),
            ("Text" if e.show_hex else "Hex", ("hex", entry_idx), False),
            ("Save", ("prefill", "/save answer.txt"), False),
        ]))
        lines.append(_Line(""))

    return lines


def _render_solving_lines(state: TUIState, w: int) -> list[_Line]:
    g = _g()
    elapsed = max(0.0, time.monotonic() - state.solve_started)
    budget = max(1.0, float(state.settings.get("timeout", 20.0)))
    spin = g["spin"][state.solve_frame % len(g["spin"])]
    bar_w = min(28, max(12, w - 42))
    filled = round(min(1.0, elapsed / budget) * bar_w)
    bar = _c(_ACCENT, g["full"] * filled) + _c(_MUTED, g["empty"] * (bar_w - filled))
    active = state.solve_active or "analyzing"
    out = [
        _Line(f"  {_c(_ACCENT_BOLD, spin)} {_c(_ACCENT_BOLD, 'Thinking…')}  [{bar}]  {_c(_MUTED, f'{elapsed:4.1f}s / {budget:.0f}s  (Esc to stop)')}"),
        _Line(f"    {_c(_MUTED, g['tree'])} {_c(_MUTED, f'Trying: {active}')}"),
        _Line(""),
    ]
    return out


# ---------------------------------------------------------------------------
# Full-frame renderer (transcript + floating palette + composer + status bar)
# ---------------------------------------------------------------------------
def _render_composer(state: TUIState, w: int) -> list[str]:
    g = _g()
    inner = max(10, w - 6)
    shown_buf = state.buf
    cur = max(0, min(state.cursor, len(shown_buf)))
    # Horizontal windowing around cursor for long single-line input
    disp = shown_buf.replace("\n", " ↵ ")
    if len(disp) > inner - 1:
        start = max(0, cur - (inner - 6))
        win = disp[start:start + inner - 1]
        rel_cur = cur - start
    else:
        win = disp
        rel_cur = cur

    if not shown_buf:
        content = _c(_MUTED, "Paste ciphertext, drop a file path, or type / for commands…")
    else:
        before = win[:rel_cur]
        at_char = win[rel_cur] if rel_cur < len(win) else " "
        after = win[rel_cur + 1:]
        content = before + _c("\033[7m", at_char) + after

    top = _c(_BORDER, f"{g['tl']}{g['h'] * (w - 2)}{g['tr']}")
    mid = (
        _c(_BORDER, g["v"])
        + f" {_c(_ACCENT_BOLD, g['prompt'])} "
        + _pad(content, inner)
        + f" {_c(_BORDER, g['v'])}"
    )
    bot = _c(_BORDER, f"{g['bl']}{g['h'] * (w - 2)}{g['br']}")
    return [top, mid, bot]


def _render_status_bar(state: TUIState, w: int) -> tuple[str, list[tuple[int, int, tuple]]]:
    g = _g()
    if state.toast and time.monotonic() < state.toast_until:
        return _pad(f"  {ui.paint(state.toast, state.toast_color)}", w), []

    left = f"  {_c(_MUTED, '? help · / commands · wheel scroll')}"
    st = state.settings
    pills = [
        (f"{st['timeout']:g}s", ("cycle_timeout",)),
        (PROFILE_LABELS.get(st.get("profile", "flag"), "Flag"), ("cycle_profile",)),
        (f"key:{st['key'][:8]}" if st.get("key") else "no key", ("prefill", "/key ")),
        ("clear", ("cmd", "/clear")),
    ]
    right_plain = " · ".join(p[0] for p in pills) + "  "
    gap = max(2, w - ui._vis_len(left) - len(right_plain))
    x = ui._vis_len(left) + gap
    hitboxes: list[tuple[int, int, tuple]] = []
    right_parts = []
    for i, (lbl, act) in enumerate(pills):
        if i > 0:
            right_parts.append(_c(_MUTED, " · "))
            x += 3
        hitboxes.append((x, x + len(lbl), act))
        right_parts.append(_c(_SOFT_CYAN if act[0] != "cmd" else _MUTED, lbl))
        x += len(lbl)
    right_parts.append("  ")
    return _pad(left + (" " * gap) + "".join(right_parts), w), hitboxes


def render_frame(state: TUIState, w: int, h: int) -> str:
    state.hitboxes = []
    composer = _render_composer(state, w)          # 3 rows
    status_line, status_hits = _render_status_bar(state, w)  # 1 row

    palette = state.palette_matches()
    palette_rows: list[str] = []
    palette_hits: list[tuple[int, int, int, tuple]] = []
    if palette:
        max_p = min(7, len(palette))
        state.palette_idx = max(0, min(state.palette_idx, len(palette) - 1))
        start = max(0, min(state.palette_idx - max_p // 2, len(palette) - max_p))
        for row_i, idx in enumerate(range(start, start + max_p)):
            cmd, desc = palette[idx]
            sel = (idx == state.palette_idx)
            raw = f"  {cmd:<11}  {desc}"
            palette_rows.append(_c(_PALETTE_SEL, _pad(raw, w)) if sel else _pad(f"  {_c(_SOFT_CYAN, f'{cmd:<11}')}  {_c(_MUTED, desc)}", w))
            palette_hits.append((row_i, 0, w, ("run_slash", cmd)))

    view_h = max(4, h - len(composer) - 1 - len(palette_rows))
    state._last_view_h = view_h

    # Build transcript lines
    tlines: list[_Line] = []
    for ei, entry in enumerate(state.entries):
        tlines.extend(_render_entry(ei, entry, w, len(state.catalog)))
    if state.solving:
        tlines.extend(_render_solving_lines(state, w))

    max_scroll = max(0, len(tlines) - view_h)
    state.scroll_offset = max(0, min(state.scroll_offset, max_scroll))
    end = len(tlines) - state.scroll_offset
    start = max(0, end - view_h)
    visible = tlines[start:end]

    # Bottom-align welcome/short transcripts like a clean chat view
    rows: list[str] = []
    pad_top = max(0, view_h - len(visible))
    for _ in range(pad_top):
        rows.append(" " * w)
    for dy, line in enumerate(visible):
        y = pad_top + dy
        rows.append(_pad(line.text, w))
        for bx0, bx1, act in line.buttons:
            state.hitboxes.append((y, bx0, bx1, act))

    # Floating slash palette directly above composer
    py0 = len(rows)
    for dy, pr in enumerate(palette_rows):
        rows.append(pr)
    for dy, x0, x1, act in palette_hits:
        state.hitboxes.append((py0 + dy, x0, x1, act))

    # Composer & status bar
    rows.extend(composer)
    status_y = len(rows)
    rows.append(status_line)
    for x0, x1, act in status_hits:
        state.hitboxes.append((status_y, x0, x1, act))

    return HOME_POS + "\n".join(r + CLR_EOL for r in rows[:h])


# ---------------------------------------------------------------------------
# Input decoder: keyboard, bracketed paste, SGR mouse
# ---------------------------------------------------------------------------
def _parse_sgr_mouse(seq: bytes):
    m = re.fullmatch(rb"\[<(\d+);(\d+);(\d+)([mM])", seq)
    if not m:
        return None
    btn, col, row, kind = int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(4)
    if kind == b"M" and btn == 0:
        return ("CLICK", col - 1, row - 1)
    if kind == b"M" and btn == 64:
        return "WHEEL_UP"
    if kind == b"M" and btn == 65:
        return "WHEEL_DOWN"
    return None


def _read_bracketed_paste(fd: int) -> str:
    import select
    buf = bytearray()
    end_marker = b"\x1b[201~"
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline and len(buf) < 512_000:
        r, _, _ = select.select([fd], [], [], 0.15)
        if not r:
            break
        chunk = os.read(fd, 8192)
        if not chunk:
            break
        buf.extend(chunk)
        idx = buf.find(end_marker)
        if idx != -1:
            return bytes(buf[:idx]).decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")
    return bytes(buf).decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")


def _decode_posix_key(fd: int, timeout: float = 0.08):
    import select
    r, _, _ = select.select([fd], [], [], timeout)
    if not r:
        return None
    b = os.read(fd, 1)
    if not b:
        return "CTRL_D"
    if b == b"\x03":
        return "CTRL_C"
    if b == b"\x04":
        return "CTRL_D"
    if b in (b"\r", b"\n"):
        return "ENTER"
    if b in (b"\x7f", b"\x08"):
        return "BACKSPACE"
    if b == b"\t":
        return "TAB"
    if b == b"\x1b":
        seq = b""
        while len(seq) < 24:
            rr, _, _ = select.select([fd], [], [], 0.03)
            if not rr:
                break
            nb = os.read(fd, 1)
            if not nb:
                break
            seq += nb
            if seq == b"[200~":
                return ("PASTE", _read_bracketed_paste(fd))
            if nb.isalpha() or nb == b"~":
                break
        if seq.startswith(b"[<"):
            return _parse_sgr_mouse(seq)
        return {
            b"[A": "UP", b"OA": "UP",
            b"[B": "DOWN", b"OB": "DOWN",
            b"[C": "RIGHT", b"OC": "RIGHT",
            b"[D": "LEFT", b"OD": "LEFT",
            b"[3~": "DELETE",
            b"[5~": "PGUP", b"[6~": "PGDN",
            b"[H": "HOME", b"[1~": "HOME", b"OH": "HOME",
            b"[F": "END", b"[4~": "END", b"OF": "END",
        }.get(seq, "ESC" if not seq else "UNKNOWN")
    if b[0] >= 0xC0:
        need = 1 if b[0] < 0xE0 else (2 if b[0] < 0xF0 else 3)
        buf = b
        for _ in range(need):
            rr, _, _ = select.select([fd], [], [], 0.02)
            if not rr:
                break
            buf += os.read(fd, 1)
        return buf.decode("utf-8", "replace")
    try:
        return b.decode("ascii")
    except UnicodeDecodeError:
        return "UNKNOWN"


class KeyReader:
    def __init__(self):
        self._posix = os.name != "nt"
        self._fd = None
        self._old = None

    def __enter__(self):
        if self._posix and sys.stdin.isatty():
            import termios
            import tty
            self._fd = sys.stdin.fileno()
            self._old = termios.tcgetattr(self._fd)
            tty.setraw(self._fd)
        return self

    def __exit__(self, *exc):
        if self._posix and self._fd is not None and self._old is not None:
            import termios
            try:
                termios.tcsetattr(self._fd, termios.TCSADRAIN, self._old)
            except Exception:
                pass
            self._fd = None
            self._old = None

    def read(self, timeout: float = 0.08):
        if self._posix and self._fd is not None:
            return _decode_posix_key(self._fd, timeout)
        if os.name == "nt":
            import msvcrt
            end = time.monotonic() + timeout
            while time.monotonic() < end:
                if msvcrt.kbhit():
                    ch = msvcrt.getwch()
                    if ch in ("\x00", "\xe0"):
                        code = msvcrt.getwch()
                        return {"H": "UP", "P": "DOWN", "M": "RIGHT", "K": "LEFT",
                                "I": "PGUP", "Q": "PGDN", "G": "HOME", "O": "END", "S": "DELETE"}.get(code, "UNKNOWN")
                    if ch == "\x03":
                        return "CTRL_C"
                    if ch == "\x04":
                        return "CTRL_D"
                    if ch in ("\r", "\n"):
                        return "ENTER"
                    if ch == "\x08":
                        return "BACKSPACE"
                    if ch == "\x1b":
                        return "ESC"
                    if ch == "\t":
                        return "TAB"
                    return ch
                time.sleep(0.02)
            return None
        time.sleep(timeout)
        return None


# ---------------------------------------------------------------------------
# Solving & command execution
# ---------------------------------------------------------------------------
def _run_solve(reader: KeyReader, state: TUIState, data: bytes, params: str = "",
               display_input: str = "") -> None:
    import autocrypt
    from autocrypt.failures import DEFAULT_FILE

    if display_input:
        state.entries.append(Entry(kind="user", text=display_input))
    state.scroll_offset = 0
    state.solving = True
    state.solve_started = time.monotonic()
    state.solve_active = "analyzing input"
    state.solve_frame = 0
    state.solve_steps = []

    done = threading.Event()
    box_out: dict = {}

    def progress(name: str) -> None:
        if name:
            state.solve_active = name

    def worker() -> None:
        try:
            _sb_saved = None
            try:
                from autocrypt import blobidentifier as _bi
                _sb_saved = _bi.load_saved()
            except Exception:
                _sb_saved = None
            fp, results, ctx = autocrypt.solve_data(
                data,
                flag_format=state.settings["flag_format"],
                timeout=state.settings["timeout"],
                top=state.settings["top"],
                known_plaintext=state.settings["known_plaintext"],
                wordlist_path=state.settings["wordlist"],
                params=params,
                progress_callback=progress,
                flag_format_explicit=state.settings["flag_format_explicit"],
                key=state.settings.get("key", ""),
                profile=state.settings.get("profile", "flag"),
                node_budget=None,
                smartblob=(state.settings.get("smartblob_identifier") if _sb_saved is None else None),
                smartblob_source=("tui settings" if _sb_saved is None else ""),
                failure_log_path=DEFAULT_FILE,
            )
            box_out["fp"] = fp
            box_out["results"] = list(results)
            box_out["status"] = getattr(results, "status", "FOUND" if results else "NOT_FOUND")
        except Exception as exc:
            box_out["error"] = exc
        finally:
            done.set()

    threading.Thread(target=worker, daemon=True).start()
    cancelled = False
    while not done.is_set():
        w, h = _size()
        sys.stdout.write(render_frame(state, w, h))
        sys.stdout.flush()
        state.solve_frame += 1
        key = reader.read(0.08)
        if key in ("ESC", "CTRL_C"):
            cancelled = True
            break

    state.solving = False
    elapsed = time.monotonic() - state.solve_started
    if cancelled:
        state.entries.append(Entry(kind="info", text="Cancelled."))
        return
    if "error" in box_out:
        state.entries.append(Entry(kind="error", text=f"Error: {box_out['error']}"))
        return

    state.entries.append(Entry(
        kind="result",
        results=box_out["results"],
        elapsed=elapsed,
        status=box_out["status"],
        fp=box_out["fp"],
        data=data,
        params=params,
    ))
    state.scroll_offset = 0


def _handle_command(reader: KeyReader, state: TUIState, raw: str) -> bool:
    """Execute a slash command. Returns False to exit."""
    parts = raw.strip().split(None, 1)
    cmd = parts[0].lower()
    arg = parts[1].strip() if len(parts) > 1 else ""

    if cmd in ("/exit", "/quit", "/q"):
        return False
    if cmd == "/clear":
        state.entries = [Entry(kind="welcome")]
        state.scroll_offset = 0
        state.set_toast("Cleared", "green")
    elif cmd in ("/help", "/?"):
        state.entries.append(Entry(kind="help"))
        state.scroll_offset = 0
    elif cmd == "/demo":
        _run_solve(reader, state, DEMO_SAMPLE, display_input=DEMO_SAMPLE.decode("ascii"))
    elif cmd == "/rsa":
        state.entries.append(Entry(
            kind="info",
            text="Paste your RSA numbers directly into the box below, e.g.:\n  n=..., e=65537, c=...\nHex and decimal are both detected automatically.",
        ))
        state.scroll_offset = 0
    elif cmd == "/open":
        if not arg:
            state.buf = "/open "
            state.cursor = len(state.buf)
            state.set_toast("Type a file path and press Enter (Tab autocompletes)", "cyan")
            return True
        import autocrypt.challenge as challenge
        try:
            paths = [os.path.expanduser(p) for p in shlex.split(arg)]
            data, _notes, src = challenge.load(paths)
        except (OSError, ValueError) as exc:
            state.entries.append(Entry(kind="error", text=f"Could not open file: {exc}"))
            state.scroll_offset = 0
            return True
        _run_solve(reader, state, data, display_input=f"File: {src or arg}")
    elif cmd == "/copy":
        e = state.last_result_entry()
        if e and e.results:
            state.set_toast(_copy_to_clipboard(str(e.results[e.selected].get("plaintext", ""))), "green")
        else:
            state.set_toast("Nothing to copy yet", "yellow")
    elif cmd == "/again":
        e = state.last_result_entry()
        if e and e.results:
            pt = str(e.results[e.selected].get("plaintext", ""))
            if pt:
                _run_solve(reader, state, pt.encode("utf-8"), display_input=pt)
        else:
            state.set_toast("Nothing to decode yet", "yellow")
    elif cmd == "/details":
        e = state.last_result_entry()
        if e:
            e.show_details = not e.show_details
            state.scroll_offset = 0
    elif cmd == "/hex":
        e = state.last_result_entry()
        if e:
            e.show_hex = not e.show_hex
            state.scroll_offset = 0
    elif cmd == "/save":
        e = state.last_result_entry()
        if not e or not e.results:
            state.set_toast("Nothing to save yet", "yellow")
            return True
        target = arg or "answer.txt"
        try:
            out = Path(os.path.expanduser(target))
            if out.parent and not out.parent.exists():
                out.parent.mkdir(parents=True, exist_ok=True)
            if out.suffix.lower() == ".json":
                public = [{k: r[k] for k in ("chain", "plaintext", "confidence", "is_flag")} for r in e.results]
                out.write_text(json.dumps(public, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            else:
                text = "\n\n".join(f"{i}. {r['chain']}\n{r['plaintext']}" for i, r in enumerate(e.results, 1))
                out.write_text(text + "\n", encoding="utf-8")
            state.entries.append(Entry(kind="info", text=f"Saved {len(e.results)} answer(s) to {out}"))
            state.set_toast(f"Saved to {out}", "green")
        except OSError as exc:
            state.entries.append(Entry(kind="error", text=f"Could not save: {exc}"))
        state.scroll_offset = 0
    elif cmd == "/timeout":
        if not arg:
            state.buf = "/timeout "
            state.cursor = len(state.buf)
            return True
        try:
            v = float(arg)
            if v <= 0:
                raise ValueError("must be > 0")
            state.settings["timeout"] = v
            state.set_toast(f"Time limit set to {v:g}s", "green")
        except ValueError as exc:
            state.set_toast(f"Invalid timeout: {exc}", "red")
    elif cmd == "/key":
        if not arg:
            state.buf = "/key "
            state.cursor = len(state.buf)
            return True
        if arg.lower() in ("clear", "none", "off"):
            state.settings["key"] = ""
            state.set_toast("Key cleared (auto-crack mode)", "green")
        else:
            state.settings["key"] = arg
            state.set_toast(f"Key set to '{arg}'", "green")
    elif cmd == "/profile":
        if arg.lower() not in PROFILES:
            state.set_toast("Use: /profile flag | token | readable | none", "yellow")
        else:
            state.settings["profile"] = arg.lower()
            state.set_toast(f"Answer style: {PROFILE_LABELS[arg.lower()]}", "green")
    elif cmd == "/ciphers":
        q = arg.lower()
        matches = [c for c in state.catalog if not q or q in c[0].lower() or q in c[1].lower()]
        state.entries.append(Entry(kind="ciphers", ciphers=matches, query=arg))
        state.scroll_offset = 0
    else:
        state.entries.append(Entry(kind="error", text=f"Unknown command '{cmd}'. Type / to see all commands."))
        state.scroll_offset = 0
    return True


def _submit_input(reader: KeyReader, state: TUIState, text: str) -> bool:
    raw = text.strip()
    if not raw:
        return True
    state.input_history.append(raw)
    state.hist_pos = None
    state.buf = ""
    state.cursor = 0

    if raw == "?":
        state.entries.append(Entry(kind="help"))
        state.scroll_offset = 0
        return True
    if raw.startswith("/"):
        return _handle_command(reader, state, raw)

    # Smart auto-detect 1: dropped or typed existing file path
    cand = os.path.expanduser(raw.strip("'\""))
    if "\n" not in cand and os.path.isfile(cand):
        return _handle_command(reader, state, f"/open {shlex.quote(cand)}")

    # Smart auto-detect 2: RSA parameters (n=..., e=..., c=...)
    fields, _ = ui._parse_rsa_spec(text)
    if "n" in fields and "c" in fields and ("e" in fields or "d" in fields):
        spec = ",".join(f"{k}={fields[k]}" for k in ("n", "e", "c", "p", "q", "d") if k in fields)
        _run_solve(reader, state, spec.encode("utf-8"), params=spec, display_input=text)
        return True

    # Default: decode whatever was pasted/typed!
    _run_solve(reader, state, text.encode("utf-8"), display_input=text)
    return True


def _handle_click(reader: KeyReader, state: TUIState, mx: int, my: int) -> bool:
    for ry, x0, x1, act in reversed(state.hitboxes):
        if my == ry and x0 <= mx < x1:
            kind = act[0]
            if kind == "cmd":
                return _handle_command(reader, state, act[1])
            if kind == "run_slash":
                cmd = act[1]
                state.buf = ""
                state.cursor = 0
                return _handle_command(reader, state, cmd)
            if kind == "prefill":
                state.buf = act[1]
                state.cursor = len(state.buf)
                return True
            if kind == "copy":
                e = state.entries[act[1]]
                if e.results:
                    state.set_toast(_copy_to_clipboard(str(e.results[e.selected].get("plaintext", ""))), "green")
            elif kind == "again":
                e = state.entries[act[1]]
                if e.results:
                    pt = str(e.results[e.selected].get("plaintext", ""))
                    if pt:
                        _run_solve(reader, state, pt.encode("utf-8"), display_input=pt)
            elif kind == "details":
                e = state.entries[act[1]]
                e.show_details = not e.show_details
            elif kind == "hex":
                e = state.entries[act[1]]
                e.show_hex = not e.show_hex
            elif kind == "pick_result":
                e = state.entries[act[1]]
                e.selected = act[2]
            elif kind == "cycle_timeout":
                nxt = _cycle(float(state.settings["timeout"]), TIMEOUT_PRESETS, 1)
                state.settings["timeout"] = nxt
                state.set_toast(f"Time limit: {nxt:g}s", "green")
            elif kind == "cycle_profile":
                nxt = _cycle(state.settings.get("profile", "flag"), PROFILES, 1)
                state.settings["profile"] = nxt
                state.set_toast(f"Answer style: {PROFILE_LABELS[nxt]}", "green")
            elif kind == "timeout_set":
                state.settings["timeout"] = act[1]
                state.set_toast(f"Time limit: {act[1]:g}s", "green")
            break
    return True


# ---------------------------------------------------------------------------
# Main event loop
# ---------------------------------------------------------------------------
def run_tui(settings: dict | None = None) -> int:
    if os.name == "nt":
        try:
            os.system("")
            import colorama
            colorama.just_fix_windows_console()
        except (ImportError, AttributeError):
            pass
    if settings is None:
        settings = {
            "flag_format": r"\w{1,40}\{.*?\}",
            "flag_format_explicit": False,
            "timeout": 20.0,
            "top": 10,
            "known_plaintext": "",
            "wordlist": "",
            "key": "",
            "profile": "flag",
            "node_budget": None,
            "smartblob_identifier": True,
        }
        try:
            from autocrypt import blobidentifier as _bi
            _sv = _bi.load_saved()
            if _sv is not None:
                settings["smartblob_identifier"] = _sv
        except Exception:
            pass

    state = TUIState(
        settings=settings,
        entries=[Entry(kind="welcome")],
        catalog=_solver_catalog(),
    )
    sys.stdout.write(ENTER_ALT)
    sys.stdout.flush()
    try:
        with KeyReader() as reader:
            while True:
                w, h = _size()
                sys.stdout.write(render_frame(state, w, h))
                sys.stdout.flush()
                key = reader.read(0.12)
                if key is None:
                    continue
                if key == "CTRL_C":
                    return 0
                if key == "CTRL_D" and not state.buf:
                    return 0

                if isinstance(key, tuple) and key[0] == "CLICK":
                    if not _handle_click(reader, state, key[1], key[2]):
                        return 0
                    continue

                if isinstance(key, tuple) and key[0] == "PASTE":
                    p = key[1]
                    state.buf = state.buf[:state.cursor] + p + state.buf[state.cursor:]
                    state.cursor += len(p)
                    continue

                if key == "WHEEL_UP":
                    state.scroll_offset += 3
                    continue
                if key == "WHEEL_DOWN":
                    state.scroll_offset = max(0, state.scroll_offset - 3)
                    continue
                if key == "PGUP":
                    state.scroll_offset += max(4, state._last_view_h // 2)
                    continue
                if key == "PGDN":
                    state.scroll_offset = max(0, state.scroll_offset - max(4, state._last_view_h // 2))
                    continue

                palette = state.palette_matches()
                if key == "ESC":
                    if state.buf:
                        state.buf = ""
                        state.cursor = 0
                        state.palette_idx = 0
                    continue

                if palette and key == "UP":
                    state.palette_idx = (state.palette_idx - 1) % len(palette)
                    continue
                if palette and key == "DOWN":
                    state.palette_idx = (state.palette_idx + 1) % len(palette)
                    continue
                if palette and key == "TAB":
                    cmd = palette[state.palette_idx][0]
                    state.buf = cmd + (" " if cmd in ("/open", "/save", "/timeout", "/key", "/profile", "/ciphers") else "")
                    state.cursor = len(state.buf)
                    continue
                if key == "TAB" and state.buf.startswith("/open "):
                    raw_p = os.path.expanduser(state.buf[6:].strip())
                    matches = sorted(glob.glob(raw_p + "*")) if raw_p else sorted(os.listdir("."))
                    if matches:
                        state.buf = "/open " + matches[0] + ("/" if os.path.isdir(matches[0]) else "")
                        state.cursor = len(state.buf)
                    continue

                if key == "ENTER":
                    if palette:
                        cmd = palette[state.palette_idx][0]
                        state.buf = ""
                        state.cursor = 0
                        state.palette_idx = 0
                        if not _handle_command(reader, state, cmd):
                            return 0
                    else:
                        if not _submit_input(reader, state, state.buf):
                            return 0
                    continue

                if key == "BACKSPACE":
                    if state.cursor > 0:
                        state.buf = state.buf[:state.cursor - 1] + state.buf[state.cursor:]
                        state.cursor -= 1
                        state.palette_idx = 0
                elif key == "DELETE":
                    if state.cursor < len(state.buf):
                        state.buf = state.buf[:state.cursor] + state.buf[state.cursor + 1:]
                elif key == "LEFT":
                    state.cursor = max(0, state.cursor - 1)
                elif key == "RIGHT":
                    state.cursor = min(len(state.buf), state.cursor + 1)
                elif key == "HOME":
                    state.cursor = 0
                elif key == "END":
                    state.cursor = len(state.buf)
                elif key == "UP" and state.input_history:
                    if state.hist_pos is None:
                        state.hist_pos = len(state.input_history) - 1
                    else:
                        state.hist_pos = max(0, state.hist_pos - 1)
                    state.buf = state.input_history[state.hist_pos]
                    state.cursor = len(state.buf)
                elif key == "DOWN" and state.hist_pos is not None:
                    if state.hist_pos >= len(state.input_history) - 1:
                        state.hist_pos = None
                        state.buf = ""
                    else:
                        state.hist_pos += 1
                        state.buf = state.input_history[state.hist_pos]
                    state.cursor = len(state.buf)
                elif isinstance(key, str) and len(key) == 1 and key.isprintable():
                    state.buf = state.buf[:state.cursor] + key + state.buf[state.cursor:]
                    state.cursor += 1
                    state.palette_idx = 0
    finally:
        sys.stdout.write(EXIT_ALT)
        sys.stdout.flush()
