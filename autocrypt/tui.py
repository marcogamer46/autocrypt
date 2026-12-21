"""User-friendly full-screen interactive terminal UI (TUI) for autocrypt.

Stdlib-only (zero external dependencies):
- Inline centered modals (no jarring exit to raw prompts)
- Bracketed paste support (multi-line Ctrl+V / Cmd+V works smoothly)
- Mouse click support (SGR 1006) alongside arrow keys & shortcuts
- Calm, plain-English interface with technical details one keypress away
- Alternate screen buffer with clean restoration on exit or Ctrl+C
"""
from __future__ import annotations

import base64
import glob
import json
import os
import re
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

_REV_CYAN = "\033[1;30;46m"
_REV_GREEN = "\033[1;30;42m"
_SEL_ROW = "\033[48;5;24m\033[1;97m"
_BTN_ACTIVE = "\033[1;30;46m"
_BTN_IDLE = "\033[48;5;238m\033[37m"
_RESET = "\033[0m"

PROFILES = ("flag", "token", "readable", "none")
PROFILE_LABELS = {
    "flag": "Flag or English",
    "token": "Code / Token",
    "readable": "Any readable text",
    "none": "Show everything",
}
TIMEOUT_PRESETS = (5.0, 10.0, 20.0, 30.0, 60.0, 120.0)
TOP_PRESETS = (5, 10, 25, 50, 100)

DEMO_SAMPLE = b"NjE2MzYxNjQ2NTZkNzk3YjY2NzI2OTY1NmU2NDZjNzk1ZjZkNmY2NDY1NWY2ZjZiN2Q="

MENU_ITEMS = [
    ("paste",    "Decode a message",    "Paste secret text or code to crack it automatically."),
    ("file",     "Open a file",         "Decode a text file, image, audio file, or challenge script."),
    ("rsa",      "Solve RSA numbers",   "Paste n, e, and c when you have an RSA math puzzle."),
    ("demo",     "Try a sample puzzle", "See AutoCrypt crack a layered secret message in one second."),
    ("history",  "Recent solves",       "Re-open messages you already decoded in this session."),
    ("solvers",  "Supported ciphers",   "Search all built-in decoders, ciphers, and math attacks."),
    ("settings", "Options",             "Adjust time limit, answer style, or add a known password."),
    ("quit",     "Exit",                "Close AutoCrypt and return to your terminal."),
]

SETTING_ITEMS = [
    ("timeout",              "Time limit",         "How long to keep searching before stopping."),
    ("profile",              "What to look for",   "Choose whether to prefer flags, code, or plain English."),
    ("key",                  "Password / key",     "If you already know the key, enter it here."),
    ("known_plaintext",      "Known word (crib)",  "A word you expect inside the answer, if any."),
    ("flag_format",          "Flag pattern",       "Format to recognize as a flag (e.g. CTF{...})."),
    ("top",                  "Max answers",        "How many candidate answers to keep."),
    ("wordlist",             "Wordlist file",      "Optional dictionary file for cracking hashes."),
    ("smartblob_identifier", "Auto-detect helper", "Inspect wrapped encodings before searching."),
]


# ---------------------------------------------------------------------------
# ANSI-safe layout helpers
# ---------------------------------------------------------------------------
def _c(code: str, text: str) -> str:
    return f"{code}{text}{_RESET}" if ui._color_on() else str(text)


def _size() -> tuple[int, int]:
    ts = shutil.get_terminal_size((90, 26))
    return max(44, ts.columns), max(16, ts.lines)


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


def _pad_cell(text: str, width: int) -> str:
    clipped = _clip_ansi(text, width)
    gap = max(0, width - ui._vis_len(clipped))
    return clipped + (" " * gap)


def _wrap_text(text: str, width: int) -> list[str]:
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


def _pane(title: str, lines: list[str], w: int, h: int, color: str = "cyan",
          right_label: str = "") -> list[str]:
    """Render a rounded box of EXACT dimensions (w cols x h rows)."""
    w = max(6, w)
    h = max(3, h)
    g = ui._glyphs()
    inner_w = max(1, w - 4)
    inner_h = h - 2

    clean_t = ui._strip_ansi(title)
    clean_r = ui._strip_ansi(right_label)
    max_t = max(0, w - 5 - (len(clean_r) + 3 if clean_r else 0))
    if len(clean_t) > max_t:
        clean_t = clean_t[:max(0, max_t - 1)] + ("…" if max_t > 0 and ui._unicode() else "")

    lead = f"{g['tl']}{g['h']} "
    used = len(lead) + len(clean_t) + 1
    if clean_r:
        r_part = f" {clean_r} {g['h']}{g['tr']}"
        fill = max(0, w - used - len(r_part))
        top = (
            ui.paint(lead, color)
            + ui.paint(clean_t, "bold" if ui._color_on() else color)
            + ui.paint(f" {g['h'] * fill} ", color)
            + ui.paint(clean_r, "dim")
            + ui.paint(f" {g['h']}{g['tr']}", color)
        )
    else:
        fill = max(0, w - used - 1)
        top = (
            ui.paint(lead, color)
            + ui.paint(clean_t, "bold" if ui._color_on() else color)
            + ui.paint(f" {g['h'] * fill}{g['tr']}", color)
        )

    side = ui.paint(g["v"], color)
    body = [_pad_cell(ln, inner_w) for ln in lines[:inner_h]]
    while len(body) < inner_h:
        body.append(" " * inner_w)

    rows = [top]
    for ln in body:
        rows.append(f"{side} {ln} {side}")
    rows.append(ui.paint(f"{g['bl']}{g['h'] * (w - 2)}{g['br']}", color))
    return rows


def _hstack(left: list[str], right: list[str], gap: int = 1) -> list[str]:
    sp = " " * gap
    height = max(len(left), len(right))
    lw = ui._vis_len(left[0]) if left else 0
    rw = ui._vis_len(right[0]) if right else 0
    return [
        (left[i] if i < len(left) else " " * lw)
        + sp
        + (right[i] if i < len(right) else " " * rw)
        for i in range(height)
    ]


def _keycap(key: str, label: str) -> str:
    return f"{_c(_REV_CYAN, f' {key} ')} {ui.paint(label, 'dim')}"


def _solver_catalog() -> list[tuple[str, str, str]]:
    try:
        import autocrypt.solvers  # noqa: F401
        from autocrypt.core import REGISTRY
        names = sorted({s.name for s in REGISTRY}, key=str.lower)
    except Exception:
        names = sorted(ui._HELP.keys(), key=str.lower)
    return [(n, *ui._HELP.get(n, ("Built-in decoder.", "ciphertext"))) for n in names]


def _hex_dump(data: bytes, width: int, max_rows: int = 30) -> list[str]:
    bpr = 16 if width >= 72 else 8
    out = []
    for off in range(0, min(len(data), bpr * max_rows), bpr):
        chunk = data[off:off + bpr]
        hx = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        out.append(f"{ui.paint(f'{off:04x}', 'dim')}  {hx:<{bpr * 3 - 1}}  {ui.paint(asc, 'cyan')}")
    if len(data) > bpr * max_rows:
        out.append(ui.paint(f"... ({len(data) - bpr * max_rows} more bytes)", "dim"))
    return out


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
                return "Copied to clipboard!"
            except Exception:
                continue
    return "Copied!"


def _cycle(value, presets, delta):
    if value in presets:
        return presets[(presets.index(value) + delta) % len(presets)]
    return presets[0] if delta > 0 else presets[-1]


def _human_chain(chain: str) -> str:
    if not chain:
        return "Decoded automatically"
    parts = [p.strip() for p in chain.split(" -> ") if p.strip()]
    return "  ->  ".join(parts)


# ---------------------------------------------------------------------------
# State & Inline Modal
# ---------------------------------------------------------------------------
@dataclass
class InputModal:
    kind: str  # paste | file | rsa | save | setting
    title: str
    hint: str
    value: str = ""
    multiline: bool = False
    setting_key: str = ""
    submit_label: str = "OK"
    suggestions: list[str] = field(default_factory=list)


@dataclass
class TUIState:
    settings: dict
    view: str = "home"  # home | solving | results | settings | solvers | history
    prev_view: str = "home"
    menu_idx: int = 0
    settings_idx: int = 0
    result_idx: int = 0
    solver_idx: int = 0
    solver_query: str = ""
    solver_searching: bool = False
    history_idx: int = 0

    show_hex: bool = False
    show_details: bool = False
    modal: InputModal | None = None

    catalog: list[tuple[str, str, str]] = field(default_factory=list)
    history: list[dict] = field(default_factory=list)

    # Solve state
    active_data: bytes = b""
    active_params: str = ""
    active_label: str = ""
    solve_fp: dict | None = None
    solve_results: list | None = None
    solve_status: str = ""
    solve_ctx: object | None = None
    solve_elapsed: float = 0.0
    solve_notes: list[str] = field(default_factory=list)

    # Live progress
    solve_started: float = 0.0
    solve_active: str = "starting"
    solve_frame: int = 0
    solve_count: int = 0

    # Toast notification
    toast: str = ""
    toast_color: str = "green"
    toast_until: float = 0.0

    # Clickable hitboxes updated each render: list of (y_row, x0, x1, action_tuple)
    hitboxes: list[tuple[int, int, int, tuple]] = field(default_factory=list)

    def set_toast(self, msg: str, color: str = "green", secs: float = 3.0) -> None:
        self.toast = msg
        self.toast_color = color
        self.toast_until = time.monotonic() + secs

    def filtered_solvers(self) -> list[tuple[str, str, str]]:
        q = self.solver_query.strip().lower()
        if not q:
            return self.catalog
        return [it for it in self.catalog if q in it[0].lower() or q in it[1].lower()]


# ---------------------------------------------------------------------------
# Pure view renderers
# ---------------------------------------------------------------------------
def render_header(state: TUIState, w: int) -> str:
    g = ui._glyphs()
    badge = _c(_REV_CYAN, " AutoCrypt ")
    ver = ui.paint(f"v{VERSION}", "dim")
    titles = {
        "home": "Home",
        "solving": "Decoding…",
        "results": "Results",
        "settings": "Options",
        "solvers": "Supported Ciphers",
        "history": "Recent Solves",
    }
    page = ui.paint(f" {g['arrow']} {titles.get(state.view, state.view)}", "bold")
    left = f"{badge} {ver}{page}"

    st = state.settings
    right = ui.paint(
        f"Limit: {st['timeout']:g}s  {g['dot']}  "
        f"{PROFILE_LABELS.get(st.get('profile', 'flag'), 'Flag or English')} ",
        "dim",
    )
    gap = max(1, w - ui._vis_len(left) - ui._vis_len(right))
    return _pad_cell(left + (" " * gap) + right, w)


def render_footer(state: TUIState, w: int) -> list[str]:
    lines: list[str] = []
    if state.toast and time.monotonic() < state.toast_until:
        lines.append(_pad_cell("  " + ui.paint(state.toast, state.toast_color), w))
    else:
        lines.append(" " * w)

    if state.modal is not None:
        m = state.modal
        if m.multiline:
            hints = [("Ctrl+V", "Paste"), ("Enter", m.submit_label), ("Esc", "Cancel")]
        elif m.kind == "file":
            hints = [("Tab", "Autocomplete"), ("Enter", m.submit_label), ("Esc", "Cancel")]
        else:
            hints = [("Enter", m.submit_label), ("Esc", "Cancel")]
    elif state.view == "home":
        hints = [("↑↓ / Click", "Choose"), ("Enter", "Open"), ("q", "Exit")]
    elif state.view == "solving":
        hints = [("Esc", "Cancel")]
    elif state.view == "results":
        hints = [("c", "Copy answer"), ("r", "Decode again"), ("d", "Details"),
                 ("w", "Save"), ("Esc", "Home")]
    elif state.view == "settings":
        hints = [("↑↓", "Select"), ("←→", "Change"), ("Enter", "Edit"), ("Esc", "Done")]
    elif state.view == "solvers":
        hints = [("Type", "Search"), ("↑↓", "Browse"), ("Esc", "Back")]
    elif state.view == "history":
        hints = [("↑↓", "Select"), ("Enter", "Open"), ("Esc", "Back")]
    else:
        hints = [("q", "Exit")]

    bar = "  ".join(_keycap(k, lbl) for k, lbl in hints)
    if ui._vis_len(bar) > w:
        bar = " ".join(f"{_c(_REV_CYAN, k)} {ui.paint(lbl, 'dim')}" for k, lbl in hints)
    lines.append(_pad_cell(bar, w))
    return lines


def _render_home(state: TUIState, w: int, h: int) -> list[str]:
    g = ui._glyphs()
    split = w >= 78
    lw = max(30, min(36, int(w * 0.40))) if split else w
    rw = w - lw - 1 if split else w

    menu_lines: list[str] = [""]
    for i, (key_id, label, _desc) in enumerate(MENU_ITEMS):
        if key_id == "settings":
            menu_lines.append("")
        selected = (i == state.menu_idx)
        row_y = 2 + len(menu_lines)
        state.hitboxes.append((row_y, 0, lw, ("menu", i)))
        prefix = f" {g['arrow']} " if selected else "   "
        if selected:
            menu_lines.append(_c(_SEL_ROW, _pad_cell(f"{prefix}{label}", lw - 4)))
        elif key_id == "quit":
            menu_lines.append(ui.paint(f"{prefix}{label}", "dim"))
        else:
            menu_lines.append(f"{prefix}{label}")

    if not split:
        return _pane("What would you like to do?", menu_lines, w, h, "cyan")

    # Friendly right panel
    sel_id, sel_label, sel_desc = MENU_ITEMS[state.menu_idx]
    right: list[str] = [
        "",
        ui.paint(sel_label, "bold_cyan"),
        "",
        *_wrap_text(sel_desc, rw - 6),
        "",
        ui.paint(g["h"] * max(10, rw - 4), "dim"),
        "",
        ui.paint("Quick start", "bold"),
        "  1. Pick " + ui.paint("Decode a message", "cyan") + " and paste your text.",
        "  2. Press " + ui.paint("Enter", "cyan") + " — AutoCrypt finds the answer.",
        "  3. Press " + ui.paint("c", "cyan") + " to copy the answer.",
        "",
    ]
    if state.history:
        right.append(ui.paint("Last solved", "bold"))
        last = state.history[-1]
        col = "green" if last.get("is_flag") else "cyan"
        right.append(f"  {ui.paint(g['dot'], col)} {_clip_ansi(last.get('preview', last.get('summary', '')), rw - 8)}")
    else:
        right.append(ui.paint("No puzzle handy? Try ", "dim")
                     + ui.paint("Try a sample puzzle", "cyan")
                     + ui.paint("!", "dim"))

    if sel_id == "demo":
        right.append("")
        right.append(ui.paint("Demo input: Base64 -> Hex -> readable flag", "dim"))

    left_box = _pane("Menu", menu_lines, lw, h, "cyan")
    right_box = _pane("Welcome to AutoCrypt", right, rw, h, "cyan")
    return _hstack(left_box, right_box, gap=1)


def _render_solving(state: TUIState, w: int, h: int) -> list[str]:
    g = ui._glyphs()
    elapsed = max(0.0, time.monotonic() - state.solve_started)
    budget = max(1.0, float(state.settings.get("timeout", 20.0)))
    spin = g["spin"][state.solve_frame % len(g["spin"])]
    ratio = min(1.0, elapsed / budget)
    bar_w = max(20, min(46, w - 20))
    filled = round(ratio * bar_w)
    pbar = ui.paint(g["full"] * filled, "cyan") + ui.paint(g["empty"] * (bar_w - filled), "dim")

    rem = max(0.0, budget - elapsed)
    lines = [""] * max(1, (h - 10) // 2)
    lines.extend([
        ui.paint(f"  {spin}  Working on your message…", "bold_cyan"),
        "",
        f"  [{pbar}]  {elapsed:4.1f}s",
        "",
        ui.paint(f"  Trying method: {state.solve_active}", "dim"),
        ui.paint(f"  Will stop automatically in {rem:.0f}s if nothing is found.", "dim"),
        "",
        ui.paint("  Press Esc anytime to cancel.", "dim"),
    ])
    return _pane("Decoding", lines, w, h, "cyan")


def _render_results(state: TUIState, w: int, h: int) -> list[str]:
    g = ui._glyphs()
    results = state.solve_results or []
    if not results:
        lines = [
            "",
            ui.paint("  Couldn't decode this message yet.", "bold_yellow"),
            "",
            "  It may be encrypted with a strong password or a modern cipher.",
            "",
            ui.paint("  Things you can try:", "bold"),
            f"    {g['dot']} If you know a password or key, add it in " + ui.paint("Options", "cyan") + ".",
            f"    {g['dot']} Raise the " + ui.paint("Time limit", "cyan") + " in Options (try 60s).",
            f"    {g['dot']} Make sure you copied the entire message with no missing letters.",
            f"    {g['dot']} Press " + ui.paint("Esc", "cyan") + " to go back and try another input.",
        ]
        return _pane("No answer found", lines, w, h, "yellow", f"{state.solve_elapsed:.1f}s")

    split = w >= 82 and len(results) > 1
    lw = max(28, min(36, int(w * 0.36))) if split else 0
    rw = (w - lw - 1) if split else w

    left_lines: list[str] = []
    if split:
        max_vis = max(1, (h - 2) // 2)
        idx = max(0, min(state.result_idx, len(results) - 1))
        state.result_idx = idx
        start = max(0, min(idx - max_vis // 2, len(results) - max_vis))
        for i in range(start, min(len(results), start + max_vis)):
            it = results[i]
            sel = (i == idx)
            pct = int(round(float(it.get("confidence", 0.0)) * 100))
            tag = "FLAG" if it.get("is_flag") else f"{pct}%"
            preview = str(it.get("plaintext", "")).replace("\n", " ").strip()
            row_y = 2 + len(left_lines)
            state.hitboxes.append((row_y, 0, lw, ("result", i)))
            state.hitboxes.append((row_y + 1, 0, lw, ("result", i)))
            if sel:
                left_lines.append(_c(_SEL_ROW, _pad_cell(f" {g['arrow']} #{i + 1}  {tag}", lw - 4)))
                left_lines.append(_c(_SEL_ROW, _pad_cell(f"   {preview}", lw - 4)))
            else:
                hc = "bold_green" if it.get("is_flag") else "cyan"
                left_lines.append(f"   {ui.paint(f'#{i + 1}  {tag}', hc)}")
                left_lines.append(ui.paint(f"   {_clip_ansi(preview, lw - 7)}", "dim"))

    idx = max(0, min(state.result_idx, len(results) - 1))
    cur = results[idx]
    plain = str(cur.get("plaintext", ""))
    is_flag = bool(cur.get("is_flag"))
    conf = float(cur.get("confidence", 0.0))
    pct = int(round(conf * 100))

    headline = (
        ui.paint("Answer found!", "bold_green")
        if is_flag
        else (ui.paint("Likely answer", "bold_cyan") if conf >= 0.75 else ui.paint("Possible answer", "bold_yellow"))
    )
    detail: list[str] = [
        f"  {headline}  " + ui.paint(f"({pct}% sure  {g['dot']}  {state.solve_elapsed:.2f}s)", "dim"),
        "",
    ]

    if state.show_hex:
        detail.append(ui.paint("  Raw bytes (hex view — press x for normal text):", "dim"))
        detail.extend("  " + ln for ln in _hex_dump(plain.encode("utf-8", "replace"), rw - 6, max_rows=max(4, h - 10)))
    else:
        flag_re = None
        try:
            flag_re = re.compile(state.settings["flag_format"], re.DOTALL)
        except re.error:
            pass
        wrapped = _wrap_text(plain[:4000], rw - 8)
        for ln in wrapped[:max(4, h - (12 if state.show_details else 8))]:
            shown = ui._highlight_flag(ln, flag_re) if (is_flag and ui._color_on()) else ln
            detail.append("  " + shown)
        if len(plain) > 4000:
            detail.append(ui.paint("  … (trimmed — press w to save the full message)", "dim"))

    if state.show_details:
        detail.append("")
        detail.append(ui.paint("  " + g["h"] * max(10, rw - 8), "dim"))
        detail.append(f"  {ui.paint('How it was solved:', 'bold')} {_human_chain(cur.get('chain', ''))}")
        try:
            from autocrypt.explain import explain_chain
            for step in list(explain_chain(cur.get("chain", "")))[:3]:
                detail.append(ui.paint(f"    {g['tree']} {step}", "dim"))
        except Exception:
            pass
        fp = state.solve_fp or {}
        if fp:
            detail.append(ui.paint(
                f"  Input: {fp.get('length', 0)} bytes, type={fp.get('charset', '?')}, "
                f"randomness={fp.get('entropy', 0.0):.2f}/8", "dim"
            ))
    else:
        detail.append("")
        detail.append(ui.paint(f"  Solved using: {_human_chain(cur.get('chain', ''))}", "dim"))
        detail.append(ui.paint("  Press d to see full details, or c to copy this answer.", "dim"))

    rcolor = "green" if is_flag else "cyan"
    title = "Decoded message" if not split else f"Answer #{idx + 1}"
    if not split:
        return _pane(title, detail, w, h, rcolor, f"{state.solve_elapsed:.2f}s")
    left_box = _pane(f"Answers ({len(results)})", left_lines, lw, h, rcolor)
    right_box = _pane(title, detail, rw, h, rcolor, "HEX" if state.show_hex else "TEXT")
    return _hstack(left_box, right_box, gap=1)


def _render_settings(state: TUIState, w: int, h: int) -> list[str]:
    g = ui._glyphs()
    st = state.settings
    lines: list[str] = [ui.paint("  Pick an option below. Use ←/→ to cycle, or Enter to type a value.", "dim"), ""]
    for i, (key, label, help_txt) in enumerate(SETTING_ITEMS):
        val = st.get(key)
        if key == "smartblob_identifier":
            disp = "On" if val else "Off"
        elif key == "timeout":
            disp = f"{float(val):g} seconds"
        elif key == "profile":
            disp = PROFILE_LABELS.get(str(val), str(val))
        elif val == "" or val is None:
            disp = "None"
        else:
            disp = str(val)
        sel = (i == state.settings_idx)
        row_y = 2 + len(lines)
        state.hitboxes.append((row_y, 0, w, ("setting", i)))
        prefix = f" {g['arrow']} " if sel else "   "
        if sel:
            lines.append(_c(_SEL_ROW, _pad_cell(f"{prefix}{label:<20}  {disp}", w - 4)))
            lines.append(ui.paint(f"      {help_txt}", "cyan"))
        else:
            vc = "green" if key == "smartblob_identifier" and val else "white"
            lines.append(f"{prefix}{ui.paint(f'{label:<20}', 'cyan')}  {ui.paint(disp, vc)}")
    return _pane("Options", lines, w, h, "cyan", "Esc when done")


def _render_solvers(state: TUIState, w: int, h: int) -> list[str]:
    g = ui._glyphs()
    items = state.filtered_solvers()
    split = w >= 78
    lw = max(28, min(36, int(w * 0.38))) if split else w
    rw = w - lw - 1 if split else w
    if items:
        state.solver_idx = max(0, min(state.solver_idx, len(items) - 1))
    idx = state.solver_idx

    search_line = ui.paint(" Search: ", "bold_cyan") + (
        state.solver_query + ui.paint("_", "bold_cyan")
        if state.solver_query or True else ""
    )
    left_lines = [search_line, ui.paint(g["h"] * max(6, lw - 4), "dim")]
    list_h = max(2, h - 4)
    start = max(0, min(idx - list_h // 2, max(0, len(items) - list_h)))
    for i in range(start, min(len(items), start + list_h)):
        name = items[i][0]
        row_y = 2 + len(left_lines)
        state.hitboxes.append((row_y, 0, lw, ("solver", i)))
        if i == idx:
            left_lines.append(_c(_SEL_ROW, _pad_cell(f" {g['arrow']} {name}", lw - 4)))
        else:
            left_lines.append(f"   {name}")
    if not items:
        left_lines.append(ui.paint("   No matching ciphers.", "yellow"))

    if not split:
        return _pane(f"Supported Ciphers ({len(items)})", left_lines, w, h, "cyan")

    if items:
        name, desc, ex = items[idx]
        detail = [
            "",
            ui.paint(name, "bold_cyan"),
            "",
            *_wrap_text(desc, rw - 6),
            "",
            ui.paint("Looks like:", "bold"),
            *_wrap_text(ex, rw - 6),
        ]
    else:
        detail = ["", ui.paint("  Try clearing your search with Backspace.", "dim")]
    return _hstack(
        _pane(f"Ciphers ({len(items)})", left_lines, lw, h, "cyan"),
        _pane("About", detail, rw, h, "cyan"),
        gap=1,
    )


def _render_history(state: TUIState, w: int, h: int) -> list[str]:
    g = ui._glyphs()
    if not state.history:
        return _pane("Recent Solves", [
            "",
            ui.paint("  Nothing solved yet.", "dim"),
            "",
            ui.paint("  Once you decode a message, it will show up here so you can re-open it anytime.", "dim"),
        ], w, h, "cyan")
    items = list(reversed(state.history))
    state.history_idx = max(0, min(state.history_idx, len(items) - 1))
    lines = [""]
    for i, rec in enumerate(items[:max(1, h - 4)]):
        sel = (i == state.history_idx)
        row_y = 2 + len(lines)
        state.hitboxes.append((row_y, 0, w, ("history", i)))
        ts = rec.get("time", "")
        lbl = rec.get("preview") or rec.get("summary", "(empty)")
        prefix = f" {g['arrow']} " if sel else "   "
        if sel:
            lines.append(_c(_SEL_ROW, _pad_cell(f"{prefix}{ts}  {lbl}", w - 4)))
        else:
            col = "green" if rec.get("is_flag") else "white"
            lines.append(ui.paint(f"{prefix}{ts}  {_clip_ansi(lbl, w - 16)}", col))
    return _pane("Recent Solves", lines, w, h, "cyan", "Enter to open")


def _overlay_modal(base_rows: list[str], modal: InputModal, w: int, h: int) -> list[str]:
    """Composite a crisp centered popup dialog over the current screen."""
    mw = max(40, min(74, w - 6))
    inner_w = mw - 4
    body: list[str] = [ui.paint(modal.hint, "dim"), ""]

    if modal.multiline:
        box_h = max(4, min(8, h - 13))
        wrapped = _wrap_text(modal.value + "_", inner_w - 2) if modal.value else ["_"]
        shown = wrapped[-box_h:]
        while len(shown) < box_h:
            shown.append("")
        g = ui._glyphs()
        body.append(ui.paint(g["h"] * inner_w, "dim"))
        for ln in shown:
            body.append(f" {ln}")
        body.append(ui.paint(g["h"] * inner_w, "dim"))
        chars = len(modal.value)
        if chars:
            body.append(ui.paint(f" {chars} characters pasted — ready to decode!", "green"))
        else:
            body.append(ui.paint(" Tip: Press Ctrl+V (or Cmd+V) to paste right here.", "dim"))
    else:
        shown = modal.value[-(inner_w - 4):]
        field_text = _pad_cell(f" {shown}_", inner_w)
        body.append(_c("\033[48;5;236m\033[97m", field_text))
        if modal.suggestions:
            body.append("")
            body.append(ui.paint(" Matches: " + ", ".join(modal.suggestions[:4]), "dim"))

    body.append("")
    ok_btn = _c(_BTN_ACTIVE, f"  {modal.submit_label}  ")
    cancel_btn = _c(_BTN_IDLE, "  Cancel (Esc)  ")
    body.append(f"  {ok_btn}   {cancel_btn}")

    mh = len(body) + 2
    box = _pane(modal.title, body, mw, mh, "cyan")
    x0 = max(0, (w - mw) // 2)
    y0 = max(1, (h - mh) // 2)

    out = list(base_rows)
    for dy, brow in enumerate(box):
        y = y0 + dy
        if 0 <= y < len(out):
            left_part = _clip_ansi(out[y], x0)
            left_pad = left_part + (" " * max(0, x0 - ui._vis_len(left_part)))
            # Dim right remainder simply with spaces to avoid ANSI misalignment
            right_len = max(0, w - x0 - mw)
            out[y] = _pad_cell(left_pad + brow + (" " * right_len), w)
    return out


def render_frame(state: TUIState, w: int, h: int) -> str:
    state.hitboxes = []
    body_h = max(6, h - 3)
    if state.view == "home":
        body = _render_home(state, w, body_h)
    elif state.view == "solving":
        body = _render_solving(state, w, body_h)
    elif state.view == "results":
        body = _render_results(state, w, body_h)
    elif state.view == "settings":
        body = _render_settings(state, w, body_h)
    elif state.view == "solvers":
        body = _render_solvers(state, w, body_h)
    elif state.view == "history":
        body = _render_history(state, w, body_h)
    else:
        body = _render_home(state, w, body_h)

    rows = [render_header(state, w)]
    rows.extend(body[:body_h])
    while len(rows) < h - 2:
        rows.append(" " * w)
    rows.extend(render_footer(state, w))
    if state.modal is not None:
        rows = _overlay_modal(rows, state.modal, w, h)
    return HOME_POS + "\n".join(r + CLR_EOL for r in rows[:h])


# ---------------------------------------------------------------------------
# Keystroke + bracketed paste + SGR mouse reader
# ---------------------------------------------------------------------------
def _parse_sgr_mouse(seq: bytes) -> tuple | None:
    """Parse SGR mouse sequence like b'[<0;12;5M' -> ('MOUSE', btn, col, row)."""
    m = re.fullmatch(rb"\[<(\d+);(\d+);(\d+)([mM])", seq)
    if not m:
        return None
    btn, col, row, kind = int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(4)
    if kind == b"M" and btn == 0:
        return ("CLICK", col - 1, row - 1)
    if kind == b"M" and btn == 64:
        return "UP"
    if kind == b"M" and btn == 65:
        return "DOWN"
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


def _decode_posix_key(fd: int, timeout: float = 0.1):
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
        mapping = {
            b"[A": "UP", b"OA": "UP",
            b"[B": "DOWN", b"OB": "DOWN",
            b"[C": "RIGHT", b"OC": "RIGHT",
            b"[D": "LEFT", b"OD": "LEFT",
            b"[5~": "PGUP", b"[6~": "PGDN",
            b"[H": "HOME", b"[1~": "HOME", b"OH": "HOME",
            b"[F": "END", b"[4~": "END", b"OF": "END",
            b"\r": "ALT_ENTER", b"\n": "ALT_ENTER",
        }
        return mapping.get(seq, "ESC" if not seq else "UNKNOWN")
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

    def read(self, timeout: float = 0.1):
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
                                "I": "PGUP", "Q": "PGDN", "G": "HOME", "O": "END"}.get(code, "UNKNOWN")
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
# Threaded solver execution (updates TUI smoothly without freezing)
# ---------------------------------------------------------------------------
def _run_solve(reader: KeyReader, state: TUIState, data: bytes, params: str = "",
               label: str = "message", notes: list[str] | None = None) -> None:
    import autocrypt
    from autocrypt.failures import DEFAULT_FILE

    state.modal = None
    state.prev_view = state.view
    state.view = "solving"
    state.active_data = data
    state.active_params = params
    state.active_label = label
    state.solve_notes = list(notes or [])
    state.solve_started = time.monotonic()
    state.solve_active = "Analyzing text…"
    state.solve_frame = 0
    state.solve_count = 0

    done = threading.Event()
    box_out: dict = {}

    def progress(name: str) -> None:
        if name:
            state.solve_active = name
            state.solve_count += 1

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
            box_out["ctx"] = ctx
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

    if cancelled:
        state.view = "home"
        state.set_toast("Cancelled.", "yellow")
        return
    if "error" in box_out:
        state.view = "home"
        state.set_toast(f"Something went wrong: {box_out['error']}", "red", 4.0)
        return

    elapsed = time.monotonic() - state.solve_started
    state.solve_fp = box_out["fp"]
    state.solve_results = box_out["results"]
    state.solve_status = box_out["status"]
    state.solve_ctx = box_out["ctx"]
    state.solve_elapsed = elapsed
    state.result_idx = 0
    state.show_hex = False
    state.show_details = False
    state.view = "results"

    res = state.solve_results
    if res:
        top = res[0]
        is_flag = bool(top.get("is_flag"))
        pv = str(top.get("plaintext", "")).replace("\n", " ").strip()[:48]
        summary = f"{'[FLAG] ' if is_flag else ''}{pv}"
    else:
        is_flag = False
        pv = f"{label}: no answer found"
        summary = pv
    state.history.append({
        "time": time.strftime("%H:%M"),
        "label": label,
        "preview": pv,
        "summary": summary,
        "count": len(res),
        "is_flag": is_flag,
        "elapsed": elapsed,
        "data": data,
        "params": params,
        "notes": list(notes or []),
        "fp": state.solve_fp,
        "results": list(res),
        "status": state.solve_status,
        "ctx": state.solve_ctx,
    })
    if res and res[0].get("is_flag"):
        state.set_toast("Solved! Press c to copy your answer.", "bold_green", 4.0)


# ---------------------------------------------------------------------------
# Modal handling (everything stays inside the TUI!)
# ---------------------------------------------------------------------------
def _update_file_suggestions(modal: InputModal) -> None:
    if modal.kind != "file":
        return
    p = os.path.expanduser(modal.value.strip())
    if not p:
        hits = sorted(os.listdir("."))[:6]
    else:
        hits = sorted(glob.glob(p + "*"))[:6]
    modal.suggestions = [os.path.basename(h.rstrip("/")) or h for h in hits]


def _submit_modal(reader: KeyReader, state: TUIState) -> None:
    m = state.modal
    if m is None:
        return
    val = m.value.strip()
    kind = m.kind
    state.modal = None

    if kind == "paste":
        if not val:
            state.set_toast("Paste a message first.", "yellow")
            return
        _run_solve(reader, state, m.value.encode("utf-8"), label="pasted message")
    elif kind == "file":
        if not val:
            return
        import shlex
        import autocrypt.challenge as challenge
        try:
            data, notes, source = challenge.load([os.path.expanduser(p) for p in shlex.split(val)])
        except (OSError, ValueError) as exc:
            state.set_toast(f"Could not open file: {exc}", "red", 4.0)
            return
        _run_solve(reader, state, data, label=source or val, notes=notes)
    elif kind == "rsa":
        if not val:
            return
        fields, _unknown = ui._parse_rsa_spec(m.value)
        if "n" not in fields or "c" not in fields or ("e" not in fields and "d" not in fields):
            state.set_toast("Please include n, c, and e (or d).", "red", 4.0)
            return
        spec = ",".join(f"{k}={fields[k]}" for k in ("n", "e", "c", "p", "q", "d") if k in fields)
        _run_solve(reader, state, spec.encode("utf-8"), params=spec, label="RSA puzzle")
    elif kind == "save":
        res = state.solve_results or []
        if not val or not res:
            return
        try:
            out = Path(os.path.expanduser(val))
            if out.parent and not out.parent.exists():
                out.parent.mkdir(parents=True, exist_ok=True)
            if out.suffix.lower() == ".json":
                public = [{k: row[k] for k in ("chain", "plaintext", "confidence", "is_flag")} for row in res]
                out.write_text(json.dumps(public, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            else:
                text = "\n\n".join(
                    f"{i}. {row['chain']}\n{row['plaintext']}" for i, row in enumerate(res, 1)
                )
                out.write_text(text + "\n", encoding="utf-8")
            state.set_toast(f"Saved to {out}", "green")
        except OSError as exc:
            state.set_toast(f"Could not save: {exc}", "red", 4.0)
    elif kind == "setting":
        k = m.setting_key
        st = state.settings
        try:
            if k == "flag_format":
                ok, err = ui._valid_regex(m.value)
                if not ok:
                    raise ValueError(err)
                st[k] = m.value
                st["flag_format_explicit"] = True
            elif k == "timeout":
                v = float(val)
                if v <= 0:
                    raise ValueError("must be greater than 0")
                st[k] = v
            elif k == "top":
                v = int(val)
                if v < 1:
                    raise ValueError("must be at least 1")
                st[k] = v
            else:
                st[k] = val if k in ("key", "wordlist") else m.value
            state.set_toast("Saved!", "green")
        except ValueError as exc:
            state.set_toast(f"Invalid value: {exc}", "red", 4.0)


def _handle_modal_key(reader: KeyReader, state: TUIState, key) -> None:
    m = state.modal
    if m is None:
        return
    if key == "ESC":
        state.modal = None
        return
    if isinstance(key, tuple) and key[0] == "PASTE":
        m.value += key[1]
        if not m.multiline:
            m.value = m.value.replace("\n", " ").strip()
        _update_file_suggestions(m)
        return
    if key == "BACKSPACE":
        m.value = m.value[:-1]
        _update_file_suggestions(m)
        return
    if key == "TAB" and m.kind == "file":
        p = os.path.expanduser(m.value.strip())
        matches = sorted(glob.glob(p + "*")) if p else sorted(os.listdir("."))
        if matches:
            m.value = matches[0] + ("/" if os.path.isdir(matches[0]) else "")
            _update_file_suggestions(m)
        return
    if key in ("CTRL_D", "ALT_ENTER"):
        _submit_modal(reader, state)
        return
    if key == "ENTER":
        if m.multiline and not m.value.strip():
            return
        _submit_modal(reader, state)
        return
    if isinstance(key, str) and len(key) == 1 and key.isprintable():
        m.value += key
        _update_file_suggestions(m)


def _open_home_action(reader: KeyReader, state: TUIState, action: str) -> bool:
    """Execute a home menu action. Returns False to exit."""
    if action == "paste":
        state.modal = InputModal(
            kind="paste",
            title="Decode a message",
            hint="Paste your secret text below and press Enter to crack it.",
            multiline=True,
            submit_label="Decode",
        )
    elif action == "file":
        m = InputModal(
            kind="file",
            title="Open a file",
            hint="Type a file path (press Tab to autocomplete).",
            submit_label="Open",
        )
        _update_file_suggestions(m)
        state.modal = m
    elif action == "rsa":
        state.modal = InputModal(
            kind="rsa",
            title="Solve RSA numbers",
            hint="Paste n=..., e=..., c=... (Ctrl+V works for multi-line).",
            multiline=True,
            submit_label="Solve",
        )
    elif action == "demo":
        _run_solve(reader, state, DEMO_SAMPLE, label="sample puzzle")
    elif action == "history":
        state.view = "history"
    elif action == "solvers":
        state.view = "solvers"
    elif action == "settings":
        state.prev_view = "home"
        state.view = "settings"
    elif action == "quit":
        return False
    return True


def _adjust_setting(state: TUIState, key: str, delta: int = 0) -> None:
    st = state.settings
    if key == "smartblob_identifier":
        st[key] = not st.get(key, True)
        try:
            from autocrypt import blobidentifier as _bi
            _bi.save_saved(st[key])
        except Exception:
            pass
        state.set_toast(f"Auto-detect helper: {'On' if st[key] else 'Off'}", "green")
    elif key == "profile":
        st[key] = _cycle(st.get(key, "flag"), PROFILES, delta or 1)
        state.set_toast(f"Now looking for: {PROFILE_LABELS[st[key]]}", "green")
    elif key == "timeout" and delta != 0:
        st[key] = _cycle(float(st.get(key, 20.0)), TIMEOUT_PRESETS, delta)
        state.set_toast(f"Time limit: {st[key]:g}s", "green")
    elif key == "top" and delta != 0:
        st[key] = _cycle(int(st.get(key, 10)), TOP_PRESETS, delta)
        state.set_toast(f"Max answers: {st[key]}", "green")
    else:
        meta = {k: (lbl, desc) for k, lbl, desc in SETTING_ITEMS}
        lbl, desc = meta[key]
        state.modal = InputModal(
            kind="setting",
            title=lbl,
            hint=desc,
            value=str(st.get(key, "") or ""),
            setting_key=key,
            submit_label="Save",
        )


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

    state = TUIState(settings=settings, catalog=_solver_catalog())
    sys.stdout.write(ENTER_ALT)
    sys.stdout.flush()
    try:
        with KeyReader() as reader:
            while True:
                w, h = _size()
                sys.stdout.write(render_frame(state, w, h))
                sys.stdout.flush()
                key = reader.read(0.15)
                if key is None:
                    continue
                if key == "CTRL_C":
                    return 0

                # Modal intercepts input cleanly inside the screen
                if state.modal is not None:
                    _handle_modal_key(reader, state, key)
                    continue

                # Handle mouse clicks on hitboxes
                if isinstance(key, tuple) and key[0] == "CLICK":
                    _, mx, my = key
                    for ry, x0, x1, act in state.hitboxes:
                        if my == ry and x0 <= mx < x1:
                            kind, idx = act
                            if kind == "menu":
                                state.menu_idx = idx
                                if not _open_home_action(reader, state, MENU_ITEMS[idx][0]):
                                    return 0
                            elif kind == "result":
                                state.result_idx = idx
                            elif kind == "setting":
                                state.settings_idx = idx
                                _adjust_setting(state, SETTING_ITEMS[idx][0], delta=0)
                            elif kind == "solver":
                                state.solver_idx = idx
                            elif kind == "history":
                                state.history_idx = idx
                            break
                    continue

                # Quick paste from home or results
                if isinstance(key, tuple) and key[0] == "PASTE":
                    if key[1].strip():
                        _run_solve(reader, state, key[1].encode("utf-8"), label="pasted message")
                    continue

                if state.view == "home":
                    if key in ("UP", "k"):
                        state.menu_idx = (state.menu_idx - 1) % len(MENU_ITEMS)
                    elif key in ("DOWN", "j"):
                        state.menu_idx = (state.menu_idx + 1) % len(MENU_ITEMS)
                    elif key in ("q", "CTRL_D"):
                        return 0
                    elif key == "ENTER":
                        if not _open_home_action(reader, state, MENU_ITEMS[state.menu_idx][0]):
                            return 0
                    elif key in ("1", "2", "3", "4", "5", "6", "7", "8"):
                        idx = int(key) - 1
                        state.menu_idx = idx
                        if not _open_home_action(reader, state, MENU_ITEMS[idx][0]):
                            return 0

                elif state.view == "results":
                    res = state.solve_results or []
                    if key in ("q", "CTRL_D"):
                        return 0
                    elif key in ("ESC", "b"):
                        state.view = "home"
                    elif key in ("UP", "k") and res:
                        state.result_idx = (state.result_idx - 1) % len(res)
                    elif key in ("DOWN", "j") and res:
                        state.result_idx = (state.result_idx + 1) % len(res)
                    elif key == "c" and res:
                        state.set_toast(_copy_to_clipboard(str(res[state.result_idx].get("plaintext", ""))), "green")
                    elif key == "d":
                        state.show_details = not state.show_details
                    elif key == "x":
                        state.show_hex = not state.show_hex
                    elif key == "w" and res:
                        state.modal = InputModal(
                            kind="save",
                            title="Save answers",
                            hint="Enter a filename like answer.txt or answer.json.",
                            value="answer.txt",
                            submit_label="Save",
                        )
                    elif key == "r" and res:
                        pt = str(res[state.result_idx].get("plaintext", ""))
                        if pt:
                            _run_solve(reader, state, pt.encode("utf-8"), label="decoded again")

                elif state.view == "settings":
                    if key in ("q", "CTRL_D"):
                        return 0
                    elif key in ("ESC", "b"):
                        state.view = state.prev_view if state.prev_view in ("home", "results") else "home"
                    elif key in ("UP", "k"):
                        state.settings_idx = (state.settings_idx - 1) % len(SETTING_ITEMS)
                    elif key in ("DOWN", "j"):
                        state.settings_idx = (state.settings_idx + 1) % len(SETTING_ITEMS)
                    elif key in ("LEFT", "h"):
                        _adjust_setting(state, SETTING_ITEMS[state.settings_idx][0], delta=-1)
                    elif key in ("RIGHT", "l"):
                        _adjust_setting(state, SETTING_ITEMS[state.settings_idx][0], delta=1)
                    elif key in ("ENTER", " "):
                        _adjust_setting(state, SETTING_ITEMS[state.settings_idx][0], delta=0)

                elif state.view == "solvers":
                    items = state.filtered_solvers()
                    if key == "ESC":
                        if state.solver_query:
                            state.solver_query = ""
                            state.solver_idx = 0
                        else:
                            state.view = "home"
                    elif key == "BACKSPACE":
                        state.solver_query = state.solver_query[:-1]
                        state.solver_idx = 0
                    elif key == "UP" and items:
                        state.solver_idx = (state.solver_idx - 1) % len(items)
                    elif key == "DOWN" and items:
                        state.solver_idx = (state.solver_idx + 1) % len(items)
                    elif isinstance(key, str) and len(key) == 1 and key.isprintable():
                        state.solver_query += key
                        state.solver_idx = 0

                elif state.view == "history":
                    if key in ("q", "CTRL_D"):
                        return 0
                    elif key in ("ESC", "b"):
                        state.view = "home"
                    elif key in ("UP", "k") and state.history:
                        state.history_idx = (state.history_idx - 1) % len(state.history)
                    elif key in ("DOWN", "j") and state.history:
                        state.history_idx = (state.history_idx + 1) % len(state.history)
                    elif key == "ENTER" and state.history:
                        rec = state.history[len(state.history) - 1 - state.history_idx]
                        state.solve_fp = rec["fp"]
                        state.solve_results = rec["results"]
                        state.solve_status = rec["status"]
                        state.solve_ctx = rec["ctx"]
                        state.solve_elapsed = rec["elapsed"]
                        state.solve_notes = rec["notes"]
                        state.result_idx = 0
                        state.view = "results"
    finally:
        sys.stdout.write(EXIT_ALT)
        sys.stdout.flush()
