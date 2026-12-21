"""Full-screen interactive terminal UI (TUI) for autocrypt.

Stdlib-only (no curses/textual dependency): uses raw single-keystroke input
via termios/tty (POSIX) or msvcrt (Windows), alternate screen buffer,
flicker-free full-frame rendering, ANSI-safe split panes, and clean restoration
on exit/Ctrl-C.
"""
from __future__ import annotations

import base64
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

ENTER_ALT = "\033[?1049h\033[?25l"
EXIT_ALT = "\033[?25h\033[?1049l"
HOME_POS = "\033[H"
CLR_EOL = "\033[K"

# Extended keycap colors (gracefully ignored when color is off)
_REV_CYAN = "\033[1;30;46m"
_REV_GREEN = "\033[1;30;42m"
_REV_WHITE = "\033[1;30;47m"
_SEL_ROW = "\033[48;5;24m\033[97m"
_TITLE_BG = "\033[48;5;236m"
_RESET = "\033[0m"

PROFILES = ("flag", "token", "readable", "none")
TIMEOUT_PRESETS = (5.0, 10.0, 20.0, 30.0, 60.0, 120.0)
TOP_PRESETS = (3, 5, 10, 25, 50, 200)

MENU_ITEMS = [
    ("paste",   "Paste ciphertext",     "p", "Paste any encoded, classical, XOR, or mystery blob and auto-crack it."),
    ("file",    "Load file / challenge", "f", "Analyze a ciphertext .txt, PNG/WAV stego file, or challenge .py script."),
    ("rsa",     "RSA studio (n, e, c)", "r", "Paste labeled RSA parameters (auto-detects hex and decimal values)."),
    ("smart",   "Smart search mode",    "m", "Deterministic node-budget best-first search across parallel workers."),
    ("solvers", "Solver browser",       "/", "Search and inspect all registered ciphers, encodings, and math attacks."),
    ("history", "Session history",      "h", "Browse and reopen results solved during this terminal session."),
    ("settings","Settings",             "s", "Tune timeout, scoring profile, flag regex, cipher key, and smartblob."),
    ("quit",    "Quit",                 "q", "Exit autocrypt and restore your terminal."),
]

SETTING_ITEMS = [
    ("flag_format",          "Flag format"),
    ("timeout",              "Timeout (s)"),
    ("top",                  "Top-N results"),
    ("profile",              "Scoring profile"),
    ("key",                  "Cipher key"),
    ("known_plaintext",      "Known-plaintext crib"),
    ("wordlist",             "Wordlist path"),
    ("smartblob_identifier", "Smartblob Identifier"),
]


# ---------------------------------------------------------------------------
# Pure layout helpers (ANSI-safe, exact cell dimensions)
# ---------------------------------------------------------------------------
def _c(code: str, text: str) -> str:
    return f"{code}{text}{_RESET}" if ui._color_on() else str(text)


def _size() -> tuple[int, int]:
    ts = shutil.get_terminal_size((90, 26))
    return max(40, ts.columns), max(14, ts.lines)


def _clip_ansi(text: str, width: int) -> str:
    """Clip text to at most `width` visible cells without cutting ANSI codes."""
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
    """Render a bordered rounded box of EXACT dimensions (w cols x h rows)."""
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
    out = []
    for i in range(height):
        l = left[i] if i < len(left) else " " * lw
        r = right[i] if i < len(right) else " " * rw
        out.append(l + sp + r)
    return out


def _keycap(key: str, label: str) -> str:
    return f"{_c(_REV_CYAN, f' {key} ')} {ui.paint(label, 'dim')}"


def _solver_catalog() -> list[tuple[str, str, str]]:
    try:
        import autocrypt.solvers  # noqa: F401
        from autocrypt.core import REGISTRY
        names = sorted({s.name for s in REGISTRY}, key=str.lower)
    except Exception:
        names = sorted(ui._HELP.keys(), key=str.lower)
    rows = []
    for name in names:
        desc, ex = ui._HELP.get(name, ("Registered solver.", "unknown ciphertext"))
        rows.append((name, desc, ex))
    return rows


def _hex_dump(data: bytes, width: int, max_rows: int = 60) -> list[str]:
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
    """Best-effort clipboard copy via OSC 52 plus native OS tools."""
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
                return f"Copied via {cmd[0]}"
            except Exception:
                continue
    return "Sent OSC 52 clipboard sequence"


# ---------------------------------------------------------------------------
# TUI State
# ---------------------------------------------------------------------------
@dataclass
class TUIState:
    settings: dict
    view: str = "home"  # home | solving | results | settings | solvers | history
    prev_view: str = "home"
    menu_idx: int = 0
    settings_idx: int = 0
    result_idx: int = 0
    result_scroll: int = 0
    solver_idx: int = 0
    solver_query: str = ""
    solver_searching: bool = False
    history_idx: int = 0

    show_hex: bool = False
    show_explain: bool = True

    catalog: list[tuple[str, str, str]] = field(default_factory=list)
    history: list[dict] = field(default_factory=list)

    # Active solve state
    active_data: bytes = b""
    active_params: str = ""
    active_label: str = ""
    solve_fp: dict | None = None
    solve_results: list | None = None
    solve_status: str = ""
    solve_ctx: object | None = None
    solve_elapsed: float = 0.0
    solve_notes: list[str] = field(default_factory=list)

    # Live progress ticker
    solve_started: float = 0.0
    solve_active: str = "starting"
    solve_trace: list[str] = field(default_factory=list)
    solve_frame: int = 0

    # Toast notification
    toast: str = ""
    toast_color: str = "green"
    toast_until: float = 0.0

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
    badge = _c(_REV_CYAN, " AUTOCRYPT ")
    ver = ui.paint(f"v{VERSION}", "bold_cyan")
    crumb = ui.paint(f" {g['arrow']} {state.view.upper()}", "bold")
    left = f"{badge} {ver}{crumb}"

    st = state.settings
    right_parts = [
        f"{st['timeout']:g}s",
        st.get("profile", "flag"),
        "SB:ON" if st.get("smartblob_identifier", True) else "SB:OFF",
    ]
    if st.get("key"):
        right_parts.append(f"key:{st['key'][:10]}")
    right = ui.paint(f" {g['dot']} ".join(right_parts) + " ", "dim")

    gap = max(1, w - ui._vis_len(left) - ui._vis_len(right))
    return _pad_cell(left + (" " * gap) + right, w)


def render_footer(state: TUIState, w: int) -> list[str]:
    lines: list[str] = []
    if state.toast and time.monotonic() < state.toast_until:
        lines.append(_pad_cell(ui.paint(f"  {state.toast}", state.toast_color), w))
    else:
        lines.append(" " * w)

    if state.view == "home":
        hints = [
            ("↑↓/jk", "Move"), ("Enter", "Open"), ("p", "Paste"), ("f", "File"),
            ("r", "RSA"), ("/", "Solvers"), ("s", "Settings"), ("q", "Quit"),
        ]
    elif state.view == "solving":
        hints = [("Esc/Ctrl+C", "Cancel solve")]
    elif state.view == "results":
        hints = [
            ("↑↓", "Rank"), ("r", "Peel top"), ("e", "Explain"), ("x", "Hex"),
            ("c", "Copy"), ("w", "Save"), ("b/Esc", "Back"), ("q", "Quit"),
        ]
    elif state.view == "settings":
        hints = [
            ("↑↓", "Select"), ("←→", "Cycle"), ("Enter/Space", "Edit/Toggle"),
            ("b/Esc", "Back"), ("q", "Quit"),
        ]
    elif state.view == "solvers":
        if state.solver_searching:
            hints = [("Type", "Filter"), ("Enter", "Lock filter"), ("Esc", "Clear")]
        else:
            hints = [("↑↓", "Browse"), ("/", "Search"), ("c", "Clear"), ("b/Esc", "Back"), ("q", "Quit")]
    elif state.view == "history":
        hints = [("↑↓", "Select"), ("Enter", "Open"), ("r", "Re-run"), ("b/Esc", "Back"), ("q", "Quit")]
    else:
        hints = [("q", "Quit")]

    bar = " ".join(_keycap(k, lbl) for k, lbl in hints)
    if ui._vis_len(bar) > w:
        bar = " ".join(f"{_c(_REV_CYAN, k)} {ui.paint(lbl, 'dim')}" for k, lbl in hints)
    lines.append(_pad_cell(bar, w))
    return lines


def _render_home(state: TUIState, w: int, h: int) -> list[str]:
    g = ui._glyphs()
    split = w >= 78
    menu_lines: list[str] = []
    for i, (key_id, label, hk, _desc) in enumerate(MENU_ITEMS):
        selected = (i == state.menu_idx)
        marker = f"{g['arrow']} " if selected else "  "
        tag = f"[{hk}]"
        row = f"{marker}{tag} {label}"
        if selected:
            menu_lines.append(_c(_SEL_ROW, _pad_cell(f" {row}", (w // 2 - 6) if split else w - 6)))
        else:
            menu_lines.append(f" {marker}{ui.paint(tag, 'cyan')} {label}")
        if key_id == "smart":
            menu_lines.append(ui.paint(" " + g["h"] * ((w // 2 - 8) if split else max(10, w - 8)), "dim"))

    if not split:
        return _pane("Actions", menu_lines, w, h, "cyan", f"{len(state.catalog)} solvers")

    lw = max(32, min(40, int(w * 0.42)))
    rw = w - lw - 1

    # Build right detail panel
    _, sel_label, sel_hk, sel_desc = MENU_ITEMS[state.menu_idx]
    right: list[str] = [
        ui.paint(f"{sel_label}", "bold_cyan") + ui.paint(f"  (shortcut: {sel_hk})", "dim"),
        "",
    ]
    right.extend(_wrap_text(sel_desc, rw - 4))
    right.append("")
    right.append(ui.paint("Active configuration", "bold"))
    st = state.settings
    right.append(f"  {ui.paint('Timeout  :', 'dim')} {st['timeout']:g}s   "
                 f"{ui.paint('Profile:', 'dim')} {st.get('profile', 'flag')}")
    right.append(f"  {ui.paint('Top-N    :', 'dim')} {st['top']}   "
                 f"{ui.paint('Key    :', 'dim')} {st['key'] or 'auto-crack'}")
    right.append(f"  {ui.paint('Smartblob:', 'dim')} "
                 f"{ui.paint('ON', 'green') if st.get('smartblob_identifier', True) else ui.paint('OFF', 'yellow')}   "
                 f"{ui.paint('Solvers:', 'dim')} {len(state.catalog)}")
    right.append("")
    right.append(ui.paint("Recent session solves", "bold"))
    if state.history:
        for rec in state.history[-5:][::-1]:
            status_c = "green" if rec.get("is_flag") else ("cyan" if rec.get("count") else "yellow")
            lbl = rec.get("summary", "(empty)")
            right.append(f"  {ui.paint(g['dot'], status_c)} {_clip_ansi(lbl, rw - 8)}")
    else:
        right.append(ui.paint("  No solves yet — press p to paste ciphertext.", "dim"))

    left_box = _pane("Menu", menu_lines, lw, h, "cyan", f"{len(MENU_ITEMS)} items")
    right_box = _pane("Overview", right, rw, h, "cyan", f"v{VERSION}")
    return _hstack(left_box, right_box, gap=1)


def _render_solving(state: TUIState, w: int, h: int) -> list[str]:
    g = ui._glyphs()
    elapsed = max(0.0, time.monotonic() - state.solve_started)
    budget = float(state.settings.get("timeout", 20.0))
    nb = state.settings.get("node_budget")
    spin = g["spin"][state.solve_frame % len(g["spin"])]

    ratio = min(1.0, elapsed / max(0.1, budget))
    bar_w = max(16, min(48, w - 26))
    filled = round(ratio * bar_w)
    bar_color = "red" if ratio >= 0.85 else "yellow" if ratio >= 0.6 else "cyan"
    pbar = ui.paint(g["full"] * filled, bar_color) + ui.paint(g["empty"] * (bar_w - filled), "dim")

    lines = [
        "",
        f"  {ui.paint(spin, 'bold_cyan')}  {ui.paint('Running best-first cryptographic search…', 'bold')}",
        "",
        f"  {ui.paint('Input   :', 'dim')} {state.active_label or 'ciphertext'} "
        f"({len(state.active_data)} bytes)",
        f"  {ui.paint('Active  :', 'dim')} {ui.paint(state.solve_active, 'bold_cyan')}",
        f"  {ui.paint('Elapsed :', 'dim')} {elapsed:5.1f}s / {budget:.0f}s  [{pbar}]"
        + (f"  (nodes: {nb})" if nb else ""),
        "",
        ui.paint("  Recent solvers tried:", "dim"),
    ]
    avail = max(2, h - 11)
    for name in state.solve_trace[-avail:][::-1]:
        lines.append(f"    {ui.paint(g['dot'], 'cyan')} {name}")
    return _pane("Solving", lines, w, h, "cyan", f"{elapsed:.1f}s")


def _render_results(state: TUIState, w: int, h: int) -> list[str]:
    g = ui._glyphs()
    results = state.solve_results or []
    fp = state.solve_fp or {}
    if not results:
        lines = [
            "",
            ui.paint(f"  Status: {state.solve_status or 'NOT_FOUND'}", "bold_yellow"),
            "",
        ]
        msg = {
            "TIMEOUT": "Time budget expired before a result was recovered. Try increasing Timeout in Settings (s).",
            "TOO_SHORT": "Input is too short for reliable statistical evidence.",
            "SOLVER_FAILED": "A solver raised an error or was cut short; output is unreliable.",
            "NOT_FOUND": "No weakness detected — input looks properly encrypted or random.",
        }.get(state.solve_status, "No result recovered.")
        lines.extend("  " + ln for ln in _wrap_text(msg, w - 8))
        lines.append("")
        if fp:
            lines.append(f"  {ui.paint('Fingerprint:', 'dim')} {fp.get('length', 0)} bytes, "
                         f"entropy {fp.get('entropy', 0.0):.3f} b/B, "
                         f"charset={fp.get('charset', '?')}, IC={fp.get('ic', 0.0):.4f}")
            hyps = ", ".join(f"{n} {p:.2f}" for n, p in (fp.get("hypotheses") or [])[:5])
            if hyps:
                lines.append(f"  {ui.paint('Hypotheses :', 'dim')} {hyps}")
        for note in state.solve_notes[:4]:
            lines.append(ui.paint(f"  Challenge  : {note}", "yellow"))
        lines.append("")
        lines.append(ui.format_timing(state.solve_ctx, state.solve_elapsed, state.settings["timeout"]))
        return _pane("No Weakness Found", lines, w, h, "yellow", f"{state.solve_elapsed:.2f}s")

    split = w >= 82
    lw = max(30, min(42, int(w * 0.40))) if split else w
    rw = w - lw - 1 if split else w

    # Left: scrollable ranked list
    list_h = max(3, h - 2)
    per_item = 2
    max_vis = max(1, list_h // per_item)
    idx = max(0, min(state.result_idx, len(results) - 1))
    state.result_idx = idx
    start = max(0, min(idx - max_vis // 2, len(results) - max_vis))

    left_lines: list[str] = []
    for i in range(start, min(len(results), start + max_vis)):
        item = results[i]
        selected = (i == idx)
        conf = float(item.get("confidence", 0.0))
        badge = " FLAG" if item.get("is_flag") else ""
        head = f"#{i + 1} {conf:.2f}{badge}"
        chain = item.get("chain", "")
        if selected:
            left_lines.append(_c(_SEL_ROW, _pad_cell(f" {g['arrow']} {head}", lw - 4)))
            left_lines.append(_c(_SEL_ROW, _pad_cell(f"   {chain}", lw - 4)))
        else:
            hc = "bold_green" if item.get("is_flag") else ("cyan" if conf >= 0.75 else "yellow")
            left_lines.append(f"   {ui.paint(head, hc)}")
            left_lines.append(ui.paint(f"   {_clip_ansi(chain, lw - 7)}", "dim"))

    if not split:
        return _pane(f"Results ({len(results)})", left_lines, w, h,
                     "green" if results[0].get("is_flag") else "cyan",
                     f"{state.solve_elapsed:.2f}s")

    # Right: selected candidate detail
    cur = results[idx]
    plain = str(cur.get("plaintext", ""))
    detail: list[str] = [
        f"{ui.paint(f'Candidate #{idx + 1}', 'bold')}  {ui.confidence_bar(cur.get('confidence', 0.0), 10)}"
        + (ui.paint(" [FLAG]", "bold_green") if cur.get("is_flag") else ""),
        f"{ui.paint('Chain:', 'dim')} {ui._format_chain(cur.get('chain', ''))}",
    ]
    reason = cur.get("_reason", "")
    if reason:
        detail.append(f"{ui.paint('Note :', 'dim')} {ui.paint(reason, 'yellow' if 'LOW' in reason else 'dim')}")

    if state.show_explain:
        try:
            from autocrypt.explain import explain_chain
            layers = list(explain_chain(cur.get("chain", "")))
            if layers:
                detail.append(ui.paint("Layers:", "dim"))
                for ln in layers[:4]:
                    detail.append(f"  {ui.paint(g['tree'], 'dim')} {_clip_ansi(ln, rw - 9)}")
        except Exception:
            pass

    detail.append(ui.paint(g["h"] * max(8, rw - 4), "dim"))
    mode_lbl = "HEX" if state.show_hex else "TEXT"
    detail.append(ui.paint(f"Plaintext ({mode_lbl}, {len(plain)} chars):", "bold"))

    if state.show_hex:
        detail.extend(_hex_dump(plain.encode("utf-8", "replace"), rw - 4, max_rows=max(4, h - len(detail) - 5)))
    else:
        flag_re = None
        try:
            flag_re = re.compile(state.settings["flag_format"], re.DOTALL)
        except re.error:
            pass
        wrapped = _wrap_text(plain[:4000], rw - 4)
        for ln in wrapped:
            if cur.get("is_flag") and ui._color_on():
                ln = ui._highlight_flag(ln, flag_re)
            detail.append(ln)
        if len(plain) > 4000:
            detail.append(ui.paint("[truncated — press w to save full plaintext]", "dim"))

    # Footer timing inside right pane bottom row if space permits
    max_body = h - 2
    if len(detail) > max_body - 2:
        detail = detail[:max_body - 2]
    while len(detail) < max_body - 1:
        detail.append("")
    detail.append(ui.format_timing(state.solve_ctx, state.solve_elapsed, state.settings["timeout"]))

    lcolor = "green" if results[0].get("is_flag") else "cyan"
    rcolor = "green" if cur.get("is_flag") else "cyan"
    left_box = _pane(f"Results ({idx + 1}/{len(results)})", left_lines, lw, h, lcolor,
                     f"{state.solve_elapsed:.2f}s")
    right_box = _pane("Inspector", detail, rw, h, rcolor, mode_lbl)
    return _hstack(left_box, right_box, gap=1)


def _render_settings(state: TUIState, w: int, h: int) -> list[str]:
    g = ui._glyphs()
    st = state.settings
    lines: list[str] = [ui.paint("  Use ↑↓ to select, ←→ to cycle presets, Enter/Space to edit or toggle.", "dim"), ""]
    for i, (key, label) in enumerate(SETTING_ITEMS):
        val = st.get(key)
        if key == "smartblob_identifier":
            disp = "ON" if val else "OFF"
        elif key == "timeout":
            disp = f"{float(val):g} seconds"
        elif val == "" or val is None:
            disp = "(auto / none)"
        else:
            disp = str(val)
        selected = (i == state.settings_idx)
        arrow = f"{g['arrow']} " if selected else "  "
        raw = f" {arrow}{label:<22} : {disp}"
        if selected:
            lines.append(_c(_SEL_ROW, _pad_cell(raw, w - 4)))
        else:
            vcolor = "green" if key == "smartblob_identifier" and val else ("yellow" if key == "smartblob_identifier" else "white")
            lines.append(f"   {ui.paint(f'{label:<22}', 'cyan')} : {ui.paint(disp, vcolor)}")
    lines.append("")
    lines.append(ui.paint("  Tip: Press s anywhere in the menu or results view to open Settings.", "dim"))
    return _pane("Settings", lines, w, h, "cyan", "auto-saved where supported")


def _render_solvers(state: TUIState, w: int, h: int) -> list[str]:
    g = ui._glyphs()
    items = state.filtered_solvers()
    split = w >= 78
    lw = max(28, min(36, int(w * 0.38))) if split else w
    rw = w - lw - 1 if split else w

    if items:
        idx = max(0, min(state.solver_idx, len(items) - 1))
        state.solver_idx = idx
    else:
        idx = 0

    search_bar = (
        ui.paint(" / ", "bold_cyan")
        + (state.solver_query or ui.paint("type to filter…", "dim"))
        + (ui.paint("_", "bold_cyan") if state.solver_searching else "")
    )
    list_h = max(2, h - 4)
    start = max(0, min(idx - list_h // 2, max(0, len(items) - list_h)))
    left_lines = [search_bar, ui.paint(g["h"] * max(6, lw - 4), "dim")]
    for i in range(start, min(len(items), start + list_h)):
        name = items[i][0]
        if i == idx:
            left_lines.append(_c(_SEL_ROW, _pad_cell(f" {g['arrow']} {name}", lw - 4)))
        else:
            left_lines.append(f"   {name}")
    if not items:
        left_lines.append(ui.paint("   (no matches)", "yellow"))

    if not split:
        return _pane(f"Solvers ({len(items)})", left_lines, w, h, "cyan")

    if items:
        name, desc, ex = items[idx]
        detail = [
            ui.paint(name, "bold_cyan"),
            "",
            ui.paint("Description", "bold"),
            *_wrap_text(desc, rw - 4),
            "",
            ui.paint("Example input", "bold"),
            *_wrap_text(ex, rw - 4),
        ]
    else:
        detail = ["", ui.paint("  No registered solver matches your filter.", "yellow")]

    left_box = _pane(f"Solvers ({len(items)})", left_lines, lw, h, "cyan")
    right_box = _pane("Details", detail, rw, h, "cyan")
    return _hstack(left_box, right_box, gap=1)


def _render_history(state: TUIState, w: int, h: int) -> list[str]:
    g = ui._glyphs()
    if not state.history:
        return _pane("History", ["", ui.paint("  No solves yet in this session.", "dim")], w, h, "cyan")
    items = list(reversed(state.history))
    idx = max(0, min(state.history_idx, len(items) - 1))
    state.history_idx = idx
    lines = []
    for i, rec in enumerate(items[:max(1, h - 2)]):
        selected = (i == idx)
        ts = rec.get("time", "")
        lbl = rec.get("summary", "(empty)")
        meta = f"{rec.get('elapsed', 0.0):.2f}s"
        raw = f" {g['arrow'] if selected else ' '} [{ts}] {lbl}  ({meta})"
        if selected:
            lines.append(_c(_SEL_ROW, _pad_cell(raw, w - 4)))
        else:
            col = "green" if rec.get("is_flag") else ("cyan" if rec.get("count") else "yellow")
            lines.append(ui.paint(raw, col))
    return _pane(f"Session History ({len(items)})", lines, w, h, "cyan", "Enter=open  r=re-run")


def render_frame(state: TUIState, w: int, h: int) -> str:
    """Render a complete screen buffer of exact size (w x h) with no flicker."""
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
    return HOME_POS + "\n".join(r + CLR_EOL for r in rows[:h])


# ---------------------------------------------------------------------------
# Keystroke reader (POSIX raw termios / Windows msvcrt)
# ---------------------------------------------------------------------------
def _decode_posix_key(fd: int, timeout: float = 0.1) -> str | None:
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
        # Check for ANSI escape sequence
        seq = b""
        while len(seq) < 6:
            rr, _, _ = select.select([fd], [], [], 0.03)
            if not rr:
                break
            nb = os.read(fd, 1)
            if not nb:
                break
            seq += nb
            if nb.isalpha() or nb == b"~":
                break
        mapping = {
            b"[A": "UP", b"OA": "UP",
            b"[B": "DOWN", b"OB": "DOWN",
            b"[C": "RIGHT", b"OC": "RIGHT",
            b"[D": "LEFT", b"OD": "LEFT",
            b"[5~": "PGUP", b"[6~": "PGDN",
            b"[H": "HOME", b"[1~": "HOME", b"OH": "HOME",
            b"[F": "END", b"[4~": "END", b"OF": "END",
        }
        return mapping.get(seq, "ESC" if not seq else "UNKNOWN")
    # UTF-8 multi-byte character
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

    def read(self, timeout: float = 0.1) -> str | None:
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

    def pause(self):
        """Temporarily restore normal cooked terminal mode for text input."""
        if self._posix and self._fd is not None and self._old is not None:
            import termios
            termios.tcsetattr(self._fd, termios.TCSADRAIN, self._old)

    def resume(self):
        if self._posix and self._fd is not None:
            import tty
            tty.setraw(self._fd)


# ---------------------------------------------------------------------------
# Cooked-mode prompts (safe for large multi-line pastes & file paths)
# ---------------------------------------------------------------------------
def _prompt_line(reader: KeyReader, title: str, hint: str, default: str = "") -> str | None:
    reader.pause()
    sys.stdout.write(EXIT_ALT)
    sys.stdout.flush()
    try:
        print(ui.box(title, [hint], color="cyan"))
        prompt = f"> " if not default else f"[{default}] > "
        try:
            val = input(ui.paint(prompt, "bold_cyan"))
        except (EOFError, KeyboardInterrupt):
            return None
        return val
    finally:
        sys.stdout.write(ENTER_ALT)
        sys.stdout.flush()
        reader.resume()


def _prompt_multiline(reader: KeyReader, title: str, hint: str) -> str | None:
    reader.pause()
    sys.stdout.write(EXIT_ALT)
    sys.stdout.flush()
    try:
        print(ui.box(title, [hint], color="cyan"))
        lines = []
        while True:
            try:
                ln = input()
            except EOFError:
                break
            except KeyboardInterrupt:
                return None
            if not ln:
                break
            lines.append(ln)
        return "\n".join(lines)
    finally:
        sys.stdout.write(ENTER_ALT)
        sys.stdout.flush()
        reader.resume()


def _save_results_interactive(reader: KeyReader, results: list, state: TUIState) -> None:
    path = _prompt_line(reader, "Save Results", "Enter output path (.txt or .json); blank cancels.")
    if not path or not path.strip():
        state.set_toast("Save cancelled", "yellow")
        return
    public = [{k: row[k] for k in ("chain", "plaintext", "confidence", "is_flag")}
              for row in results]
    try:
        out = Path(path.strip()).expanduser()
        if out.parent and not out.parent.exists():
            out.parent.mkdir(parents=True, exist_ok=True)
        if out.suffix.lower() == ".json":
            out.write_text(json.dumps(public, ensure_ascii=False, indent=2) + "\n",
                           encoding="utf-8")
        else:
            text = "\n\n".join(
                f"{i}. {row['chain']}\nConfidence: {row['confidence']:.2f}"
                f"{' FLAG' if row['is_flag'] else ''}\n{row['plaintext']}"
                for i, row in enumerate(results, 1))
            out.write_text(text + "\n", encoding="utf-8")
        state.set_toast(f"Saved {len(results)} result(s) to {out}", "green")
    except OSError as exc:
        state.set_toast(f"Could not save: {exc}", "red", 4.0)


# ---------------------------------------------------------------------------
# Threaded solver execution with live TUI updates
# ---------------------------------------------------------------------------
def _run_solve(reader: KeyReader, state: TUIState, data: bytes, params: str = "",
               label: str = "ciphertext", notes: list[str] | None = None) -> None:
    import autocrypt
    from autocrypt.failures import DEFAULT_FILE

    state.prev_view = state.view
    state.view = "solving"
    state.active_data = data
    state.active_params = params
    state.active_label = label
    state.solve_notes = list(notes or [])
    state.solve_started = time.monotonic()
    state.solve_active = "fingerprinting"
    state.solve_trace = []
    state.solve_frame = 0

    done = threading.Event()
    box_out: dict = {}

    def progress(name: str) -> None:
        if name and name != state.solve_active:
            state.solve_active = name
            if not state.solve_trace or state.solve_trace[-1] != name:
                state.solve_trace.append(name)

    def worker() -> None:
        try:
            _sb_saved = None
            try:
                from autocrypt import blobidentifier as _bi
                _sb_saved = _bi.load_saved()
            except Exception:
                _sb_saved = None
            _use_inmem = _sb_saved is None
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
                node_budget=state.settings.get("node_budget"),
                smartblob=(state.settings.get("smartblob_identifier") if _use_inmem else None),
                smartblob_source=("tui settings" if _use_inmem else ""),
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

    t = threading.Thread(target=worker, daemon=True)
    t.start()

    cancelled = False
    while not done.is_set():
        w, h = _size()
        sys.stdout.write(render_frame(state, w, h))
        sys.stdout.flush()
        state.solve_frame += 1
        key = reader.read(0.08)
        if key in ("ESC", "CTRL_C"):
            cancelled = True
            state.set_toast("Cancelling solve… (waiting for active solver)", "yellow")
            break

    if cancelled:
        state.view = "home"
        state.set_toast("Solve cancelled", "yellow")
        return

    elapsed = time.monotonic() - state.solve_started
    if "error" in box_out:
        state.view = "home"
        state.set_toast(f"Solve error: {box_out['error']}", "red", 4.0)
        return

    state.solve_fp = box_out["fp"]
    state.solve_results = box_out["results"]
    state.solve_status = box_out["status"]
    state.solve_ctx = box_out["ctx"]
    state.solve_elapsed = elapsed
    state.result_idx = 0
    state.result_scroll = 0
    state.show_hex = False
    state.view = "results"

    # Record in session history
    res = state.solve_results
    if res:
        top = res[0]
        is_flag = bool(top.get("is_flag"))
        summary = f"{'[FLAG] ' if is_flag else ''}{top.get('chain', '')} ({top.get('confidence', 0):.2f})"
    else:
        is_flag = False
        summary = f"{label}: {state.solve_status}"
    state.history.append({
        "time": time.strftime("%H:%M:%S"),
        "label": label,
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
        state.set_toast("FLAG recovered! Press c to copy or r to peel another layer.", "bold_green", 4.0)


# ---------------------------------------------------------------------------
# Action handlers
# ---------------------------------------------------------------------------
def _cycle(value, presets, delta):
    if value in presets:
        idx = (presets.index(value) + delta) % len(presets)
        return presets[idx]
    return presets[0] if delta > 0 else presets[-1]


def _action_paste(reader: KeyReader, state: TUIState, smart: bool = False) -> None:
    if smart:
        nb_raw = _prompt_line(reader, "Smart Search", "Node budget (iterations); blank = 2500.", "2500")
        if nb_raw is None:
            return
        state.settings["node_budget"] = int(nb_raw.strip()) if nb_raw.strip().isdigit() else 2500
    else:
        state.settings["node_budget"] = None
    text = _prompt_multiline(
        reader,
        "Paste Ciphertext (Smart)" if smart else "Paste Ciphertext",
        "Paste data below; press Enter on a blank line or Ctrl-D to solve (Ctrl-C cancels).",
    )
    if not text:
        state.set_toast("No input entered", "yellow")
        return
    _run_solve(reader, state, text.encode("utf-8"), label=("smart paste" if smart else "paste"))


def _action_file(reader: KeyReader, state: TUIState) -> None:
    import shlex
    import autocrypt.challenge as challenge
    raw = _prompt_line(reader, "Load File / Challenge",
                       "Path(s) to data .txt / PNG / WAV and/or challenge .py (space-separated).")
    if not raw or not raw.strip():
        return
    try:
        data, notes, source = challenge.load(shlex.split(raw.strip()))
    except (OSError, ValueError) as exc:
        state.set_toast(f"Cannot load file: {exc}", "red", 4.0)
        return
    state.settings["node_budget"] = None
    _run_solve(reader, state, data, label=source or raw.strip(), notes=notes)


def _action_rsa(reader: KeyReader, state: TUIState) -> None:
    text = _prompt_multiline(
        reader,
        "RSA Studio",
        "Paste n=..., e=..., c=... (optional p, q, d; hex auto-detected). Blank line finishes.",
    )
    if not text or not text.strip():
        return
    fields, unknown = ui._parse_rsa_spec(text)
    if unknown:
        state.set_toast(f"Skipped {len(unknown)} unrecognized line(s)", "yellow")
    if "n" not in fields or "c" not in fields or ("e" not in fields and "d" not in fields):
        state.set_toast("Need n, c, and at least one of e or d", "red", 4.0)
        return
    spec = ",".join(f"{k}={fields[k]}" for k in ("n", "e", "c", "p", "q", "d") if k in fields)
    state.settings["node_budget"] = None
    _run_solve(reader, state, spec.encode("utf-8"), params=spec, label="RSA params")


def _edit_setting(reader: KeyReader, state: TUIState, key: str, delta: int = 0) -> None:
    st = state.settings
    if key == "smartblob_identifier":
        st[key] = not st.get(key, True)
        try:
            from autocrypt import blobidentifier as _bi
            _bi.save_saved(st[key])
            state.set_toast(f"Smartblob Identifier -> {'ON' if st[key] else 'OFF'} (saved)", "green")
        except Exception:
            state.set_toast(f"Smartblob Identifier -> {'ON' if st[key] else 'OFF'}", "yellow")
        return
    if key == "profile":
        st[key] = _cycle(st.get(key, "flag"), PROFILES, delta or 1)
        state.set_toast(f"Scoring profile -> {st[key]}", "green")
        return
    if key == "timeout" and delta != 0:
        st[key] = _cycle(float(st.get(key, 20.0)), TIMEOUT_PRESETS, delta)
        state.set_toast(f"Timeout -> {st[key]:g}s", "green")
        return
    if key == "top" and delta != 0:
        st[key] = _cycle(int(st.get(key, 5)), TOP_PRESETS, delta)
        state.set_toast(f"Top-N -> {st[key]}", "green")
        return

    prompts = {
        "flag_format": ("Flag Format Regex", "Enter Python regex for flag matching.", st["flag_format"]),
        "timeout": ("Timeout (seconds)", "Enter a positive number of seconds.", str(st["timeout"])),
        "top": ("Top-N Results", "Enter nonnegative max candidates to keep.", str(st["top"])),
        "key": ("Cipher Key", "Enter known key (blank = auto-crack).", st.get("key", "")),
        "known_plaintext": ("Known-Plaintext Crib", "Enter crib substring (blank clears).", st.get("known_plaintext", "")),
        "wordlist": ("Wordlist Path", "Enter wordlist file path (blank clears).", st.get("wordlist", "")),
    }
    title, hint, cur = prompts[key]
    val = _prompt_line(reader, title, hint, cur)
    if val is None:
        return
    try:
        if key == "flag_format":
            ok, err = ui._valid_regex(val)
            if not ok:
                raise ValueError(err)
            st[key] = val
            st["flag_format_explicit"] = True
        elif key == "timeout":
            v = float(val.strip())
            if v <= 0:
                raise ValueError("timeout must be positive")
            st[key] = v
        elif key == "top":
            v = int(val.strip())
            if v < 0:
                raise ValueError("top-N must be nonnegative")
            st[key] = v
        else:
            st[key] = val.strip() if key in ("key", "wordlist") else val
        state.set_toast(f"Updated {key}", "green")
    except ValueError as exc:
        state.set_toast(f"Invalid {key}: {exc}", "red", 4.0)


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

                if state.view == "home":
                    if key in ("UP", "k"):
                        state.menu_idx = (state.menu_idx - 1) % len(MENU_ITEMS)
                    elif key in ("DOWN", "j"):
                        state.menu_idx = (state.menu_idx + 1) % len(MENU_ITEMS)
                    elif key in ("HOME",):
                        state.menu_idx = 0
                    elif key in ("END",):
                        state.menu_idx = len(MENU_ITEMS) - 1
                    elif key in ("q", "CTRL_D"):
                        return 0
                    elif key in ("p", "1"):
                        _action_paste(reader, state, smart=False)
                    elif key in ("f", "2"):
                        _action_file(reader, state)
                    elif key in ("r", "3"):
                        _action_rsa(reader, state)
                    elif key in ("m", "7"):
                        _action_paste(reader, state, smart=True)
                    elif key in ("/", "5"):
                        state.view = "solvers"
                        state.solver_searching = (key == "/")
                    elif key in ("h", "6"):
                        state.view = "history"
                    elif key in ("s", "4"):
                        state.prev_view = "home"
                        state.view = "settings"
                    elif key == "ENTER":
                        action = MENU_ITEMS[state.menu_idx][0]
                        if action == "paste":
                            _action_paste(reader, state, smart=False)
                        elif action == "file":
                            _action_file(reader, state)
                        elif action == "rsa":
                            _action_rsa(reader, state)
                        elif action == "smart":
                            _action_paste(reader, state, smart=True)
                        elif action == "solvers":
                            state.view = "solvers"
                            state.solver_searching = False
                        elif action == "history":
                            state.view = "history"
                        elif action == "settings":
                            state.prev_view = "home"
                            state.view = "settings"
                        elif action == "quit":
                            return 0

                elif state.view == "results":
                    res = state.solve_results or []
                    if key in ("q", "CTRL_D"):
                        return 0
                    elif key in ("b", "ESC"):
                        state.view = "home"
                    elif key in ("UP", "k") and res:
                        state.result_idx = (state.result_idx - 1) % len(res)
                    elif key in ("DOWN", "j") and res:
                        state.result_idx = (state.result_idx + 1) % len(res)
                    elif key == "x":
                        state.show_hex = not state.show_hex
                    elif key == "e":
                        state.show_explain = not state.show_explain
                    elif key == "c" and res:
                        msg = _copy_to_clipboard(str(res[state.result_idx].get("plaintext", "")))
                        state.set_toast(msg, "green")
                    elif key == "w" and res:
                        _save_results_interactive(reader, res, state)
                    elif key == "r" and res:
                        pt = str(res[state.result_idx].get("plaintext", ""))
                        if pt:
                            _run_solve(reader, state, pt.encode("utf-8"), label="peeled layer")
                    elif key == "s":
                        state.prev_view = "results"
                        state.view = "settings"

                elif state.view == "settings":
                    if key in ("q", "CTRL_D"):
                        return 0
                    elif key in ("b", "ESC"):
                        state.view = state.prev_view if state.prev_view in ("home", "results") else "home"
                    elif key in ("UP", "k"):
                        state.settings_idx = (state.settings_idx - 1) % len(SETTING_ITEMS)
                    elif key in ("DOWN", "j"):
                        state.settings_idx = (state.settings_idx + 1) % len(SETTING_ITEMS)
                    elif key in ("LEFT", "h"):
                        _edit_setting(reader, state, SETTING_ITEMS[state.settings_idx][0], delta=-1)
                    elif key in ("RIGHT", "l"):
                        _edit_setting(reader, state, SETTING_ITEMS[state.settings_idx][0], delta=1)
                    elif key in ("ENTER", " "):
                        _edit_setting(reader, state, SETTING_ITEMS[state.settings_idx][0], delta=0)

                elif state.view == "solvers":
                    items = state.filtered_solvers()
                    if state.solver_searching:
                        if key == "ESC":
                            state.solver_query = ""
                            state.solver_searching = False
                            state.solver_idx = 0
                        elif key == "ENTER":
                            state.solver_searching = False
                        elif key == "BACKSPACE":
                            state.solver_query = state.solver_query[:-1]
                            state.solver_idx = 0
                        elif len(key) == 1 and key.isprintable():
                            state.solver_query += key
                            state.solver_idx = 0
                    else:
                        if key in ("q", "CTRL_D"):
                            return 0
                        elif key in ("b", "ESC"):
                            state.view = "home"
                        elif key == "/":
                            state.solver_searching = True
                        elif key == "c":
                            state.solver_query = ""
                            state.solver_idx = 0
                        elif key in ("UP", "k") and items:
                            state.solver_idx = (state.solver_idx - 1) % len(items)
                        elif key in ("DOWN", "j") and items:
                            state.solver_idx = (state.solver_idx + 1) % len(items)
                        elif key == "PGUP" and items:
                            state.solver_idx = max(0, state.solver_idx - 10)
                        elif key == "PGDN" and items:
                            state.solver_idx = min(len(items) - 1, state.solver_idx + 10)

                elif state.view == "history":
                    if key in ("q", "CTRL_D"):
                        return 0
                    elif key in ("b", "ESC"):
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
                    elif key == "r" and state.history:
                        rec = state.history[len(state.history) - 1 - state.history_idx]
                        _run_solve(reader, state, rec["data"], params=rec["params"],
                                   label=rec["label"], notes=rec["notes"])
    finally:
        sys.stdout.write(EXIT_ALT)
        sys.stdout.flush()
