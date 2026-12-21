"""Tests for autocrypt's Claude Code-style interactive TUI (autocrypt/tui.py)."""
from __future__ import annotations

import fcntl
import os
import pty
import select
import struct
import subprocess
import sys
import termios
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import autocrypt.tui as tui
import autocrypt.ui as ui


def _sample_state() -> tui.TUIState:
    st = tui.TUIState(
        settings={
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
        },
        entries=[
            tui.Entry(kind="welcome"),
            tui.Entry(kind="user", text="61636164656d797b636c617564655f7374796c657d"),
            tui.Entry(
                kind="result",
                results=[
                    {"chain": "hex", "confidence": 0.99, "is_flag": True,
                     "plaintext": "academy{claude_style}", "_reason": "flag shape"},
                    {"chain": "base64", "confidence": 0.62, "is_flag": False,
                     "plaintext": "other candidate", "_reason": "readable"},
                ],
                elapsed=0.21, status="FOUND",
                fp={"length": 42, "entropy": 3.4, "charset": "hex"},
            ),
            tui.Entry(kind="help"),
        ],
        catalog=tui._solver_catalog(),
    )
    st.entries.append(tui.Entry(kind="ciphers", ciphers=st.catalog[:15], query=""))
    return st


def test_exact_dimensions_all_states():
    st = _sample_state()
    for color in (True, False):
        ui.COLOR_ENABLED = color
        try:
            for (w, h) in ((60, 20), (80, 24), (110, 32)):
                for buf, solving, details, hx in (
                    ("", False, False, False),
                    ("/", False, True, False),
                    ("/c", False, False, True),
                    ("", True, False, False),
                ):
                    st.buf = buf
                    st.cursor = len(buf)
                    st.solving = solving
                    st.solve_started = time.monotonic() - 1.2
                    st.solve_active = "base64"
                    st.entries[2].show_details = details
                    st.entries[2].show_hex = hx
                    frame = tui.render_frame(st, w, h)
                    assert frame.startswith(tui.HOME_POS)
                    rows = frame[len(tui.HOME_POS):].split("\n")
                    assert len(rows) == h, f"{w}x{h} rows={len(rows)}"
                    for idx, row in enumerate(rows):
                        assert row.endswith(tui.CLR_EOL)
                        content = row[:-len(tui.CLR_EOL)]
                        vl = ui._vis_len(content)
                        assert vl == w, f"{w}x{h} color={color} buf={buf!r} r{idx}: {vl}!={w}: {content!r}"
                        if not color:
                            assert "\x1b[" not in content, f"ANSI leak: {content!r}"
        finally:
            ui.COLOR_ENABLED = None
    print("PASS  test_exact_dimensions_all_states")


def test_click_hitboxes_and_palette():
    st = _sample_state()
    st.entries = st.entries[:3]
    st.buf = "/"
    st.cursor = 1
    tui.render_frame(st, 96, 28)
    actions = [h[3] for h in st.hitboxes]
    assert ("copy", 2) in actions
    assert ("again", 2) in actions
    assert ("details", 2) in actions
    assert ("hex", 2) in actions
    assert ("cycle_timeout",) in actions
    assert ("cycle_profile",) in actions
    assert ("run_slash", "/demo") in actions

    # Clicking details hitbox toggles details!
    det_box = [h for h in st.hitboxes if h[3] == ("details", 2)][0]
    assert not st.entries[2].show_details
    tui._handle_click(None, st, det_box[1] + 1, det_box[0])
    assert st.entries[2].show_details

    # Clicking timeout pill cycles 20s -> 30s
    t_box = [h for h in st.hitboxes if h[3] == ("cycle_timeout",)][0]
    tui._handle_click(None, st, t_box[1], t_box[0])
    assert st.settings["timeout"] == 30.0
    assert tui._parse_sgr_mouse(b"[<0;12;5M") == ("CLICK", 11, 4)
    assert tui._parse_sgr_mouse(b"[<64;1;1M") == "WHEEL_UP"
    assert tui._parse_sgr_mouse(b"[<65;1;1M") == "WHEEL_DOWN"
    print("PASS  test_click_hitboxes_and_palette")


def test_real_pty_slash_and_paste():
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 28, 100, 0, 0))
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    env["TERM"] = "xterm-256color"
    env["AUTOCRYPT_NO_FAILURES_LOG"] = "1"
    proc = subprocess.Popen(
        [sys.executable, "-m", "autocrypt.cli", "--tui"],
        stdin=slave, stdout=slave, stderr=slave, env=env, close_fds=True,
    )
    os.close(slave)
    chunks = []

    def drain(secs: float) -> None:
        end = time.monotonic() + secs
        while time.monotonic() < end:
            r, _, _ = select.select([master], [], [], 0.05)
            if r:
                try:
                    data = os.read(master, 65536)
                    if not data:
                        break
                    chunks.append(data)
                except OSError:
                    break

    try:
        drain(0.5)
        # Open slash palette, run /demo, then paste hex flag directly, then /exit
        os.write(master, b"/demo\r")
        drain(2.0)
        os.write(master, b"\x1b[200~61636164656d797b636c617564655f636f64655f75697d\x1b[201~")
        drain(0.25)
        os.write(master, b"\r")
        drain(2.0)
        os.write(master, b"/exit\r")
        proc.wait(timeout=5)
        drain(0.2)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2)
        os.close(master)

    out = b"".join(chunks).decode("utf-8", "replace")
    assert proc.returncode == 0, f"exit code {proc.returncode}"
    assert out.count(tui.ENTER_ALT) == 1
    assert out.count(tui.EXIT_ALT) == 1
    assert "AutoCrypt" in out
    assert "academy{friendly_mode_ok}" in out, "demo result missing"
    assert "academy{claude_code_ui}" in out, "pasted hex result missing"
    assert "Solved!" in out
    print("PASS  test_real_pty_slash_and_paste")


if __name__ == "__main__":
    test_exact_dimensions_all_states()
    test_click_hitboxes_and_palette()
    test_real_pty_slash_and_paste()
    print("CLAUDE CODE TUI: ALL OK")
