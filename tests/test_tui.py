"""Tests for autocrypt's user-friendly stdlib TUI (autocrypt/tui.py)."""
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
    st = tui.TUIState(settings=settings, catalog=tui._solver_catalog())
    st.solve_fp = {
        "length": 44, "entropy": 3.52, "charset": "hex", "ic": 0.112,
        "hypotheses": [("hex", 0.92), ("base64", 0.85)],
    }
    st.solve_results = [
        {"chain": "hex -> caesar(shift=13)", "confidence": 0.98, "is_flag": True,
         "plaintext": "The flag is: academy{tui_verified_ok}", "_reason": "flag shape"},
        {"chain": "hex", "confidence": 0.61, "is_flag": False,
         "plaintext": "partial decode sample", "_reason": "readable text"},
    ]
    st.solve_status = "FOUND"
    st.solve_elapsed = 0.42
    st.solve_started = time.monotonic() - 1.5
    st.solve_active = "rail-fence"
    st.history = [{
        "time": "12:00", "label": "pasted message",
        "preview": "The flag is: academy{tui_verified_ok}",
        "summary": "[FLAG] The flag is: academy{tui_verified_ok}",
        "count": 2, "is_flag": True, "elapsed": 0.42,
        "data": b"abc", "params": "", "notes": [],
        "fp": st.solve_fp, "results": st.solve_results,
        "status": "FOUND", "ctx": None,
    }]
    return st


def test_all_views_and_modals_exact_dimensions():
    st = _sample_state()
    views = ("home", "solving", "results", "settings", "solvers", "history")
    modals = [
        None,
        tui.InputModal("paste", "Decode a message", "Paste text below.", "hello", multiline=True, submit_label="Decode"),
        tui.InputModal("file", "Open a file", "Type a path.", "fixtures/", suggestions=["a.txt", "b.txt"], submit_label="Open"),
    ]
    for color in (True, False):
        ui.COLOR_ENABLED = color
        try:
            for (w, h) in ((60, 20), (80, 24), (110, 32)):
                for view in views:
                    for modal in modals:
                        if modal is not None and view != "home":
                            continue
                        st.view = view
                        st.modal = modal
                        st.show_hex = (view == "results" and w == 110)
                        st.show_details = (view == "results" and w == 80)
                        frame = tui.render_frame(st, w, h)
                        assert frame.startswith(tui.HOME_POS)
                        rows = frame[len(tui.HOME_POS):].split("\n")
                        assert len(rows) == h, f"{view} {w}x{h} rows={len(rows)}"
                        for idx, row in enumerate(rows):
                            assert row.endswith(tui.CLR_EOL)
                            content = row[:-len(tui.CLR_EOL)]
                            vl = ui._vis_len(content)
                            assert vl == w, f"{view} modal={bool(modal)} {w}x{h} color={color} r{idx}: {vl}!={w}: {content!r}"
                            if not color:
                                assert "\x1b[" not in content, f"ANSI leak: {content!r}"
        finally:
            ui.COLOR_ENABLED = None
    print("PASS  test_all_views_and_modals_exact_dimensions")


def test_mouse_and_cycles():
    assert tui._parse_sgr_mouse(b"[<0;12;5M") == ("CLICK", 11, 4)
    assert tui._parse_sgr_mouse(b"[<64;10;10M") == "UP"
    assert tui._parse_sgr_mouse(b"[<65;10;10M") == "DOWN"
    assert tui._cycle("flag", tui.PROFILES, 1) == "token"
    assert tui._cycle(20.0, tui.TIMEOUT_PRESETS, 1) == 30.0
    print("PASS  test_mouse_and_cycles")


def test_real_pty_inline_paste_and_solve():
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
        # Press '1' to open inline modal, bracketed-paste hex flag, press Enter to decode!
        os.write(master, b"1")
        drain(0.25)
        os.write(master, b"\x1b[200~61636164656d797b667269656e646c795f7475697d\x1b[201~")
        drain(0.3)
        os.write(master, b"\r")
        drain(2.0)
        os.write(master, b"d")
        drain(0.2)
        os.write(master, b"\x1b")
        drain(0.2)
        os.write(master, b"q")
        proc.wait(timeout=5)
        drain(0.2)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2)
        os.close(master)

    out = b"".join(chunks).decode("utf-8", "replace")
    assert proc.returncode == 0, f"exit code {proc.returncode}"
    # Entered alt screen ONCE and exited ONCE (no jarring flashes!)
    assert out.count(tui.ENTER_ALT) == 1, f"expected 1 alt-enter, got {out.count(tui.ENTER_ALT)}"
    assert out.count(tui.EXIT_ALT) == 1, f"expected 1 alt-exit, got {out.count(tui.EXIT_ALT)}"
    assert "Decode a message" in out
    assert "academy{friendly_tui}" in out, "decoded flag missing from TUI output"
    assert "Answer found!" in out
    print("PASS  test_real_pty_inline_paste_and_solve")


if __name__ == "__main__":
    test_all_views_and_modals_exact_dimensions()
    test_mouse_and_cycles()
    test_real_pty_inline_paste_and_solve()
    print("FRIENDLY TUI: ALL OK")
