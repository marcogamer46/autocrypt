"""Tests for autocrypt's full-screen stdlib interactive terminal UI (autocrypt/tui.py)."""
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
    st.solve_trace = ["base16", "base64", "caesar", "rail-fence"]
    st.history = [{
        "time": "12:00:00", "label": "paste",
        "summary": "[FLAG] hex -> caesar(shift=13) (0.98)",
        "count": 2, "is_flag": True, "elapsed": 0.42,
        "data": b"abc", "params": "", "notes": [],
        "fp": st.solve_fp, "results": st.solve_results,
        "status": "FOUND", "ctx": None,
    }]
    return st


def test_all_views_exact_dimensions():
    st = _sample_state()
    views = ("home", "solving", "results", "settings", "solvers", "history")
    for color in (True, False):
        ui.COLOR_ENABLED = color
        try:
            for (w, h) in ((60, 20), (80, 24), (110, 32)):
                for view in views:
                    st.view = view
                    st.show_hex = (view == "results" and w == 110)
                    frame = tui.render_frame(st, w, h)
                    assert frame.startswith(tui.HOME_POS)
                    rows = frame[len(tui.HOME_POS):].split("\n")
                    assert len(rows) == h, f"{view} {w}x{h} color={color}: rows={len(rows)}"
                    for idx, row in enumerate(rows):
                        assert row.endswith(tui.CLR_EOL)
                        content = row[:-len(tui.CLR_EOL)]
                        vl = ui._vis_len(content)
                        assert vl == w, f"{view} {w}x{h} color={color} row {idx}: vis_len={vl} != {w}: {content!r}"
                        if not color:
                            assert "\x1b[" not in content, f"ANSI leak in no-color mode: {content!r}"
        finally:
            ui.COLOR_ENABLED = None
    print("PASS  test_all_views_exact_dimensions")


def test_solver_filter_and_cycles():
    st = _sample_state()
    assert len(st.catalog) > 50
    st.solver_query = "caesar"
    hits = st.filtered_solvers()
    assert any("caesar" in name.lower() for name, _, _ in hits)
    st.solver_query = "zzzz_no_such_solver_999"
    assert st.filtered_solvers() == []
    assert tui._cycle("flag", tui.PROFILES, 1) == "token"
    assert tui._cycle("flag", tui.PROFILES, -1) == "none"
    assert tui._cycle(20.0, tui.TIMEOUT_PRESETS, 1) == 30.0
    print("PASS  test_solver_filter_and_cycles")


def test_real_pty_navigation_and_clean_exit():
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
        drain(0.6)
        # Arrow down twice on Home, open Solvers with '/', type 'caesar', Enter, Esc, open Settings 's', cycle right, Esc, quit 'q'
        for seq, wait in (
            (b"\x1b[B", 0.15),
            (b"\x1b[B", 0.15),
            (b"/", 0.2),
            (b"caesar", 0.25),
            (b"\r", 0.15),
            (b"\x1b", 0.2),
            (b"s", 0.2),
            (b"\x1b[B", 0.15),
            (b"\x1b[C", 0.15),
            (b"\x1b", 0.2),
            (b"q", 0.3),
        ):
            os.write(master, seq)
            drain(wait)
        proc.wait(timeout=5)
        drain(0.2)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2)
        os.close(master)

    out = b"".join(chunks).decode("utf-8", "replace")
    assert proc.returncode == 0, f"unexpected exit code {proc.returncode}"
    assert tui.ENTER_ALT in out, "missing alternate-screen enter"
    assert tui.EXIT_ALT in out, "missing alternate-screen exit / cursor restore"
    assert "AUTOCRYPT" in out
    assert "SOLVERS" in out
    assert "caesar" in out
    assert "SETTINGS" in out
    print("PASS  test_real_pty_navigation_and_clean_exit")


if __name__ == "__main__":
    test_all_views_exact_dimensions()
    test_solver_filter_and_cycles()
    test_real_pty_navigation_and_clean_exit()
    print("TUI: ALL OK")
