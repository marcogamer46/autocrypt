#!/usr/bin/env python3
"""AutoCrypt heartbeat + flag-detection watchdog.

Purpose
-------
During long autonomous (AFK) runs, the Claude Code session can be interrupted by
an upstream provider error such as:

    ● API Error: 500 Upstream provider custom_... returned an error.
      Category: content_filter_error
      Mapped message: Provider API request failed.

This watchdog gives you two things:

  1. ALIVE stamps -- a timestamped heartbeat log entry proving the machine is
     still running and the agent is progressing (or exactly when it stopped).
  2. ERROR detection   -- every time a line matching the upstream error family
     appears in the live session transcript, a record is appended to the same
     log AND printed to stdout (so a Monitor / wrapper can surface it
     immediately in real time).

It is stdlib-only and never writes to the repo's solver code; it only reads the
Claude Code transcript under ~/.claude/projects and appends to heartbeat.log in
this repo (gitignored).

Usage
-----
    python heartbeat.py --ping              # stamp one ALIVE line, then exit
    python heartbeat.py --watch             # tail newest session, report errors
    python heartbeat.py --watch --once      # scan current tail once, then exit
    python heartbeat.py --test              # self-test detection against a
                                            # synthetic error line (exit 0 if ok)

Suggested wrapper (surfaces every hit in the session):
    python heartbeat.py --watch | while IFS= read -r line; do printf '%s\n' "$line"; done

Exit codes: 0 ok, 1 no session found (or --test failed), 2 usage error.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path

# ------------------------------------------------------------------ config ---

# Upstream provider error family (matches the failure mode that flags a run).
#
# Detection is STRUCTURAL, not substring-based: a genuine upstream error is a
# transcript record (one JSON object per line) that carries runtime transport
# fields — `isApiErrorMessage`, `apiErrorStatus`, `error`, `requestId` — which
# never appear in authored prose or in the agent's own commands/messages.
# Substring matching is deliberately NOT used alone: the transcript also
# contains the agent's replies, which can quote these terms and cause false
# positives.
#
# Fallback for lines that fail to parse as JSON: require the co-occurrence of
# two distinctive signatures (the provider phrase AND a `Request ID: req_`
# pseudo-identifier), since authored prose essentially never reproduces both in
# one line.

_FALLBACK_ERROR_RE = re.compile(
    r"Upstream provider\s+\S+\s+returned an error[^\n]*Request ID:\s*req_"
    r"|Request ID:\s*req_[^\n]*Upstream provider\s+\S+\s+returned an error",
    re.IGNORECASE,
)


def _line_is_error_record(line: str) -> bool:
    """True iff this transcript line is a genuine upstream-provider error record."""
    try:
        o = json.loads(line)
    except ValueError:
        return False
    if not isinstance(o, dict):
        return False
    if o.get("isApiErrorMessage") is True:
        return True
    if o.get("apiErrorStatus") is not None:
        return True
    err = o.get("error")
    if isinstance(err, dict) and err.get("status"):
        return True
    m = o.get("message")
    if isinstance(m, dict):
        # a stopped-on-error assistant message with the provider signature
        if m.get("stop_reason") == "error":
            return True
    return False


def _error_summary_from_record(o: dict) -> str:
    m = o.get("message") or {}
    if isinstance(m, dict):
        content = m.get("content")
        if isinstance(content, list):
            for blk in content:
                if isinstance(blk, dict) and blk.get("text"):
                    t = str(blk["text"]).strip()
                    if t:
                        return t[:MAX_LINE]
    err = o.get("error")
    if isinstance(err, dict):
        try:
            return json.dumps(err)[:MAX_LINE]
        except Exception:
            pass
    return "upstream provider error"

PROJECTS = Path.home() / ".claude" / "projects"
LOG_FILE = Path(__file__).resolve().parent / "heartbeat.log"

# Only consider transcripts modified within this window (avoid stale sessions).
SINCE_MINUTES = 60 * 6
POLL_SECONDS = 1.0
MAX_LINE = 220


def _stamp() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def newest_session() -> Path | None:
    """Newest session transcript under ~/.claude/projects/<project>/*.jsonl,
    modified within the window. Scans one level deep (per-project session files)
    and ignores subagent/workflow transcripts deeper in the tree."""
    if not PROJECTS.is_dir():
        return None
    cutoff = time.time() - SINCE_MINUTES * 60
    best, best_m = None, 0.0
    try:
        for sub in PROJECTS.iterdir():
            if not sub.is_dir():
                continue
            for p in sub.glob("*.jsonl"):
                try:
                    m = p.stat().st_mtime
                except OSError:
                    continue
                if m < cutoff:
                    continue
                if m >= best_m:
                    best, best_m = p, m
    except OSError:
        return None
    return best


def summarize_error_line(line: str) -> str | None:
    """Return a human-readable summary if `line` is a genuine upstream error
    record, else None. Structural (JSON-record) detection first, with a
    co-occurrence regex fallback for fragmented/non-JSON lines."""
    if _line_is_error_record(line):
        try:
            o = json.loads(line)
        except ValueError:
            return "upstream provider error"
        return _error_summary_from_record(o)
    m = _FALLBACK_ERROR_RE.search(line)
    if m:
        start = max(0, m.start() - 20)
        end = min(len(line), m.end() + 120)
        return line[start:end].strip()[:MAX_LINE]
    return None


def append_log(marker: str, detail: str) -> None:
    line = f"{_stamp()} | {marker} | {detail}\n"
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line)
    except OSError as e:
        # never let the watchdog die because the log is unwritable
        print(f"[heartbeat] warn: cannot write {LOG_FILE}: {e}", file=sys.stderr)


# ------------------------------------------------------------------ detect ---

def scan_text(text: str):
    """Yield (marker, detail) once per *line* that is a genuine upstream error
    record. Structural detection avoids false positives from the agent's own
    prose/commands, which can quote the error terms."""
    emitted = set()
    for line in text.splitlines():
        sig = summarize_error_line(line)
        if not sig or sig in emitted:
            continue
        emitted.add(sig)
        yield "upstream-provider-error", sig


def watch(once: bool = False) -> int:
    sess = newest_session()
    if sess is None:
        print("[heartbeat] no recent session transcript found", file=sys.stderr)
        return 1

    pos = sess.stat().st_size if not once else 0
    last_sig, last_ts = "", 0.0
    seen = set() if once else None

    while True:
        try:
            size = sess.stat().st_size
        except OSError:
            return 1
        # rotation / new session file
        newer = newest_session()
        if newer is not None and newer != sess:
            sess = newer
            pos = 0
            size = sess.stat().st_size

        if size > pos:
            try:
                with open(sess, "r", encoding="utf-8", errors="replace") as f:
                    f.seek(pos)
                    chunk = f.read(size - pos)
            except OSError:
                chunk = ""
            pos = size

            new_hits = 0
            for _, detail in scan_text(chunk):
                # dedupe: skip the same detail repeated within 10s (tight
                # retry loops collapse), and (in one-shot mode) skip anything
                # already reported this call.
                sig = detail
                now = time.time()
                if sig == last_sig and (now - last_ts) < 10.0:
                    continue
                if seen is not None:
                    if sig in seen:
                        continue
                    seen.add(sig)
                last_sig, last_ts = sig, now
                append_log("ERROR", detail)
                print(f"[heartbeat] ERROR {detail}", flush=True)
                new_hits += 1
            if once:
                return 0

        time.sleep(POLL_SECONDS)


# -------------------------------------------------------------------- main ---

def _self_test() -> int:
    # Genuine record: full transcript JSON with runtime transport fields.
    real_record = (
        '{"parentUuid":"x","type":"assistant","message":{"id":"m",'
        '"content":[{"type":"text","text":"API Error: 500 Upstream provider '
        'custom_6e47209f87664d08b1d48a0a2790e3c9 returned an error. Mapped message: '
        'Provider API request failed."}]},"isApiErrorMessage":true,'
        '"apiErrorStatus":500,"requestId":"req_1ccf5b57"}'
    )
    # Fragmented line: not valid JSON; must be caught by the co-occurrence fallback.
    fragmented = (
        'API Error: 500 Upstream provider custom_6e47209f87664d08b1d48a0a2790e3c9 '
        'returned an error. Request ID: req_1ccf5b57'
    )
    # Authored prose / commands quoting the terms: must NOT trigger.
    prose_quotes = [
        "the `content_filter_error`/`Upstream provider`/`Provider API request failed` signatures all match",
        "grep -m3 \"content_filter_error\" \"$F\" | cut -c1-260",
        "API Error: 500 happened yesterday and I fixed it",
        "the server returned an error, so I retried",
    ]

    hits = list(scan_text(real_record))
    if not hits or "API Error" not in hits[0][1]:
        print("[heartbeat] self-test FAILED: genuine record not detected", file=sys.stderr)
        return 1

    fhits = list(scan_text(fragmented))
    if not fhits:
        print("[heartbeat] self-test FAILED: fallback did not catch fragmented error", file=sys.stderr)
        return 1

    for p in prose_quotes:
        if list(scan_text(p)):
            print(f"[heartbeat] self-test FAILED: false positive on prose {p!r}", file=sys.stderr)
            return 1

    print(f"[heartbeat] self-test OK: record={hits[0][1]!r}")
    return 0


def main(argv) -> int:
    # Windows cp1252 stdout cannot encode some glyphs (e.g. the ● bullet that
    # appears in real error messages); always emit UTF-8 with lossy fallback.
    for _s in (sys.stdout, sys.stderr):
        try:
            _s.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ping", action="store_true", help="stamp one ALIVE line and exit")
    ap.add_argument("--watch", action="store_true", help="tail the newest session and report errors")
    ap.add_argument("--once", action="store_true", help="with --watch: scan current tail once, then exit")
    ap.add_argument("--test", action="store_true", help="run self-test and exit")
    args = ap.parse_args(argv)

    if args.test:
        return _self_test()
    if args.ping:
        append_log("ALIVE", f"pid={os.getpid()}")
        print(f"[heartbeat] ALIVE {_stamp()}", flush=True)
        return 0
    if not args.watch:
        ap.print_help()
        return 2
    return watch(once=args.once)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
