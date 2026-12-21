#!/usr/bin/env python3
"""journald -> evaluator inbox producer (the Linux rules' event source).

Reads the systemd journal incrementally, keeps only the identifiers the
Linux Sigma rules and packs cover, and appends events in the shape of
docs/dac/event-schema.md to the evaluator inbox. The cursor advances only
after the inbox write succeeded, so a failed write re-reads, never skips.

  journal_producer.py --inbox /var/lib/detections-evaluator/events.jsonl \
      --cursor-file /var/lib/detections-evaluator/journal.cursor

`--input FILE|-` replays journalctl `-o json` lines instead of running
journalctl (offline replay and tests). Stdlib only.
"""

import argparse
import hashlib
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import inbox as inbox_mod  # noqa: E402

DEFAULT_IDENTIFIERS = (
    "sshd", "sshd-session", "sudo", "su", "cron", "CRON",
    "useradd", "usermod", "groupadd", "passwd", "systemd",
)
# systemd narrates every unit transition, and a crash-looping unit narrates its
# failures thousands of times an hour. Emit only what a corpus rule consumes:
# systemd's own crash-loop verdict, and core dumps.
SYSTEMD_KEEP = re.compile(r"(?i)repeated too quickly|core dump|dumped core")
SOURCE_IP = re.compile(r"\bfrom ((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{3,39}) port \d+")


def message_text(entry):
    raw = entry.get("MESSAGE")
    if isinstance(raw, list):  # journald encodes non-UTF-8 payloads as a byte array
        try:
            return bytes(raw).decode("utf-8", "replace")
        except (TypeError, ValueError):
            return None
    return raw if isinstance(raw, str) else None


def convert(entry, identifiers=DEFAULT_IDENTIFIERS):
    """One journald JSON entry -> an event dict, or None when it is out of scope."""
    ident = entry.get("SYSLOG_IDENTIFIER") or entry.get("_COMM")
    text = message_text(entry)
    cursor = entry.get("__CURSOR")
    if not ident or ident not in identifiers or text is None or not cursor:
        return None
    if ident == "systemd" and not SYSTEMD_KEEP.search(text):
        return None
    try:
        micros = int(entry["__REALTIME_TIMESTAMP"])
        stamp = datetime.fromtimestamp(micros // 1_000_000, tz=timezone.utc).replace(microsecond=micros % 1_000_000)
    except (KeyError, TypeError, ValueError, OverflowError, OSError):
        return None
    pid = entry.get("_PID")
    event = {
        "timestamp": inbox_mod.iso(stamp),
        "event_id": "journal:" + hashlib.sha256(cursor.encode()).hexdigest()[:24],
        "source": "journald",
        "host": entry.get("_HOSTNAME"),
        "identifier": ident,
        "unit": entry.get("_SYSTEMD_UNIT"),
        "pid": int(pid) if str(pid).isdigit() else None,
        "message": f"{ident}[{pid}]: {text}" if pid else f"{ident}: {text}",
    }
    match = SOURCE_IP.search(text)
    if match:
        event["source_ip"] = match.group(1)
    return {key: value for key, value in event.items() if value is not None}


def collect(lines, identifiers=DEFAULT_IDENTIFIERS, max_scan=20000):
    """Scan up to `max_scan` journal lines. Returns (events, last_cursor, scanned)."""
    events, last_cursor, scanned = [], None, 0
    for line in lines:
        if scanned >= max_scan:
            break
        scanned += 1
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(entry, dict):
            continue
        last_cursor = entry.get("__CURSOR") or last_cursor
        event = convert(entry, identifiers)
        if event:
            events.append(event)
    return events, last_cursor, scanned


def journal_lines(cursor, lookback_minutes):
    cmd = ["journalctl", "-o", "json", "--no-pager", "-q"]
    cmd += ["--after-cursor", cursor] if cursor else ["--since", f"{lookback_minutes} minutes ago"]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    return proc


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--inbox", type=Path, required=True)
    ap.add_argument("--cursor-file", type=Path, required=True)
    ap.add_argument("--identifiers", default=",".join(DEFAULT_IDENTIFIERS))
    ap.add_argument("--max-scan", type=int, default=20000, help="journal entries read per run (bounds load)")
    ap.add_argument("--retain-hours", type=float, default=168)
    ap.add_argument("--initial-lookback-minutes", type=int, default=15)
    ap.add_argument("--input", help="replay journalctl -o json lines from FILE or - instead of journalctl")
    args = ap.parse_args(argv)
    identifiers = tuple(i for i in args.identifiers.split(",") if i)
    cursor = args.cursor_file.read_text().strip() if args.cursor_file.is_file() else None

    proc = None
    if args.input:
        lines = sys.stdin if args.input == "-" else open(args.input, encoding="utf-8")
    else:
        proc = journal_lines(cursor, args.initial_lookback_minutes)
        lines = proc.stdout
    try:
        events, last_cursor, scanned = collect(lines, identifiers, args.max_scan)
    except BaseException:
        if proc is not None:
            proc.terminate()
            proc.wait()
        raise
    finally:
        if args.input and args.input != "-":
            lines.close()
    journal_failed = False
    if proc is not None:
        if scanned >= args.max_scan:
            proc.terminate()
        stderr = proc.stderr.read()
        code = proc.wait()
        # Only the deliberate max-scan termination case (scanned >= max_scan,
        # where we terminate() journalctl ourselves) is tolerated; any other
        # non-zero exit is a partial read. Ingest what was emitted (below)
        # but carry the failure out, like actions_producer's partial failure.
        if code != 0 and scanned < args.max_scan:
            print(f"::error::journalctl exited {code}: {stderr.strip()[:300]}")
            journal_failed = True
    appended, trimmed = inbox_mod.append_events(args.inbox, events, args.retain_hours)
    if last_cursor and not journal_failed:  # re-read (dedup makes it safe) after a partial journalctl failure
        inbox_mod.atomic_write(args.cursor_file, last_cursor + "\n")
    print(f"scanned={scanned} matched={len(events)} appended={appended} trimmed={trimmed}")
    return 1 if journal_failed else 0


if __name__ == "__main__":
    sys.exit(main())
