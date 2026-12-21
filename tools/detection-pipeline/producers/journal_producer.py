#!/usr/bin/env python3
"""journald -> evaluator inbox producer (the Linux rules' event source).

Reads the systemd journal incrementally, keeps only the identifiers the
Linux Sigma rules and packs cover, and appends events in the shape of
docs/dac/event-schema.md to the evaluator inbox. The cursor advances only
after the inbox write succeeded, so a failed write re-reads, never skips.

A syslog identifier is a claim, not a fact: any local user can log under any
tag (`logger -t sshd ...`). An entry becomes an event only when the fields
journald itself attaches to the sender fit the identifier it claims (TRUST).

A run reads at most `--max-scan` entries. When more are waiting it appends one
`producer_overflow` event with the number left unread; the cursor stays on the
last entry read, so the next run starts at the first unread one.

  journal_producer.py --inbox /var/lib/detections-evaluator/events.jsonl \
      --cursor-file /var/lib/detections-evaluator/journal.cursor

`--input FILE|-` replays journalctl `-o json` lines instead of running
journalctl (offline replay and tests). Stdlib only.
"""

import argparse
import hashlib
import ipaddress
import itertools
import json
import re
import signal
import socket
import subprocess
import sys
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import inbox as inbox_mod

DEFAULT_IDENTIFIERS = (
    "sshd", "sshd-session", "sudo", "su", "cron", "CRON",
    "useradd", "usermod", "groupadd", "passwd", "systemd",
)
# systemd narrates every unit transition, and a crash-looping unit narrates its
# failures thousands of times an hour. Emit only what a corpus rule consumes:
# systemd's own crash-loop verdict, and core dumps.
SYSTEMD_KEEP = re.compile(r"(?i)repeated too quickly|core dump|dumped core")
# Entries counted past the scan cap, as a multiple of the cap, before the count itself stops.
BACKLOG_COUNT_FACTOR = 10


@dataclass(frozen=True)
class Trust:
    """What journald must report about a sender before its syslog identifier is believed.

    Every condition has to hold. `_UID`, `_COMM`, `_TRANSPORT`, `_EXE` and `_SYSTEMD_UNIT`
    are attached by journald from the sender's kernel credentials, /proc entry and cgroup.
    `SYSLOG_IDENTIFIER` and the message text are whatever the sender wrote.
    """

    comms: frozenset[str]
    transports: frozenset[str] = frozenset({"syslog"})
    root_only: bool = True  # `_UID` must be 0
    exes: frozenset[str] = frozenset()  # when set, `_EXE` must be one of these
    units: frozenset[str] = frozenset()  # when set, `_SYSTEMD_UNIT` must be one of these


_SSHD = Trust(comms=frozenset({"sshd", "sshd-session"}))
_CRON = Trust(comms=frozenset({"cron"}))
TRUST: dict[str, Trust] = {
    "sshd": _SSHD,
    "sshd-session": _SSHD,
    "cron": _CRON,
    "CRON": _CRON,
    # setuid tools log under the real uid of whoever invoked them, so `_UID` says nothing about
    # them. `_EXE` does: an unprivileged user cannot put a program at these paths.
    "sudo": Trust(comms=frozenset({"sudo", "sudoedit"}), root_only=False, exes=frozenset({"/usr/bin/sudo"})),
    "su": Trust(comms=frozenset({"su"}), root_only=False, exes=frozenset({"/usr/bin/su", "/bin/su"})),
    "passwd": Trust(comms=frozenset({"passwd"}), root_only=False, exes=frozenset({"/usr/bin/passwd"})),
    # PID 1 only: every `systemd --user` manager logs under the same identifier and the same binary.
    "systemd": Trust(comms=frozenset({"systemd"}), transports=frozenset({"journal"}), units=frozenset({"init.scope"})),
}

# Where sshd appends the peer address itself. The login name is whatever the remote client sent
# and may contain "from <ip> port <n>", so each format is matched whole: with a greedy name and a
# fixed tail the address sshd wrote is the one captured, and a line that fits no format has none.
_PEER = r"(?P<ip>\S{2,64}) port \d+"
SSHD_SOURCE = (
    re.compile(rf"Accepted \S+ for \S+ from {_PEER} ssh2(?:: .*)?"),
    re.compile(rf"(?:Failed|Postponed) \S+ for .* from {_PEER} ssh2(?:: \S+ \S+)?"),
    re.compile(rf"Invalid user .* from {_PEER}"),
    re.compile(rf"(?:error: )?maximum authentication attempts exceeded for .* from {_PEER} ssh2(?: \[preauth\])?"),
    re.compile(rf"(?:Received disconnect|Connection) from {_PEER}(?::| on ).*"),
    re.compile(rf"Did not receive identification string from {_PEER}"),
)


def field(entry: Mapping[str, Any], name: str) -> str | None:
    """A journal field when it is one string (journald writes repeated or binary fields as arrays)."""
    value = entry.get(name)
    return value if isinstance(value, str) else None


def number(value: str | None) -> int | None:
    return int(value) if value is not None and value.isascii() and value.isdigit() else None


def trust_for(ident: str) -> Trust:
    """The rule for `ident`. Without one of its own: a root process of that name, logging through syslog."""
    return TRUST.get(ident) or Trust(comms=frozenset({ident}))


def trusted(ident: str, entry: Mapping[str, Any]) -> bool:
    """True when what journald recorded about the sender fits the identifier the sender claimed."""
    rule = trust_for(ident)
    return (
        field(entry, "_COMM") in rule.comms
        and field(entry, "_TRANSPORT") in rule.transports
        and (not rule.root_only or field(entry, "_UID") == "0")
        and (not rule.exes or field(entry, "_EXE") in rule.exes)
        and (not rule.units or field(entry, "_SYSTEMD_UNIT") in rule.units)
    )


def journal_matches(identifiers: Iterable[str]) -> list[str]:
    """journalctl match arguments selecting exactly what `trusted` accepts.

    The journal applies them, so entries that can never become an event (unrelated services,
    a forged tag) do not spend the scan budget. Matches on one field are alternatives, different
    fields must all match, and "+" separates the identifiers.
    """
    args: list[str] = []
    for ident in identifiers:
        rule = trust_for(ident)
        if args:
            args.append("+")
        args.append(f"SYSLOG_IDENTIFIER={ident}")
        args += [f"_COMM={comm}" for comm in sorted(rule.comms)]
        args += [f"_TRANSPORT={transport}" for transport in sorted(rule.transports)]
        if rule.root_only:
            args.append("_UID=0")
        args += [f"_EXE={exe}" for exe in sorted(rule.exes)]
        args += [f"_SYSTEMD_UNIT={unit}" for unit in sorted(rule.units)]
    return args


def message_text(entry: Mapping[str, Any]) -> str | None:
    raw = entry.get("MESSAGE")
    if isinstance(raw, list):  # journald encodes non-UTF-8 payloads as a byte array
        try:
            return bytes(raw).decode("utf-8", "replace")
        except (TypeError, ValueError):
            return None
    return raw if isinstance(raw, str) else None


def sshd_source_ip(text: str) -> str | None:
    """The peer address sshd appended to `text`, or None when the line has no such address."""
    for pattern in SSHD_SOURCE:
        match = pattern.fullmatch(text)
        if match:
            try:
                ipaddress.ip_address(match["ip"])
            except ValueError:
                return None
            return match["ip"]
    return None


def convert(entry: Mapping[str, Any], identifiers: Collection[str] = DEFAULT_IDENTIFIERS) -> dict[str, Any] | None:
    """One journald JSON entry -> an event dict, or None when it is out of scope or its sender is not trusted."""
    ident = field(entry, "SYSLOG_IDENTIFIER")
    text = message_text(entry)
    cursor = field(entry, "__CURSOR")
    if not ident or ident not in identifiers or text is None or not cursor or not trusted(ident, entry):
        return None
    if ident == "systemd" and not SYSTEMD_KEEP.search(text):
        return None
    try:
        micros = int(entry["__REALTIME_TIMESTAMP"])
    except (KeyError, TypeError, ValueError):
        return None
    stamp = datetime.fromtimestamp(micros // 1_000_000, tz=UTC).replace(microsecond=micros % 1_000_000)
    pid = field(entry, "_PID")
    event = {
        "timestamp": inbox_mod.iso(stamp),
        "event_id": "journal:" + hashlib.sha256(cursor.encode()).hexdigest()[:24],
        "source": "journald",
        "host": field(entry, "_HOSTNAME"),
        "identifier": ident,
        "unit": field(entry, "_SYSTEMD_UNIT"),
        "pid": number(pid),
        # The journald-set fields the identifier was checked against.
        "uid": number(field(entry, "_UID")),
        "comm": field(entry, "_COMM"),
        "transport": field(entry, "_TRANSPORT"),
        "exe": field(entry, "_EXE"),
        "message": f"{ident}[{pid}]: {text}" if pid else f"{ident}: {text}",
    }
    if trust_for(ident) is _SSHD:
        event["source_ip"] = sshd_source_ip(text)
    return {key: value for key, value in event.items() if value is not None}


def collect(
    lines: Iterable[str], identifiers: Collection[str] = DEFAULT_IDENTIFIERS, max_scan: int = 20000
) -> tuple[list[dict[str, Any]], str | None, int]:
    """Read at most `max_scan` journal lines. Returns (events, last_cursor, scanned).

    Exactly that many lines are taken from `lines` and no more, so what is left in it
    tells the caller whether the cap cut the run short.
    """
    events: list[dict[str, Any]] = []
    last_cursor: str | None = None
    scanned = 0
    for line in itertools.islice(lines, max_scan):
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(entry, dict):
            continue
        scanned += 1
        last_cursor = field(entry, "__CURSOR") or last_cursor
        event = convert(entry, identifiers)
        if event:
            events.append(event)
    return events, last_cursor, scanned


def journal_lines(cursor: str | None, lookback_minutes: int, identifiers: Iterable[str]) -> subprocess.Popen[str]:
    cmd = [inbox_mod.system_binary("journalctl"), "-o", "json", "--no-pager", "-q"]
    cmd += ["--after-cursor", cursor] if cursor else ["--since", f"{lookback_minutes} minutes ago"]
    cmd += journal_matches(identifiers)
    # stderr is inherited: journalctl's own complaint reaches the unit log, and no pipe can fill up unread.
    return subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, encoding="utf-8")


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--inbox", type=Path, required=True)
    ap.add_argument("--cursor-file", type=Path, required=True)
    ap.add_argument("--identifiers", default=",".join(DEFAULT_IDENTIFIERS),
                    help="comma-separated syslog identifiers; each is believed only from a sender that fits it")
    ap.add_argument("--max-scan", type=int, default=20000,
                    help="journal entries read per run (bounds load); more waiting is reported as producer_overflow")
    ap.add_argument("--retain-hours", type=float, default=168)
    ap.add_argument("--initial-lookback-minutes", type=int, default=15)
    ap.add_argument("--input", help="replay journalctl -o json lines from FILE or - instead of journalctl")
    args = ap.parse_args(argv)
    identifiers = tuple(i for i in args.identifiers.split(",") if i)
    cursor = args.cursor_file.read_text().strip() if args.cursor_file.is_file() else None
    count_bound = args.max_scan * BACKLOG_COUNT_FACTOR

    proc = None
    lines: IO[str]
    if args.input:
        lines = sys.stdin if args.input == "-" else open(args.input, encoding="utf-8")  # noqa: SIM115
    else:
        proc = journal_lines(cursor, args.initial_lookback_minutes, identifiers)
        stdout = proc.stdout  # journal_lines always requests a pipe
        if stdout is None:
            raise RuntimeError("journalctl pipe was not opened")
        lines = stdout
    try:
        events, last_cursor, scanned = collect(lines, identifiers, args.max_scan)
        # Past the cap entries are only counted, and only so far: a flood costs a bounded read.
        backlog = sum(1 for _ in itertools.islice(lines, count_bound))
    finally:
        if args.input and args.input != "-":
            lines.close()
    if proc is not None:
        if backlog >= count_bound:  # reading stopped before the end of the output
            proc.terminate()
        lines.close()
        code = proc.wait()
        if code not in (0, -signal.SIGTERM) and scanned == 0:
            print(f"::error::journalctl exited {code}; its own message is on stderr")
            return 1
    matched = len(events)
    if backlog:
        more = f"{backlog}{'+' if backlog >= count_bound else ''}"
        print(f"::warning::scan cap {args.max_scan} reached; {more} journal entries wait for the next run")
        events.append(inbox_mod.overflow_event(
            "journald",
            "journal:overflow:" + hashlib.sha256((last_cursor or "").encode()).hexdigest()[:24],
            f"journald scan cap {args.max_scan} reached; {more} entries were not read in this run",
            host=socket.gethostname(),
            limit=args.max_scan,
            dropped=backlog,
        ))
    appended, trimmed = inbox_mod.append_events(args.inbox, events, args.retain_hours)
    if last_cursor:  # only after the inbox write: a failed write re-reads, never skips
        inbox_mod.atomic_write(args.cursor_file, last_cursor + "\n")
    print(f"scanned={scanned} matched={matched} appended={appended} trimmed={trimmed}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
