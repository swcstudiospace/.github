#!/usr/bin/env python3
"""Dead-man checks for the silent Detection-as-Code loops.

Every failure in this programme's history was found by someone looking, never
by an alarm. One run prints an OK/FAIL line per check, writes a machine-readable
status file, appends one line to a history file, and exits 1 if any check
failed. With --notify-repo it also keeps one open GitHub issue per failing
check and closes it when the check passes again.

Checks:
  evaluator   detections-evaluator.service last finished successfully, recently
  <unit>      the same, for every --producer-unit UNIT=MINUTES
  inbox       every expected source has a recent event in the inbox (when
              --inbox is given); freshness is per source, so one producer
              cannot hide another that died
  verdicts    the verdicts file grew by no more than --max-verdict-delta lines
              since the previous run, and was neither truncated nor deleted
  sandchest   GET <url> answers 200 {"ok": true} (when --sandchest-url is given)
  disk        the fullest filesystem among --disk-path is below --disk-max-percent

Files written next to --state-file (the state directory):
  deadman-history.jsonl   one line per run: {"ts": RFC 3339 UTC, "failing": [check, ...]},
                          trimmed to 90 days
  deadman-reported.json   the failure message each open issue already carries

Stdlib only. Pure check functions take already-gathered facts so they are
testable without systemd, a network or a disk.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gh_issue

Result = tuple[bool, str]
Verdicts = tuple[int, int | None]  # (line count, inode); the inode is None when there is no file

SYSTEMCTL = "/usr/bin/systemctl"
HISTORY_NAME = "deadman-history.jsonl"
REPORTED_NAME = "deadman-reported.json"
HISTORY_RETAIN_DAYS = 90
ISSUE_LABEL = "deadman"
DEFAULT_INBOX_SOURCES = (("journald", 45),)
REPO_SLUG = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9._-]+")


def rfc3339(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def parse_ts(value: object) -> datetime | None:
    """Aware UTC datetime from an RFC 3339 string, or None when unusable."""
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def json_object(line: str | bytes) -> dict[str, Any] | None:
    """The JSON object held by `line`, or None when it does not hold one."""
    try:
        loaded = json.loads(line)
    except ValueError:
        return None
    return loaded if isinstance(loaded, dict) else None


def unix_stamp(value: str | None) -> datetime | None:
    """`@<seconds>` as printed by `systemctl show --timestamp=unix`; None when unset."""
    if not value or not value.startswith("@") or not value[1:].isdecimal() or int(value[1:]) == 0:
        return None
    return datetime.fromtimestamp(int(value[1:]), tz=UTC)


def check_last_run(show: str, now: datetime, max_age_minutes: int) -> Result:
    """Did this oneshot unit finish successfully within the limit?

    `show` is the output of `systemctl_show`. systemd clears the exit timestamp
    when a run starts, so a run in progress is judged by its start time: a hung
    run fails once it is older than the limit. Failure messages carry absolute
    times so they stay identical from run to run while nothing changes.
    """
    props = dict(line.split("=", 1) for line in show.splitlines() if "=" in line)
    limit = timedelta(minutes=max_age_minutes)
    started = unix_stamp(props.get("ExecMainStartTimestamp"))
    if props.get("ActiveState") == "activating" and started is not None:
        if now - started > limit:
            return False, f"run started {rfc3339(started)} has not finished (limit {max_age_minutes} min)"
        return True, f"run in progress since {rfc3339(started)}"
    finished = unix_stamp(props.get("ExecMainExitTimestamp"))
    if finished is None:
        return False, "has never finished a run"
    if props.get("Result") != "success":
        return False, f"last run result={props.get('Result')!r}, finished {rfc3339(finished)}"
    if now - finished > limit:
        return False, f"last successful run finished {rfc3339(finished)} (limit {max_age_minutes} min)"
    return True, f"last successful run {(now - finished).total_seconds() / 60:.0f} min ago"


def newest_event_per_source(lines: Iterable[bytes]) -> dict[str, datetime]:
    """Newest event `timestamp` per `source` among the inbox's records.

    `lines` must be split on `\\n` only, which is what iterating a file opened
    in binary mode yields: a U+2028 inside a field does not split a record.
    Lines that are not events with a source and a timestamp are ignored.
    """
    newest: dict[str, datetime] = {}
    for line in lines:
        event = json_object(line)
        if event is None:
            continue
        source, stamp = event.get("source"), parse_ts(event.get("timestamp"))
        if isinstance(source, str) and stamp is not None and (source not in newest or stamp > newest[source]):
            newest[source] = stamp
    return newest


def check_inbox(newest: dict[str, datetime] | None, limits: dict[str, int], now: datetime) -> Result:
    """Every source in `limits` (source -> minutes) must have an event newer than its limit."""
    if newest is None:
        return False, "inbox does not exist"
    stale: list[str] = []
    fresh: list[str] = []
    for source, minutes in limits.items():
        stamp = newest.get(source)
        if stamp is None:
            stale.append(f"{source}: no events")
        elif now - stamp > timedelta(minutes=minutes):
            stale.append(f"{source}: newest event {rfc3339(stamp)} (limit {minutes} min)")
        else:
            fresh.append(f"{source} {(now - stamp).total_seconds() / 60:.0f} min ago")
    if stale:
        return False, "; ".join(stale) + "; its producer is not feeding the inbox"
    return True, "newest event: " + ", ".join(fresh)


def check_verdicts(previous: Verdicts | None, current: Verdicts | None, max_delta: int) -> tuple[Result, Verdicts]:
    """Judge the verdicts file against the stored baseline.

    Returns the result and the baseline to store for the next run. A file that
    lost lines in place, or disappeared, keeps the old baseline: the check goes
    on failing until the lines are back or an operator re-baselines. A file
    with fewer lines under a new inode was replaced, which is what a rotation
    looks like.
    """
    if current is None:
        if previous is None or previous[0] == 0:
            return (True, "no verdicts file yet"), (0, None)
        return (False, f"verdicts file is missing (it had {previous[0]} lines)"), previous
    if previous is None:
        return (True, f"baseline recorded ({current[0]} lines)"), current
    delta = current[0] - previous[0]
    if delta < 0:
        if current[1] == previous[1]:
            return (False, f"verdicts file was truncated in place (it had {previous[0]} lines)"), previous
        return (True, f"verdicts file was replaced (rotated), now {current[0]} lines"), current
    if delta > max_delta:
        return (False, f"verdicts grew by {delta} lines since the last check (limit {max_delta})"), current
    return (True, f"verdicts grew by {delta}"), current


def check_health(status: int, body: str) -> Result:
    if status == 0:
        return False, f"health unreachable: {body}"
    if status != 200:
        return False, f"health answered {status}"
    try:
        ok = json.loads(body).get("ok") is True
    except (ValueError, AttributeError):
        ok = False
    return (True, "health ok") if ok else (False, f"health body is not {{\"ok\": true}}: {body[:80]!r}")


def check_disk(percent: float, max_percent: float, path: str = "/") -> Result:
    if percent >= max_percent:
        return False, f"{path} filesystem {percent:.0f}% full (limit {max_percent:g}%)"
    return True, f"{path} filesystem {percent:.0f}% full"


def systemctl_show(unit: str) -> str:
    return subprocess.run(
        [SYSTEMCTL, "show", unit, "--timestamp=unix",
         "-p", "ActiveState", "-p", "Result", "-p", "ExecMainStartTimestamp", "-p", "ExecMainExitTimestamp"],
        capture_output=True, text=True, timeout=30, check=True,
    ).stdout


def unit_last_run(unit: str, now: datetime, max_age_minutes: int) -> Result:
    return check_last_run(systemctl_show(unit), now, max_age_minutes)


def inbox_freshness(path: Path, limits: dict[str, int], now: datetime) -> Result:
    try:
        with open(path, "rb") as handle:
            newest: dict[str, datetime] | None = newest_event_per_source(handle)
    except FileNotFoundError:
        newest = None
    return check_inbox(newest, limits, now)


def verdict_facts(path: Path) -> Verdicts | None:
    """(line count, inode) of the verdicts file, or None when there is no file."""
    try:
        with open(path, "rb") as handle:
            inode = os.fstat(handle.fileno()).st_ino
            return sum(1 for _ in handle), inode
    except FileNotFoundError:
        return None


def fetch_health(url: str) -> tuple[int, str]:
    try:
        with urllib.request.urlopen(url, timeout=10) as response:  # noqa: S310 - operator-supplied https URL
            return response.status, response.read(4096).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, ""
    except (OSError, http.client.HTTPException) as exc:
        return 0, str(exc)


def disk_headroom(paths: Iterable[str], max_percent: float) -> Result:
    """Judge the fullest filesystem among `paths`."""
    percents: dict[str, float] = {}
    for path in paths:
        usage = shutil.disk_usage(path)
        percents[path] = 100 * usage.used / usage.total
    fullest = max(percents, key=percents.__getitem__)
    return check_disk(percents[fullest], max_percent, fullest)


def attempt(check: Callable[..., Result], *facts: Any) -> Result:
    """Run one check; a check that cannot gather its facts has failed, it has not passed."""
    try:
        return check(*facts)
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"check could not run: {exc}"


def load_object(path: Path) -> dict[str, Any]:
    """The JSON object stored at `path`; empty when the file is absent or is not a JSON object."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    return json_object(text) or {}


def atomic_write(path: Path, text: str) -> None:
    """Replace `path` with `text` so a reader sees the old or the new file, never half."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(text)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def record_history(path: Path, now: datetime, failing: list[str]) -> None:
    """Add this run to the history and drop runs older than the retention window.

    One JSON object per line: {"ts": RFC 3339 UTC, "failing": [check names]}.
    The file is replaced atomically, so its reader never sees a torn line; a
    line without a usable `ts` is dropped.
    """
    cutoff = now - timedelta(days=HISTORY_RETAIN_DAYS)
    try:
        existing = path.read_text(encoding="utf-8", errors="replace").split("\n")
    except FileNotFoundError:
        existing = []
    kept: list[str] = []
    for line in existing:
        entry = json_object(line)
        stamp = parse_ts(entry.get("ts")) if entry is not None else None
        if stamp is not None and stamp >= cutoff:
            kept.append(line)
    kept.append(json.dumps({"ts": rfc3339(now), "failing": failing}))
    atomic_write(path, "".join(line + "\n" for line in kept))


def notify(repo: str, results: dict[str, Result], failing_since: dict[str, str], reported: dict[str, Any],
           now: datetime, hostname: str, *, run: gh_issue.Runner) -> dict[str, Any]:
    """Keep one open issue per failing check in `repo`; close it when the check passes again.

    `reported` maps a check to the failure message its issue already carries;
    the updated map is returned. Nothing is sent for a check that is still
    failing with that message. A check whose `gh` call fails keeps its previous
    entry, so the next run retries it. A `gh` that hangs ends this run's
    notifications: every later call would wait out the same timeout.
    """
    updated = dict(reported)
    for name, (ok, message) in results.items():
        marker = f"<!-- deadman:{name} -->"
        try:
            if not ok:
                if reported.get(name) == message:
                    continue
                title = f"Dead-man: {name} failing on {hostname}"
                body = f"{marker}\n```\n{message}\n```\nFirst failed: {failing_since[name]}\n"
                gh_issue.upsert(repo, marker, title, body, ISSUE_LABEL, run=run)
                updated[name] = message
            elif name in reported:
                number = gh_issue.find_open(repo, marker, ISSUE_LABEL, run=run)
                if number is not None:
                    gh_issue.close(repo, number, f"Recovered at {rfc3339(now)}: {message}", run=run)
                del updated[name]
        except subprocess.TimeoutExpired as exc:
            print(f"deadman: notify {name}: {exc}; no further notifications this run", file=sys.stderr)
            break
        except subprocess.CalledProcessError as exc:
            print(f"deadman: notify {name}: gh exited {exc.returncode}: {(exc.stderr or '').strip()}",
                  file=sys.stderr)
        except (OSError, ValueError) as exc:
            print(f"deadman: notify {name}: {exc}", file=sys.stderr)
    return updated


def name_minutes(text: str) -> tuple[str, int]:
    name, sep, minutes = text.rpartition("=")
    if not sep or not name or not minutes.isdecimal():
        raise argparse.ArgumentTypeError(f"expected NAME=MINUTES, got {text!r}")
    return name, int(minutes)


def repo_slug(text: str) -> str:
    if not REPO_SLUG.fullmatch(text):
        raise argparse.ArgumentTypeError(f"expected OWNER/REPO, got {text!r}")
    return text


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--verdicts", type=Path, default=Path("/var/lib/detections-evaluator/verdicts.jsonl"))
    ap.add_argument("--state-file", type=Path, default=Path("/var/lib/detections-evaluator/deadman.state.json"),
                    help="its directory is the state directory: the history and notifier state live there too")
    ap.add_argument("--status-file", type=Path, help="write the machine-readable result here")
    ap.add_argument("--evaluator-unit", default="detections-evaluator.service")
    ap.add_argument("--evaluator-max-age-minutes", type=int, default=150, help="timer is hourly")
    ap.add_argument("--producer-unit", type=name_minutes, action="append", default=[], metavar="UNIT=MINUTES",
                    help="a producer unit that must have finished successfully within MINUTES (repeatable)")
    ap.add_argument("--inbox", type=Path,
                    help="check the inbox is being fed (only once a producer is installed)")
    ap.add_argument("--inbox-source", type=name_minutes, action="append", metavar="SOURCE=MINUTES",
                    help="an event source whose newest inbox event must be younger than MINUTES "
                         "(repeatable; default journald=45)")
    ap.add_argument("--max-verdict-delta", type=int, default=200)
    ap.add_argument("--rebaseline-verdicts", action="store_true",
                    help="accept the verdicts file as it is now (after an investigated truncation or deletion)")
    ap.add_argument("--sandchest-url", help="e.g. https://sandchest.swcstudio.space/api/health")
    ap.add_argument("--disk-path", action="append", metavar="PATH",
                    help="a filesystem to measure (repeatable; default / and the verdicts directory)")
    ap.add_argument("--disk-max-percent", type=float, default=97)
    ap.add_argument("--notify-repo", type=repo_slug, metavar="OWNER/REPO",
                    help="keep one open issue per failing check in this repository (default: no notification)")
    return ap


def main(argv: list[str] | None = None, *, now: datetime | None = None,
         run: gh_issue.Runner = gh_issue.run_gh) -> int:
    args = build_parser().parse_args(argv)
    now = now or datetime.now(UTC)
    stamp = rfc3339(now)
    state_dir = args.state_file.parent
    state = load_object(args.state_file)

    results: dict[str, Result] = {
        "evaluator": attempt(unit_last_run, args.evaluator_unit, now, args.evaluator_max_age_minutes),
    }
    for unit, minutes in args.producer_unit:
        results[unit.removesuffix(".service")] = attempt(unit_last_run, unit, now, minutes)

    if args.inbox:
        limits: dict[str, int] = dict(args.inbox_source or DEFAULT_INBOX_SOURCES)
        results["inbox"] = attempt(inbox_freshness, args.inbox, limits, now)

    lines = state.get("verdict_lines")
    previous: Verdicts | None = None
    if isinstance(lines, int) and not args.rebaseline_verdicts:
        previous = (lines, state.get("verdict_inode"))
    baseline = previous
    try:
        current = verdict_facts(args.verdicts)
    except OSError as exc:
        results["verdicts"] = (False, f"check could not run: {exc}")
    else:
        results["verdicts"], baseline = check_verdicts(previous, current, args.max_verdict_delta)

    if args.sandchest_url:
        results["sandchest"] = check_health(*fetch_health(args.sandchest_url))

    disk_paths = args.disk_path or ["/", str(args.verdicts.parent)]
    results["disk"] = attempt(disk_headroom, disk_paths, args.disk_max_percent)

    failing = [name for name, (ok, _) in results.items() if not ok]
    for name, (ok, detail) in results.items():
        print(f"{'OK  ' if ok else 'FAIL'} {name}: {detail}")

    since = state.get("failing_since")
    since = since if isinstance(since, dict) else {}
    failing_since = {name: since.get(name, stamp) for name in failing}
    last_failure = {"at": stamp, "failing": failing} if failing else state.get("last_failure")

    state_dir.mkdir(parents=True, exist_ok=True)
    atomic_write(args.state_file, json.dumps({
        "at": now.isoformat(),
        "verdict_lines": baseline[0] if baseline else None,
        "verdict_inode": baseline[1] if baseline else None,
        "failing_since": failing_since,
        "last_failure": last_failure,
    }) + "\n")
    if args.status_file:
        atomic_write(args.status_file, json.dumps({
            "at": now.isoformat(), "ok": not failing,
            "checks": {n: {"ok": ok, "detail": d} for n, (ok, d) in results.items()},
            "failing_since": failing_since,
            "last_failure": last_failure,
        }, indent=2) + "\n")
    record_history(state_dir / HISTORY_NAME, now, failing)

    if args.notify_repo:
        reported_path = state_dir / REPORTED_NAME
        reported = load_object(reported_path)
        updated = notify(args.notify_repo, results, failing_since, reported, now, socket.gethostname(), run=run)
        if updated != reported:
            atomic_write(reported_path, json.dumps(updated, sort_keys=True) + "\n")
    return 1 if failing else 0


if __name__ == "__main__":
    sys.exit(main())
