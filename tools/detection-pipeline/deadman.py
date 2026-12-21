#!/usr/bin/env python3
"""Dead-man checks for the silent Detection-as-Code loops.

Every failure in this programme's history was found by someone looking, never
by an alarm. This script is the alarm's evidence side: one run prints an
OK/FAIL line per check, writes a machine-readable status file, and exits 1 if
any check failed, so a systemd timer plus `OnFailure=` (or any scheduler that
notices a non-zero exit) can page. It does not page by itself.

Checks:
  evaluator   detections-evaluator.service last finished successfully, recently
  inbox       the producer units last finished successfully, recently (when
              --inbox is given; not inbox mtime, which a quiet host leaves
              untouched while producers succeed with nothing to append)
  verdicts    the verdicts file grew by no more than --max-verdict-delta lines
              since the previous run (a dedup regression shows up here)
  sandchest   GET <url> answers 200 {"ok": true} (when --sandchest-url is given)
  disk        the root filesystem is below --disk-max-percent

Stdlib only. Pure check functions take already-gathered facts so they are
testable without systemd, a network or a disk.
"""

import argparse
import http.client
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


def check_unit(show, now, max_age_minutes, label="unit"):
    """`show` is `systemctl show --timestamp=unix -p Result -p ExecMainExitTimestamp` output."""
    props = dict(line.split("=", 1) for line in (show or "").splitlines() if "=" in line)
    stamp = props.get("ExecMainExitTimestamp", "")
    if not stamp.startswith("@") or not stamp[1:].isdigit() or int(stamp[1:]) == 0:
        return False, f"{label} has never finished a run"
    age = (now - datetime.fromtimestamp(int(stamp[1:]), tz=timezone.utc)).total_seconds() / 60
    if props.get("Result") != "success":
        return False, f"{label} last run result={props.get('Result')!r} ({age:.0f} min ago)"
    if age > max_age_minutes:
        return False, f"{label} last successful run {age:.0f} min ago (limit {max_age_minutes})"
    return True, f"{label} last successful run {age:.0f} min ago"


def check_evaluator(show, now, max_age_minutes):
    return check_unit(show, now, max_age_minutes, "evaluator")


def _producer_items(shows):
    if shows is None:
        return []
    if isinstance(shows, str):
        return [("producer", shows)]
    if isinstance(shows, dict):
        return list(shows.items())
    items = []
    for item in shows:
        items.append(item if isinstance(item, tuple) and len(item) == 2 else ("producer", item))
    return items


def check_producers(shows, now, max_age_minutes):
    """All producer units finished successfully recently. `shows` maps unit
    -> systemctl-show output (a single show string / iterable is tolerated)."""
    items = _producer_items(shows)
    if not items:
        return False, "no producer units configured"
    results = [check_unit(show, now, max_age_minutes, str(unit)) for unit, show in items]
    detail = "; ".join(detail for _, detail in results)
    return all(ok for ok, _ in results), detail


def check_inbox(mtime, now, max_age_minutes, producer_shows=None, **kwargs):
    # Liveness is producer-unit health, not inbox mtime: append_events leaves
    # the file untouched when a successful run appends/trims nothing, so a
    # quiet host would false-FAIL on mtime alone. Producer evidence (when
    # supplied) decides; the mtime path remains only for direct legacy calls.
    if producer_shows is None:
        for name in ("producer_results", "shows", "unit_shows", "producers"):
            if name in kwargs:
                producer_shows = kwargs[name]
                break
    if producer_shows is not None:
        return check_producers(producer_shows, now, max_age_minutes)
    if mtime is None:
        return False, "inbox does not exist"
    age = (now - datetime.fromtimestamp(mtime, tz=timezone.utc)).total_seconds() / 60
    if age > max_age_minutes:
        return False, f"inbox last written {age:.0f} min ago (limit {max_age_minutes}); no producer is feeding it"
    return True, f"inbox written {age:.0f} min ago"


def check_verdict_growth(previous_lines, current_lines, max_delta):
    if previous_lines is not None and (isinstance(previous_lines, bool) or not isinstance(previous_lines, int)):
        previous_lines = None
    if previous_lines is None:
        return True, f"baseline recorded ({current_lines} lines)"
    delta = current_lines - previous_lines
    if delta < 0:
        return True, f"verdicts shrank by {-delta} (rotated)"
    if delta > max_delta:
        return False, f"verdicts grew by {delta} lines since the last check (limit {max_delta})"
    return True, f"verdicts grew by {delta}"


def check_health(status, body):
    if status != 200:
        return False, f"health answered {status}"
    try:
        ok = json.loads(body).get("ok") is True
    except (ValueError, AttributeError):
        ok = False
    return (True, "health ok") if ok else (False, f"health body is not {{\"ok\": true}}: {body[:80]!r}")


def check_disk(percent, max_percent):
    if percent >= max_percent:
        return False, f"root filesystem {percent:.0f}% full (limit {max_percent}%)"
    return True, f"root filesystem {percent:.0f}% full"


def line_count(path):
    with open(path, "rb") as handle:
        return sum(1 for _ in handle)


def fetch_health(url):
    try:
        with urllib.request.urlopen(url, timeout=10) as response:  # noqa: S310 - operator-supplied https URL
            return response.status, response.read(4096).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, ""
    except (urllib.error.URLError, http.client.HTTPException, OSError, TimeoutError, ValueError) as exc:
        return 0, str(exc)


def atomic_write(path, text):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(text)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--verdicts", type=Path, default=Path("/var/lib/detections-evaluator/verdicts.jsonl"))
    ap.add_argument("--state-file", type=Path, default=Path("/var/lib/detections-evaluator/deadman.state.json"))
    ap.add_argument("--status-file", type=Path, help="write the machine-readable result here")
    ap.add_argument("--evaluator-unit", default="detections-evaluator.service")
    ap.add_argument("--evaluator-max-age-minutes", type=int, default=150, help="timer is hourly")
    ap.add_argument("--inbox", type=Path, help="check producer-unit liveness (only once a producer is installed)")
    ap.add_argument("--inbox-max-age-minutes", type=int, default=45)
    ap.add_argument("--producer-units", default="detections-journal-producer.service,detections-actions-producer.service",
                    help="comma-separated producer units whose Result/last-finish prove liveness")
    ap.add_argument("--producer-max-age-minutes", type=int, help="defaults to --inbox-max-age-minutes")
    ap.add_argument("--max-verdict-delta", type=int, default=200)
    ap.add_argument("--sandchest-url", help="e.g. https://sandchest.swcstudio.space/api/health")
    ap.add_argument("--disk-path", default="/")
    ap.add_argument("--disk-max-percent", type=float, default=97)
    args = ap.parse_args(argv)
    now = datetime.now(timezone.utc)
    results = {}

    try:
        show = subprocess.run(
            ["systemctl", "show", args.evaluator_unit, "--timestamp=unix", "-p", "Result", "-p", "ExecMainExitTimestamp"],
            capture_output=True, text=True, timeout=30,
        ).stdout
    except (OSError, subprocess.TimeoutExpired):
        show = ""
    results["evaluator"] = check_evaluator(show, now, args.evaluator_max_age_minutes)

    if args.inbox:
        # Producer liveness from the units themselves, not inbox mtime: a
        # successful producer run that appends/trims nothing leaves mtime
        # untouched, so mtime alone false-FAILs a quiet healthy host.
        producer_shows = {}
        for unit in [u for u in args.producer_units.split(",") if u]:
            try:
                producer_shows[unit] = subprocess.run(
                    ["systemctl", "show", unit, "--timestamp=unix", "-p", "Result", "-p", "ExecMainExitTimestamp"],
                    capture_output=True, text=True, timeout=30,
                ).stdout
            except (OSError, subprocess.TimeoutExpired):
                producer_shows[unit] = ""
        producer_max_age = args.producer_max_age_minutes or args.inbox_max_age_minutes
        results["inbox"] = check_inbox(None, now, producer_max_age, producer_shows)

    previous = None
    if args.state_file.is_file():
        try:
            previous = json.loads(args.state_file.read_text()).get("verdict_lines")
        except (ValueError, AttributeError):
            previous = None
        if previous is not None and (isinstance(previous, bool) or not isinstance(previous, int)):
            previous = None
    current = line_count(args.verdicts) if args.verdicts.is_file() else 0
    results["verdicts"] = check_verdict_growth(previous, current, args.max_verdict_delta)

    if args.sandchest_url:
        results["sandchest"] = check_health(*fetch_health(args.sandchest_url))

    usage = shutil.disk_usage(args.disk_path)
    results["disk"] = check_disk(100 * usage.used / usage.total, args.disk_max_percent)

    failed = [name for name, (ok, _) in results.items() if not ok]
    for name, (ok, detail) in results.items():
        print(f"{'OK  ' if ok else 'FAIL'} {name}: {detail}")
    args.state_file.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(args.state_file, json.dumps({"verdict_lines": current, "at": now.isoformat()}) + "\n")
    if args.status_file:
        atomic_write(args.status_file, json.dumps({
            "at": now.isoformat(), "ok": not failed,
            "checks": {n: {"ok": ok, "detail": d} for n, (ok, d) in results.items()},
        }, indent=2) + "\n")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
