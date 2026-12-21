"""Inbox writer shared by the Detection-as-Code event producers.

The evaluator re-reads the whole inbox every run, so the inbox has to be
bounded and free of duplicate occurrences. This module is the only writer:
it appends events not already present (by `event_id`), drops events older
than the retention window, and holds an exclusive lock so two producers
never interleave. Stdlib only. Schema: docs/dac/event-schema.md.
"""

import fcntl
import json
import os
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path


def parse_ts(value):
    """Aware UTC datetime from an RFC 3339 string, or None when unusable."""
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def iso(moment):
    return moment.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def append_events(inbox, events, retain_hours=168, now=None):
    """Append new events and trim expired ones. Returns (appended, trimmed).

    Lines that are not JSON objects with a parsable timestamp (for example
    the undated sample events) are never trimmed, and a malformed line is
    left in place: the evaluator reports it loudly, which is the point.
    """
    inbox = Path(inbox)
    inbox.parent.mkdir(parents=True, exist_ok=True)
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(hours=retain_hours)
    with open(inbox.with_name(inbox.name + ".lock"), "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        # Split on "\n" only: splitlines() also breaks on U+2028/U+2029/U+0085,
        # which a raw (legacy) journal message may carry inside a JSON string.
        # errors="replace": one undecodable line must stay a (loudly malformed)
        # line, not poison every producer run until manual surgery.
        existing = inbox.read_text(encoding="utf-8", errors="replace").split("\n") if inbox.exists() else []
        kept, ids, trimmed = [], set(), 0
        for line in existing:
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                kept.append(line)
                continue
            stamp = parse_ts(event.get("timestamp")) if isinstance(event, dict) else None
            if stamp is not None and stamp < cutoff:
                trimmed += 1
                # Suppress the trimmed id: a producer re-offering this event
                # (e.g. Actions polling the latest 50 runs) must not re-append it.
                if isinstance(event, dict) and event.get("event_id") is not None:
                    ids.add(str(event["event_id"]))
                continue
            if isinstance(event, dict) and event.get("event_id") is not None:
                ids.add(str(event["event_id"]))
            kept.append(line)
        fresh = []
        for event in events:
            # Tolerate events with no event_id (undated/legacy shape), like the
            # existing-line path above: they cannot be deduplicated by id, but
            # they must not abort the batch (which would stall the journal
            # cursor on the same batch forever).
            raw_id = event.get("event_id") if isinstance(event, dict) else None
            if raw_id is not None:
                event_id = str(raw_id)
                if event_id in ids:
                    continue
                ids.add(event_id)
            # Drop incoming events already past retention (undated ones are
            # kept, like undated lines already in the inbox), so a producer
            # re-offering an expired event cannot resurrect it after a trim.
            stamp = parse_ts(event.get("timestamp")) if isinstance(event, dict) else None
            if stamp is not None and stamp < cutoff:
                continue
            # ensure_ascii=True (default): escapes U+2028/U+2029/U+0085 etc. so
            # no raw separator can split one event into malformed lines later.
            fresh.append(json.dumps(event, sort_keys=True))
        # Every write goes through atomic_write (temp file + os.replace), not
        # open(..., "a"): the evaluator does not take the inbox lock before
        # reading, so an in-place append could be observed half-written.
        if trimmed or fresh:
            atomic_write(inbox, "".join(line + "\n" for line in kept + fresh))
        return len(fresh), trimmed


def atomic_write(path, text):
    """Replace `path` with `text` so a reader sees the old or the new file, never half."""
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
