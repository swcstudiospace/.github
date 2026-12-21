"""Inbox writer shared by the Detection-as-Code event producers.

The evaluator re-reads the whole inbox every run, so the inbox has to be
bounded and free of duplicate occurrences. This module is the only writer:
it appends events not already present (by `event_id`), drops events older
than the retention window, and holds an exclusive lock so two producers
never interleave. Stdlib only. Schema: docs/dac/event-schema.md.

Framing: one JSON object per line, written in ASCII with every other
character escaped, and terminated by a line feed. No field value can
therefore carry a character that some reader takes for a line break.

Privacy: the inbox holds sudo command lines and sshd logs. The inbox, its
lock and the temp copy of a rewrite are created 0660, owned by the root
producers with group `detections` (the unprivileged evaluator) read/write,
and are never opened through a symlink.
"""

import contextlib
import fcntl
import itertools
import json
import os
import shutil
import stat
import tempfile
import time
from collections.abc import Iterable, Iterator, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

PRIVATE_MODE = 0o660
LOCK_TIMEOUT_SECONDS = 30.0
LOCK_RETRY_SECONDS = 0.1
OVERFLOW_TYPE = "producer_overflow"
# systemd's default PATH for system units; helpers are looked up here, never through the caller's PATH.
SYSTEM_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def parse_ts(value: object) -> datetime | None:
    """Aware UTC datetime from an RFC 3339 string, or None when unusable."""
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def system_binary(name: str) -> str:
    """Absolute path of `name` in the fixed system directories (SYSTEM_PATH)."""
    found = shutil.which(name, path=SYSTEM_PATH)
    if found is None:
        raise FileNotFoundError(f"{name} is not in {SYSTEM_PATH}")
    return found


def overflow_event(source: str, event_id: str, message: str, **fields: Any) -> dict[str, Any]:
    """The event a producer appends when it hit a hard cap and could not read everything."""
    return {
        "timestamp": iso(datetime.now(UTC)),
        "event_id": event_id,
        "source": source,
        "type": OVERFLOW_TYPE,
        "message": f"{OVERFLOW_TYPE}: {message}",
        **fields,
    }


def append_events(
    inbox: str | os.PathLike[str],
    events: Iterable[Mapping[str, Any]],
    retain_hours: float = 168,
    now: datetime | None = None,
) -> tuple[int, int]:
    """Append new events and trim expired ones. Returns (appended, trimmed).

    Lines that are not JSON objects with a parsable timestamp (for example
    the undated sample events) are never trimmed, and a malformed line is
    left in place: the evaluator reports it loudly, which is the point.
    An event that is already older than the retention window is not appended.
    Raises TimeoutError when the lock is still held after LOCK_TIMEOUT_SECONDS.
    """
    inbox = Path(inbox)
    inbox.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    now = now or datetime.now(UTC)
    cutoff = now - timedelta(hours=retain_hours)
    with _exclusive_lock(inbox.with_name(inbox.name + ".lock")):
        _remove_stale_temps(inbox)
        raw = _read_private(inbox)
        kept: list[bytes] = []
        ids: set[str] = set()
        trimmed = 0
        for line in raw.split(b"\n"):  # the line feed is the only separator; str.splitlines() knows a dozen more
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except ValueError:  # not JSON, or not UTF-8 (a tail torn inside a multi-byte character)
                kept.append(line)
                continue
            stamp = parse_ts(event.get("timestamp")) if isinstance(event, dict) else None
            if stamp is not None and stamp < cutoff:
                trimmed += 1
                continue
            if isinstance(event, dict) and event.get("event_id") is not None:
                ids.add(str(event["event_id"]))
            kept.append(line)
        fresh: list[bytes] = []
        for event in events:
            event_id = str(event["event_id"])
            if event_id in ids:
                continue
            stamp = parse_ts(event.get("timestamp"))
            if stamp is not None and stamp < cutoff:
                continue  # the next run would trim it again, and rewrite the whole inbox to do so
            ids.add(event_id)
            fresh.append(json.dumps(event, sort_keys=True, ensure_ascii=True).encode("ascii"))
        if trimmed:
            _replace_private(inbox, _lines(itertools.chain(kept, fresh)))
        elif fresh:
            # A killed append leaves a last line without its line feed. Close that line off first:
            # the fragment stays one malformed line and the first new event is not glued onto it.
            torn = bool(raw) and not raw.endswith(b"\n")
            with os.fdopen(_open_private(inbox, os.O_WRONLY | os.O_APPEND | os.O_CREAT), "wb") as out:
                out.write((b"\n" if torn else b"") + _lines(fresh))
                out.flush()
                os.fsync(out.fileno())
        return len(fresh), trimmed


def atomic_write(path: str | os.PathLike[str], text: str) -> None:
    """Replace `path` with `text` so a reader sees the old or the new file, never half."""
    _replace_private(Path(path), text.encode("utf-8"))


def _lines(lines: Iterable[bytes]) -> bytes:
    return b"".join(line + b"\n" for line in lines)


def _open_private(path: Path, flags: int) -> int:
    """Open `path` itself, never a symlink's target, at the shared state mode (0660)."""
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_CLOEXEC, PRIVATE_MODE)
    try:
        if stat.S_IMODE(os.fstat(fd).st_mode) != PRIVATE_MODE:
            os.fchmod(fd, PRIVATE_MODE)  # a file created before this module set modes, or under an odd umask
    except BaseException:
        os.close(fd)
        raise
    return fd


def _read_private(path: Path) -> bytes:
    try:
        fd = _open_private(path, os.O_RDONLY)
    except FileNotFoundError:
        return b""
    with os.fdopen(fd, "rb") as handle:
        return handle.read()


@contextlib.contextmanager
def _exclusive_lock(path: Path) -> Iterator[None]:
    """Hold the writer lock, or raise TimeoutError instead of waiting on a holder that never lets go."""
    fd = _open_private(path, os.O_RDWR | os.O_CREAT)
    try:
        deadline = time.monotonic() + LOCK_TIMEOUT_SECONDS
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"{path} is still locked after {LOCK_TIMEOUT_SECONDS:g} s") from None
                time.sleep(LOCK_RETRY_SECONDS)
        yield
    finally:
        os.close(fd)  # closing the descriptor releases the lock


def _temp_prefix(path: Path) -> str:
    return f".{path.name}.tmp."


def _remove_stale_temps(path: Path) -> None:
    """Delete temp copies a killed rewrite of `path` left behind. Only the lock holder may call this."""
    prefix = _temp_prefix(path)
    with os.scandir(path.parent) as entries:
        stale = [entry.path for entry in entries if entry.name.startswith(prefix)]
    for leftover in stale:
        os.unlink(leftover)


def _replace_private(path: Path, data: bytes) -> None:
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=_temp_prefix(path))  # mkstemp mode; set below
    try:
        os.fchmod(fd, PRIVATE_MODE)
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise
