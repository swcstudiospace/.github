#!/usr/bin/env python3
"""Substrate snapshot validator (stdlib only).

Checks, fail-closed (any failure exits non-zero naming the problem):
  1. well-formed: parses as JSON, carries repo / generatedAt /
     decisions / conventions / priorReviewOutcomes / contentHash
     with the types the PR #506 consumer expects;
  2. repo match: snapshot.repo equals the expected repo;
  3. hash consistency: contentHash recomputes over the canonical
     body (tamper detection);
  4. staleness: age = now - generatedAt must be within the maximum
     age read from the boot config
     (config/tools/substrate.json -> literals.snapshot.maxAgeSeconds,
     unless --max-age-seconds overrides). A stale snapshot FAILS
     loudly with its age stated -- it never warns-and-passes.
"""
import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from generate import content_hash  # noqa: E402


def fail(msg):
    print(f"snapshot validation FAILED: {msg}", file=sys.stderr)
    return 1


def parse_ts(value):
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def max_age_from_config(config_dir):
    path = Path(config_dir) / "tools" / "substrate.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    return int(data["literals"]["snapshot"]["maxAgeSeconds"])


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--snapshot", required=True)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--config-dir", default=None,
                    help="boot config dir holding tools/substrate.json "
                         "(default: ../../config relative to this action)")
    ap.add_argument("--max-age-seconds", type=int, default=None,
                    help="override the config maximum age")
    ap.add_argument("--now", default=None,
                    help="ISO timestamp override (tests); default now UTC")
    args = ap.parse_args(argv)

    try:
        snapshot = json.loads(
            Path(args.snapshot).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return fail(f"snapshot is not readable JSON: {exc}")
    if not isinstance(snapshot, dict):
        return fail("snapshot is not a JSON object")

    for key, typ in (("repo", str), ("generatedAt", str),
                     ("decisions", list), ("conventions", list),
                     ("priorReviewOutcomes", list),
                     ("contentHash", str)):
        if key not in snapshot:
            return fail(f"missing required field {key!r}")
        if not isinstance(snapshot[key], typ):
            return fail(f"field {key!r} must be {typ.__name__}, got "
                        f"{type(snapshot[key]).__name__}")

    if snapshot["repo"] != args.repo:
        return fail(f"repo mismatch: snapshot is for "
                    f"{snapshot['repo']!r}, expected {args.repo!r}")

    if content_hash(snapshot) != snapshot["contentHash"]:
        return fail("contentHash mismatch: snapshot content does not "
                    "match its recorded hash (tampered or corrupted)")

    generated = parse_ts(snapshot["generatedAt"])
    if generated is None:
        return fail(f"generatedAt {snapshot['generatedAt']!r} is "
                    f"missing or unparseable")
    now = parse_ts(args.now) if args.now else datetime.now(timezone.utc)
    age = int((now - generated).total_seconds())
    if age < 0:
        return fail(f"generatedAt is {-age}s in the future")

    if args.max_age_seconds is not None:
        max_age = args.max_age_seconds
        origin = "--max-age-seconds"
    else:
        config_dir = args.config_dir or str(
            Path(__file__).resolve().parents[2] / "config")
        try:
            max_age = max_age_from_config(config_dir)
        except (OSError, KeyError, ValueError, json.JSONDecodeError) as exc:
            return fail(f"cannot read maxAgeSeconds from boot config "
                        f"{config_dir}: {exc}")
        origin = "config tools.substrate.literals.snapshot.maxAgeSeconds"
    if age > max_age:
        return fail(f"STALE snapshot: age {age}s exceeds maximum "
                    f"{max_age}s (from {origin}); regenerate the "
                    f"snapshot -- stale snapshots never pass")
    print(f"snapshot OK: repo={snapshot['repo']} age={age}s "
          f"maxAge={max_age}s hash={snapshot['contentHash'][:12]}... "
          f"decisions={len(snapshot['decisions'])} "
          f"conventions={len(snapshot['conventions'])} "
          f"priorReviewOutcomes={len(snapshot['priorReviewOutcomes'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
