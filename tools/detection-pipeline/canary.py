#!/usr/bin/env python3
"""Canary writer: prove the detection loop would fire.

docs/dac/promotion-standard.md, evidence 4: zero verdicts only mean something
if the loop would have fired. One run replays every binding's positive
fixture events into the evaluator inbox through the producers' own writer,
each with a fresh `timestamp`, `event_id` = `canary:<rule id>:<UTC time>:<n>`
and `canary: true`. The next evaluator run verdicts them like any event, and
soak_report.py recognises those verdicts as the canary's and keeps the events
out of the real volume.

  canary.py --corpus /opt/detections --inbox /var/lib/detections-evaluator/events.jsonl

All fixture events of a binding are stamped with the same instant, so an
aggregate pack sees its whole burst inside one window. A binding without a
positive fixture is skipped and named. Exit 1 when a fixture cannot be read
(the other bindings are still replayed), 2 when the corpus has no bindings.
Stdlib only.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "producers"))
sys.path.insert(0, str(HERE))
import inbox as inbox_mod  # noqa: E402
import soak_report  # noqa: E402


def fixture_events(corpus: Path, stem: str) -> list[dict[str, Any]]:
    """Every positive fixture event of `stem`, files in name order.

    A file is one event object, an array of them, or JSON Lines. Raises
    ValueError naming the file when it is not that, or leaves the corpus.
    """
    directory = corpus / "tests" / stem / "positive"
    events: list[dict[str, Any]] = []
    for path in [*sorted(directory.glob("*.json")), *sorted(directory.glob("*.jsonl"))]:
        if not path.resolve().is_relative_to(corpus.resolve()):
            raise ValueError(f"{path.name}: resolves outside the corpus (symlink)")
        try:
            text = path.read_text(encoding="utf-8")
            if path.suffix == ".jsonl":
                loaded = [json.loads(line) for line in text.split("\n") if line.strip()]
            else:
                loaded = json.loads(text)
        except ValueError as exc:
            raise ValueError(f"{path.name}: {exc}") from exc
        batch = loaded if isinstance(loaded, list) else [loaded]
        if not all(isinstance(event, dict) for event in batch):
            raise ValueError(f"{path.name}: a fixture event must be a JSON object")
        events.extend(batch)
    return events


def canary_events(rule_id: str, fixtures: list[dict[str, Any]], now: datetime) -> list[dict[str, Any]]:
    """`fixtures` as this run's canary occurrences of `rule_id`: same content, new identity."""
    run = now.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")
    return [
        {**event, "timestamp": inbox_mod.iso(now),
         "event_id": f"{soak_report.CANARY_PREFIX}{rule_id}:{run}:{n}", "canary": True}
        for n, event in enumerate(fixtures, 1)
    ]


def collect(
    corpus: Path, bindings: list[soak_report.Binding], now: datetime
) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    """(canary events, bindings skipped, fixtures that could not be read), one line per skip or failure."""
    events: list[dict[str, Any]] = []
    skipped, failed = [], []
    for binding in bindings:
        if binding.stem is None:
            skipped.append(f"{binding.id}: the bound rule or pack is not in the corpus")
            continue
        try:
            fixtures = fixture_events(corpus, binding.stem)
        except (OSError, ValueError) as exc:
            failed.append(f"{binding.stem}: {exc}")
            continue
        if not fixtures:
            skipped.append(f"{binding.stem}: no positive fixture")
            continue
        events.extend(canary_events(binding.id, fixtures, now))
    return events, skipped, failed


def run(corpus: Path, inbox: Path, now: datetime) -> int:
    bindings = soak_report.load_bindings(corpus)
    if not bindings:
        print(f"::error::{corpus}: no bindings under deploy/ - not a detections checkout")
        return 2
    events, skipped, failed = collect(corpus, bindings, now)
    for line in skipped:
        print(f"SKIP {line}")
    for line in failed:
        print(f"FAIL {line}")
    appended, _ = inbox_mod.append_events(inbox, events, now=now)
    print(f"canary events appended={appended} bindings_skipped={len(skipped)} fixtures_unreadable={len(failed)}")
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--corpus", type=Path, default=Path("/opt/detections"), help="the detections checkout")
    ap.add_argument("--inbox", type=Path, default=soak_report.STATE / "events.jsonl")
    args = ap.parse_args(argv)
    return run(args.corpus, args.inbox, datetime.now(UTC))


if __name__ == "__main__":
    sys.exit(main())
