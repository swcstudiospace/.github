#!/usr/bin/env python3
"""Soak evidence per bound detection: what it saw before anyone promotes it.

docs/dac/promotion-standard.md replaces "unchanged for 14 days" with evidence.
One run reads the detections checkout, the evaluator inbox, the verdicts file
and the dead-man history, and reports per binding, for the window:

  events_in_window       real events from the binding's own source (evidence 1)
  producer_health_ratio  share of the window for which the dead-man vouched
                         for the inbox (evidence 2)
  verdicts_in_window     the verdicts an owner still has to label (evidence 3;
                         listed here, never decided here)
  canary_seen            a canary.py replay fired the rule (evidence 4)
  ready                  1, 2 and 4 hold; `reasons` names what is missing

  soak_report.py --corpus /opt/detections --out /var/lib/detections-evaluator/soak-report.json \
      --publish-repo OWNER/REPO

The inbox only retains what the producers keep (168 h by default), so for a
longer window the event count is a lower bound. `--publish-repo` keeps one
issue current with the report (gh_issue.py), which is how a workflow outside
the host reads it. Stdlib only; the functions that compute take records that
are already read, so they are testable without a host.
"""
from __future__ import annotations

import argparse
import itertools
import json
import socket
import subprocess
import sys
from collections import Counter
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, NamedTuple

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "producers"))
sys.path.insert(0, str(HERE))
import gh_issue  # noqa: E402
import inbox as inbox_mod  # noqa: E402

MARKER = "<!-- detection-soak-report -->"
LABEL = "soak-report"
TITLE = "Detection soak report"
CANARY_PREFIX = "canary:"
HEALTH_CHECK = "inbox"
MIN_HEALTH_RATIO = 0.95
DEFAULT_MIN_EVENTS = 1000
ISSUE_BODY_LIMIT = 65536  # GitHub refuses a longer issue body
PRODUCT_SOURCE = {"linux": "journald", "github": "github_webhook", "stack": "github_actions"}
STATE = Path("/var/lib/detections-evaluator")

Record = dict[str, Any]


class Binding(NamedTuple):
    """One deploy-manifest entry joined to the rule or pack it binds."""

    id: str
    stem: str | None  # None: the corpus holds no rule or pack with this id
    kind: str  # "sigma" | "pack"
    mode: str | None
    product: str


def sigma_header(text: str) -> tuple[str, str]:
    """(`id`, `logsource.product`) of a block-style Sigma rule, read without a YAML parser."""
    rule_id = product = section = ""
    for line in text.split("\n"):
        key, colon, value = line.strip().partition(":")
        if not colon or key.startswith("#"):
            continue
        value = value.split(" #")[0].strip().strip("'\"")
        if not line[0].isspace():
            section = key
            if key == "id":
                rule_id = value
        elif section == "logsource" and key == "product":
            product = value
    return rule_id, product


def rule_index(corpus: Path) -> dict[str, tuple[str, str]]:
    """Sigma rule id -> (stem, logsource.product)."""
    rules = corpus / "rules"
    index = {}
    for path in sorted([*rules.rglob("*.yml"), *rules.rglob("*.yaml")]):
        rule_id, product = sigma_header(path.read_text(encoding="utf-8"))
        index[rule_id] = (path.stem, product)
    return index


def pack_index(corpus: Path) -> dict[str, tuple[str, str]]:
    """Pack id -> (stem, logsource.product)."""
    packs = corpus / "packs"
    index = {}
    for path in sorted(packs.rglob("*.json")):
        if "schema" in path.relative_to(packs).parts:
            continue
        pack = json.loads(path.read_text(encoding="utf-8"))
        index[str(pack.get("id"))] = (path.stem, pack.get("logsource", {}).get("product", ""))
    return index


def load_bindings(corpus: Path) -> list[Binding]:
    """Every Sigma and pack binding of a detections checkout, in manifest order."""
    bindings = []
    for kind, manifest, index in (
        ("sigma", "bindings.json", rule_index(corpus)),
        ("pack", "pack-bindings.json", pack_index(corpus)),
    ):
        path = corpus / "deploy" / manifest
        if not path.is_file():
            continue
        for entry in json.loads(path.read_text(encoding="utf-8"))["bindings"]:
            stem, product = index.get(entry["id"], (None, ""))
            bindings.append(Binding(entry["id"], stem, kind, entry.get("mode"), product))
    return bindings


def read_jsonl(path: Path) -> Iterator[Record]:
    """The JSON objects of a JSON Lines file, split on "\\n" only. A missing file is empty.

    A line that is not a JSON object carries no evidence and is passed over;
    the evaluator is the one that names a malformed inbox line.
    """
    if not path.is_file():
        return
    with open(path, encoding="utf-8", errors="replace", newline="\n") as handle:
        for line in handle:
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(record, dict):
                yield record


def is_canary_id(event_id: object) -> bool:
    return isinstance(event_id, str) and event_id.startswith(CANARY_PREFIX)


def event_volume(events: Iterable[Record], start: datetime, now: datetime) -> Counter[str]:
    """Real events per `source` whose timestamp lies in [start, now]; canary replays are not traffic."""
    volume: Counter[str] = Counter()
    for event in events:
        if event.get("canary") is True or is_canary_id(event.get("event_id")):
            continue
        source = event.get("source")
        stamp = inbox_mod.parse_ts(event.get("timestamp"))
        if isinstance(source, str) and stamp is not None and start <= stamp <= now:
            volume[source] += 1
    return volume


def health_samples(history: Iterable[Record]) -> list[tuple[datetime, bool]]:
    """(when, `inbox` check green) for every dead-man run, oldest first."""
    samples = []
    for run in history:
        stamp = inbox_mod.parse_ts(run.get("ts"))
        failing = run.get("failing")
        if stamp is not None and isinstance(failing, list):
            samples.append((stamp, HEALTH_CHECK not in failing))
    return sorted(samples)


def health_ratio(samples: list[tuple[datetime, bool]], start: datetime, now: datetime) -> float:
    """Share of [start, now] for which a dead-man run vouched for the inbox.

    A green run vouches until the next run, and for at most twice the usual
    gap between runs: time in which the dead-man itself did not run is not
    healthy time, and neither is the part of the window before its first run.
    """
    gaps = sorted(later[0] - earlier[0] for earlier, later in itertools.pairwise(samples))
    if not gaps:
        return 0.0
    hold = 2 * gaps[len(gaps) // 2]
    green = timedelta()
    for (stamp, ok), until in zip(samples, [*(sample[0] for sample in samples[1:]), now], strict=True):
        if ok:
            green += max(min(until, stamp + hold, now) - max(stamp, start), timedelta())
    return round(green / (now - start), 4)


def verdict_evidence(
    verdicts: Iterable[Record], start: datetime, now: datetime
) -> tuple[set[str], dict[str, list[Record]]]:
    """(rule ids a canary fired in the window, rule id -> its real verdicts in the window, oldest first).

    The evaluators do not stamp a verdict line, so a verdict is dated by the
    event it fired on (a burst by its last event). A verdict is a canary's
    when any event behind it is one. A listed verdict names its event, never
    the event's content: a matched log line can be the secret a rule looks for.
    """
    canary_rules: set[str] = set()
    real: dict[str, list[Record]] = {}
    for record in verdicts:
        event = record.get("event")
        if not isinstance(event, dict):
            continue
        burst = event.get("burst")
        if isinstance(burst, dict):
            ids, stamp, count = burst.get("event_ids") or [], burst.get("window_end"), burst.get("count")
        else:
            ids, stamp, count = [event.get("event_id")], event.get("timestamp"), 1
        when = inbox_mod.parse_ts(stamp)
        if when is None or not start <= when <= now:
            continue
        rule_id = str(record.get("rule_id"))
        if event.get("canary") is True or any(is_canary_id(event_id) for event_id in ids):
            canary_rules.add(rule_id)
        else:
            real.setdefault(rule_id, []).append({
                "verdict_key": record.get("verdict_key"), "at": inbox_mod.iso(when),
                "event_id": ids[0] if ids else None, "count": count,
            })
    for listed in real.values():
        listed.sort(key=lambda verdict: verdict["at"])
    return canary_rules, real


def binding_evidence(
    binding: Binding, volume: Counter[str], canary_rules: set[str], real: dict[str, list[Record]],
    health: float, min_events: int, source_min_events: dict[str, int],
) -> Record:
    source = PRODUCT_SOURCE.get(binding.product)
    events = volume[source] if source else 0
    reasons = []
    if binding.stem is None:
        reasons.append("the bound rule or pack is not in the corpus")
    elif source is None:
        reasons.append(f"no event source is mapped for logsource.product {binding.product!r}")
    else:
        need = source_min_events.get(source, min_events)
        if events < need:
            reasons.append(f"{events} real events from {source} in the window, {need} needed")
    if health < MIN_HEALTH_RATIO:
        reasons.append(f"producer health {health:.1%} of the window, {MIN_HEALTH_RATIO:.0%} needed")
    if binding.id not in canary_rules:
        reasons.append("no canary verdict in the window")
    listed = real.get(binding.id, [])
    return {
        "id": binding.id, "stem": binding.stem, "kind": binding.kind, "mode": binding.mode, "source": source,
        "events_in_window": events, "verdicts_in_window": listed, "verdict_count": len(listed),
        "canary_seen": binding.id in canary_rules, "producer_health_ratio": health,
        "ready": not reasons, "reasons": reasons,
    }


def build_report(
    bindings: Iterable[Binding], events: Iterable[Record], verdicts: Iterable[Record], history: Iterable[Record],
    *, now: datetime, window_days: int, min_events: int, source_min_events: dict[str, int], host: str,
) -> Record:
    start = now - timedelta(days=window_days)
    volume = event_volume(events, start, now)
    canary_rules, real = verdict_evidence(verdicts, start, now)
    health = health_ratio(health_samples(history), start, now)
    return {
        "generated_at": inbox_mod.iso(now), "window_days": window_days, "host": host,
        "bindings": [
            binding_evidence(binding, volume, canary_rules, real, health, min_events, source_min_events)
            for binding in bindings
        ],
    }


def table(report: Record) -> str:
    rows = [
        "| Binding | Kind | Mode | Source | Events | Verdicts | Canary | Health | Ready | Missing |",
        "|---|---|---|---|---:|---:|---|---:|---|---|",
    ]
    for entry in report["bindings"]:
        rows.append("| {} | {} | {} | {} | {} | {} | {} | {:.1%} | {} | {} |".format(
            entry["stem"] or entry["id"], entry["kind"], entry["mode"], entry["source"] or "-",
            entry["events_in_window"], entry["verdict_count"], "yes" if entry["canary_seen"] else "no",
            entry["producer_health_ratio"], "yes" if entry["ready"] else "no", "; ".join(entry["reasons"]),
        ))
    return "\n".join(rows)


def issue_body(report: Record, limit: int = ISSUE_BODY_LIMIT) -> str:
    """The issue text: marker, summary table, then the report as JSON for a workflow to parse.

    GitHub caps an issue body. When the report does not fit, each binding's
    verdict list is cut to its newest entries, halving until the body fits;
    `verdict_count` keeps the true number and the file on the host stays whole.
    """
    longest = max((len(entry["verdicts_in_window"]) for entry in report["bindings"]), default=0)
    keep = longest
    while True:
        published = {**report, "bindings": [
            {**entry, "verdicts_in_window": entry["verdicts_in_window"][-keep:] if keep else []}
            for entry in report["bindings"]
        ]}
        note = "" if keep == longest else (
            f"Verdict lists are cut to the newest {keep} per binding to fit an issue; `verdict_count` is the "
            f"full number and the full lists are in the report file on `{report['host']}`.\n\n"
        )
        body = (
            f"{MARKER}\n"
            f"Soak evidence for the last {report['window_days']} days on `{report['host']}`, generated "
            f"{report['generated_at']}. `ready` covers volume, producer health and the canary; every listed "
            "verdict still needs an owner's true or false positive label, and promotion stays a human merge.\n\n"
            f"{table(report)}\n\n{note}```json\n{json.dumps(published, indent=2)}\n```\n"
        )
        if len(body) <= limit or keep == 0:
            return body
        keep //= 2


def failure_text(exc: Exception) -> str:
    """Why `gh` failed, without the argv (which carries the whole issue body)."""
    if isinstance(exc, subprocess.CalledProcessError):
        return f"gh exited {exc.returncode}: {(exc.stderr or '').strip()}"
    if isinstance(exc, subprocess.TimeoutExpired):
        return f"gh timed out after {exc.timeout} s"
    return str(exc)


def min_events_arg(text: str) -> tuple[str | None, int]:
    """`N` (every source) or `SOURCE=N` (that source only)."""
    source, equals, count = text.rpartition("=")
    return (source if equals else None, int(count))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--corpus", type=Path, default=Path("/opt/detections"), help="the detections checkout")
    ap.add_argument("--inbox", type=Path, default=STATE / "events.jsonl")
    ap.add_argument("--verdicts", type=Path, default=STATE / "verdicts.jsonl")
    ap.add_argument("--deadman-history", type=Path, default=STATE / "deadman-history.jsonl")
    ap.add_argument("--window-days", type=int, default=14)
    ap.add_argument("--min-events", type=min_events_arg, action="append", default=[], metavar="N|SOURCE=N",
                    help=f"real events a binding's source must show (default {DEFAULT_MIN_EVENTS}); "
                         "repeat as SOURCE=N to set one source, e.g. github_actions=50")
    ap.add_argument("--out", type=Path, required=True, metavar="FILE", help="write the report JSON here")
    ap.add_argument("--publish-repo", metavar="OWNER/REPO", help="keep one issue in this repository current")
    args = ap.parse_args(argv)

    bindings = load_bindings(args.corpus)
    if not bindings:
        print(f"::error::{args.corpus}: no bindings under deploy/ - not a detections checkout")
        return 2
    thresholds = dict(args.min_events)
    report = build_report(
        bindings, read_jsonl(args.inbox), read_jsonl(args.verdicts), read_jsonl(args.deadman_history),
        now=datetime.now(UTC), window_days=args.window_days,
        min_events=thresholds.pop(None, DEFAULT_MIN_EVENTS), source_min_events=thresholds,
        host=socket.gethostname(),
    )
    for entry in report["bindings"]:
        state = "READY" if entry["ready"] else "WAIT "
        print(
    f"{state} {entry['stem'] or entry['id']}: "
    f"{'; '.join(entry['reasons']) or 'volume, health and canary hold'}")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    inbox_mod.atomic_write(args.out, json.dumps(report, indent=2) + "\n")

    if args.publish_repo:
        try:
            number = gh_issue.upsert(args.publish_repo, MARKER, TITLE, issue_body(report), LABEL)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError) as exc:
            print(f"::error::report written to {args.out} but not published to {args.publish_repo}: "
                  f"{failure_text(exc)}")
            return 1
        print(f"published to {args.publish_repo}#{number}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
