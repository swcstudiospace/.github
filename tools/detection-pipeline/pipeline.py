#!/usr/bin/env python3
"""Detection pipeline harness — the deterministic core of DESIGN.md section 12.3.

One harness, three homes: the org Detection Pipeline reusable (PR CI in the
detections repo), a developer's laptop, and the VPS evaluator. The matcher is
pySigma's SQLite backend in all three, so a rule that passes fixture replay
here behaves the same in evaluation (the residual gap is data realism, named
in DESIGN.md section 12.11 point 6 — fixtures prove logic, the drift job's
positive-control replay proves the deployed path).

Subcommands (each writes a JSON report when --report is given, prints
::error:: lines for failures, and exits 0 pass / 1 fail / 2 usage):

  lint        <corpus>   YAML/JSON parse of every rule, intel drop and the
                         bindings manifest + shape checks on the JSON surface.
  conventions <corpus>   Org conventions from section 12.2: UUID id (unique
                         across the corpus), status vocabulary, mandatory
                         attack.* tag, required metadata, level vocabulary.
  replay      <corpus>   Stage 3: fixture replay, both directions. A rule at
                         test/stable MUST carry >=1 positive and >=1 negative
                         fixture; every positive must fire, no negative may.
                         experimental rules replay what fixtures they have
                         and report (never block on) missing fixtures.
  sweep       <corpus>   Stage 4: baseline false-positive sweep. Rules replay
                         over baselines/<logsource.product>/** events; a match
                         on a stable rule blocks, anything else is reported.
  compile     <corpus>   Stage 5: compile proof — every rule converts with
                         every backend named in the bindings manifest
                         (default: sqlite, the evaluator's backend).
  coverage    <corpus>   Stage 6: ATT&CK Navigator layer JSON with the
                         three-level quality scale (2 = rule exists untested,
                         3 = rule tested: fixtures pass + baseline clean).
                         Writes the layer to <corpus>/coverage/ when --write.
  evaluate    <pack> <events.jsonl> <verdicts.jsonl>
                         The VPS evaluator core: load a deployed pack (rules/
                         + deploy/bindings.json), print the pack hash, and
                         append one verdict per matching event for every rule
                         bound in the manifest. Modes (shadow|live) are
                         carried into the verdict; alerting is the caller's
                         business, not the matcher's.

Fixtures live at tests/<rule-file-stem>/positive|negative/*.json — one event
object per file, or a JSON array of events. Events are flat JSON objects;
field names match the rule's logsource fields verbatim (dotted names are
literal keys). Baselines live at baselines/<product>/**/*.jsonl|json.
"""

import argparse
import hashlib
import json
import re
import sqlite3
import sys
import uuid
from pathlib import Path

import yaml

STATUSES = {"experimental", "test", "stable", "deprecated"}
LEVELS = {"informational", "low", "medium", "high", "critical"}
ATTACK_TAG = re.compile(r"^attack\.(t\d{4}(\.\d{3})?|[a-z_]+)$")


def fail_lines(lines):
    for line in lines:
        print(f"::error::{line}")


def load_rules(corpus: Path):
    rules = []
    for path in sorted((corpus / "rules").rglob("*.yml")) + sorted(
        (corpus / "rules").rglob("*.yaml")
    ):
        try:
            data = yaml.safe_load(path.read_text())
        except yaml.YAMLError as exc:
            rules.append({"path": path, "stem": path.stem, "data": None, "error": str(exc)})
            continue
        if not isinstance(data, dict):
            rules.append(
                {"path": path, "stem": path.stem, "data": None, "error": "rule is not a mapping"}
            )
            continue
        rules.append({"path": path, "stem": path.stem, "data": data, "error": None})
    return rules


def load_events_file(path: Path):
    text = path.read_text().strip()
    if not text:
        return []
    try:
        if path.suffix == ".jsonl":
            return [json.loads(line) for line in text.splitlines() if line.strip()]
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        # A malformed fixture/baseline/event file is a data verdict with the
        # file named, never an unhandled traceback (review finding, PR #16).
        raise ValueError(f"{path}: malformed JSON: {exc}") from exc
    return data if isinstance(data, list) else [data]


def rule_queries(rule_data):
    """Convert one rule to SQLite queries via pySigma. Raises on failure.

    Keyword selections (most SigmaHQ linux/auth rules are keyword-based)
    need a fulltext field: the backend raises
    SigmaFeatureNotSupportedByBackendError without one. The corpus
    convention is that an event's raw text lives in its `message` field,
    so the backend is configured with fulltext_field="message" — keyword
    queries become LIKE searches over that column. Field-based rules are
    unaffected. (Found by the Wave 4 seed corpus: before this, every
    keyword rule failed both replay and compile.)
    """
    from sigma.backends.sqlite import sqliteBackend
    from sigma.collection import SigmaCollection

    collection = SigmaCollection.from_dicts([rule_data])
    backend = sqliteBackend()
    backend.fulltext_field = "message"
    return backend.convert(collection)


def qident(name):
    """Quote one SQLite identifier. Event field names come from untrusted
    JSON (fixtures, baselines, live events), so an embedded double quote
    must be escaped by doubling — never interpolated raw into DDL."""
    return '"' + str(name).replace('"', '""') + '"'


def matched_indices(rule_data, events):
    """Indices of `events` the rule matches, via the SQLite backend."""
    queries = rule_queries(rule_data)
    if not events:
        return set()
    cols = set()
    for event in events:
        if isinstance(event, dict):  # a non-object event contributes no fields
            cols.update(event.keys())
    con = sqlite3.connect(":memory:")
    # The pySigma sqlite backend renders the |re modifier with SQLite's
    # REGEXP operator, which has no built-in implementation: Python's
    # sqlite3 raises "no such function: REGEXP" unless one is registered.
    # Register it (pattern first, per SQLite's operator convention) so
    # regex rules evaluate in replay, sweep and evaluate alike. (Found by
    # the Wave 4 seed corpus's vulnerable-version rule.)
    con.create_function(
        "REGEXP", 2,
        lambda pattern, value: 1 if value is not None and re.search(pattern, str(value)) else 0)
    try:
        coldefs = ", ".join(f"{qident(c)} TEXT" for c in sorted(cols))
        con.execute(f"CREATE TABLE logs ({coldefs})")
        keys = sorted(cols)
        marks = ", ".join("?" for _ in keys)
        collist = ", ".join(qident(k) for k in keys)
        for event in events:
            if not isinstance(event, dict):
                event = {}
            con.execute(
                f"INSERT INTO logs ({collist}) VALUES ({marks})",
                ["" if event.get(k) is None else str(event.get(k, "")) for k in keys],
            )
        matched = set()
        for query in queries:
            for row in con.execute(query.replace("SELECT *", "SELECT rowid, *", 1)):
                matched.add(row[0] - 1)
        return matched
    finally:
        # Conversion/evaluation errors are verdicts upstream; the
        # connection must still close on that path (review finding,
        # PR #16).
        con.close()


def logsource_product(data):
    """logsource.product as a string, tolerating malformed shapes (a
    non-mapping logsource, or a non-string product): untrusted rule shape
    is a verdict elsewhere, never an AttributeError/TypeError here."""
    logsource = data.get("logsource")
    if not isinstance(logsource, dict):
        return ""
    product = logsource.get("product", "")
    return product if isinstance(product, str) else ""


def match_count(rule_data, events):
    return len(matched_indices(rule_data, events))


def fixtures_for(corpus: Path, stem: str, direction: str):
    events = []
    directory = corpus / "tests" / stem / direction
    if directory.is_dir():
        for path in sorted(directory.glob("*.json")) + sorted(directory.glob("*.jsonl")):
            events.extend(load_events_file(path))
    return events


def cmd_lint(corpus: Path, report):
    problems = []
    rules = load_rules(corpus)
    for rule in rules:
        if rule["error"]:
            problems.append(f"{rule['path']}: YAML parse failed: {rule['error']}")
    intel_dir = corpus / "intel"
    if intel_dir.is_dir():
        for path in sorted(intel_dir.glob("*.json")):
            try:
                drop = json.loads(path.read_text())
            except json.JSONDecodeError as exc:
                problems.append(f"{path}: intel JSON parse failed: {exc}")
                continue
            for key in ("source", "summary", "techniques"):
                if key not in drop:
                    problems.append(f"{path}: intel drop missing required key '{key}'")
    bindings_path = corpus / "deploy" / "bindings.json"
    if bindings_path.is_file():
        try:
            bindings = json.loads(bindings_path.read_text())
        except json.JSONDecodeError as exc:
            problems.append(f"bindings.json: parse failed: {exc}")
            bindings = None
        if bindings is not None:
            if not isinstance(bindings, dict):
                problems.append("bindings.json: top level must be an object")
            elif bindings.get("bindings") is not None and not isinstance(bindings.get("bindings"), list):
                problems.append("bindings.json: 'bindings' must be an array")
            else:
                for entry in bindings.get("bindings") or []:
                    if not isinstance(entry, dict):
                        problems.append(f"bindings.json: entry is not an object: {entry!r}")
                        continue
                    for key in ("id", "target", "mode"):
                        if key not in entry:
                            problems.append(f"bindings.json: entry missing '{key}': {entry}")
                    if entry.get("mode") not in ("shadow", "live"):
                        problems.append(f"bindings.json: mode must be shadow|live: {entry}")
    result = {"stage": "lint", "problems": problems, "rules": len(rules)}
    emit(report, result)
    fail_lines(problems)
    return 1 if problems else 0


def cmd_conventions(corpus: Path, report):
    problems = []
    seen_ids = {}
    for rule in load_rules(corpus):
        data, path = rule["data"], rule["path"]
        if data is None:
            problems.append(f"{path}: unparseable rule (see lint stage)")
            continue
        rid = data.get("id")
        if not rid:
            problems.append(f"{path}: missing id")
        elif isinstance(rid, (list, dict, set)):
            # A non-scalar id is unhashable: recording it as a problem must
            # not crash the duplicate check on `rid in seen_ids`.
            problems.append(f"{path}: id is not a scalar UUID: {rid!r}")
        else:
            try:
                uuid.UUID(str(rid))
            except (ValueError, AttributeError, TypeError):
                problems.append(f"{path}: id is not a UUID: {rid}")
            if rid in seen_ids:
                problems.append(f"{path}: duplicate id {rid} (also in {seen_ids[rid]})")
            seen_ids[rid] = str(path)
        for key in ("title", "description", "author", "date", "logsource", "detection", "falsepositives"):
            if key not in data:
                problems.append(f"{path}: missing required field '{key}'")
        if data.get("status") not in STATUSES:
            problems.append(f"{path}: status must be one of {sorted(STATUSES)}")
        if data.get("level") not in LEVELS:
            problems.append(f"{path}: level must be one of {sorted(LEVELS)}")
        tags = data.get("tags") or []
        if not any(isinstance(t, str) and ATTACK_TAG.match(t) for t in tags):
            problems.append(f"{path}: no attack.* tag (ATT&CK mapping is mandatory)")
    result = {"stage": "conventions", "problems": problems, "rules": len(seen_ids)}
    emit(report, result)
    fail_lines(problems)
    return 1 if problems else 0


def replay_rule(corpus: Path, rule):
    """Returns (status, detail): status in pass|fail|untested|error."""
    data = rule["data"]
    try:
        positives = fixtures_for(corpus, rule["stem"], "positive")
        negatives = fixtures_for(corpus, rule["stem"], "negative")
    except ValueError as exc:  # malformed fixture JSON is a verdict, not a crash
        return "error", str(exc)
    if not positives and not negatives:
        return "untested", "no fixtures"
    try:
        pos_hits = len(matched_indices(data, positives)) if positives else 0
        neg_hits = len(matched_indices(data, negatives)) if negatives else 0
    except Exception as exc:  # conversion/evaluation failure is a verdict, not a crash
        return "error", f"{type(exc).__name__}: {exc}"
    if positives and pos_hits < len(positives):
        return "fail", f"positive fixtures: {pos_hits}/{len(positives)} matched"
    if negatives and neg_hits > 0:
        return "fail", f"negative fixtures: {neg_hits}/{len(negatives)} wrongly matched"
    if not positives or not negatives:
        # Both directions are mandatory for a TESTED rule (test/stable).
        # An experimental rule replays what it has: one-direction fixtures
        # are reported as untested, never a blocking fail (module docstring;
        # review finding, PR #16).
        if data.get("status") in ("test", "stable"):
            return "fail", "fixtures must exist in BOTH directions for a tested rule"
        return "untested", "fixtures in one direction only (experimental: reported, not blocking)"
    return "pass", f"{len(positives)} positive + {len(negatives)} negative fixtures behave"


def cmd_replay(corpus: Path, report):
    failures, details = [], {}
    for rule in load_rules(corpus):
        if rule["data"] is None or rule["data"].get("status") == "deprecated":
            continue
        status, detail = replay_rule(corpus, rule)
        details[rule["stem"]] = {"status": status, "detail": detail}
        required = rule["data"].get("status") in ("test", "stable")
        if status in ("fail", "error") or (required and status == "untested"):
            failures.append(f"{rule['path']}: replay {status}: {detail}")
    result = {"stage": "replay", "failures": failures, "rules": details}
    emit(report, result)
    fail_lines(failures)
    return 1 if failures else 0


def baseline_events(corpus: Path, product: str):
    if not product:
        # No product named: there is NO baseline for this rule. Returning
        # the whole baselines/ tree here (path with an empty final part)
        # would sweep every product's events against the rule
        # (review finding, PR #16).
        return []
    events = []
    base = corpus / "baselines" / product
    if base.is_dir():
        for path in sorted(base.rglob("*.json")) + sorted(base.rglob("*.jsonl")):
            events.extend(load_events_file(path))
    return events


def cmd_sweep(corpus: Path, report):
    failures, notes, cache = [], {}, {}
    for rule in load_rules(corpus):
        if rule["data"] is None or rule["data"].get("status") == "deprecated":
            continue
        product = logsource_product(rule["data"])
        if product not in cache:
            try:
                cache[product] = baseline_events(corpus, product)
            except ValueError as exc:  # malformed baseline JSON is a verdict
                failures.append(f"{rule['path']}: baseline load failed: {exc}")
                cache[product] = []
                continue
        events = cache[product]
        if not events:
            notes[rule["stem"]] = f"no baseline corpus for logsource product '{product}'"
            continue
        try:
            hits = match_count(rule["data"], events)
        except Exception as exc:
            failures.append(f"{rule['path']}: sweep error: {exc}")
            continue
        if hits:
            line = f"{rule['path']}: matched {hits}/{len(events)} baseline events"
            if rule["data"].get("status") == "stable":
                failures.append(line + " (stable rule — blocks)")
            else:
                notes[rule["stem"]] = line
    result = {"stage": "sweep", "failures": failures, "notes": notes}
    emit(report, result)
    fail_lines(failures)
    return 1 if failures else 0


def bound_backends(corpus: Path):
    bindings_path = corpus / "deploy" / "bindings.json"
    if bindings_path.is_file():
        try:
            parsed = json.loads(bindings_path.read_text())
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            backends = parsed.get("backends")
            if backends:
                return backends
    return ["sqlite"]


def cmd_compile(corpus: Path, report):
    failures = []
    backends = bound_backends(corpus)
    for rule in load_rules(corpus):
        if rule["data"] is None or rule["data"].get("status") == "deprecated":
            continue
        for backend in backends:
            if backend != "sqlite":
                failures.append(
                    f"{rule['path']}: backend '{backend}' is named in bindings but no "
                    "converter is installed in this harness (only the evaluator's sqlite "
                    "backend ships today) — an untranslatable target must not merge"
                )
                continue
            try:
                rule_queries(rule["data"])
            except Exception as exc:
                failures.append(f"{rule['path']}: sqlite conversion failed: {exc}")
    result = {"stage": "compile", "failures": failures, "backends": backends}
    emit(report, result)
    fail_lines(failures)
    return 1 if failures else 0


def cmd_coverage(corpus: Path, report, write: bool):
    techniques = {}
    for rule in load_rules(corpus):
        if rule["data"] is None or rule["data"].get("status") == "deprecated":
            continue
        status, _ = replay_rule(corpus, rule)
        product = logsource_product(rule["data"])
        # Quality 3 claims "baseline clean": that requires a baseline to
        # exist AND sweep clean. No baseline for the product means the
        # claim is unproven, so base_clean starts False (review finding,
        # PR #16).
        base_clean = False
        try:
            events = baseline_events(corpus, product)
        except ValueError as exc:  # malformed baseline: surface it, score untested
            print(f"::error::{exc}")
            events = []
        if events:
            try:
                base_clean = match_count(rule["data"], events) == 0
            except Exception:
                base_clean = False
        quality = 3 if (status == "pass" and base_clean) else 2
        for tag in rule["data"].get("tags") or []:
            match = re.match(r"^attack\.(t\d{4}(?:\.\d{3})?)$", str(tag))
            if match:
                tid = match.group(1).upper()
                techniques[tid] = max(techniques.get(tid, 0), quality)
    layer = {
        "name": "swcstudiospace detections — ATT&CK coverage",
        "versions": {"attack": "17", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Generated by the org detection pipeline (DESIGN.md 12.3 stage 6). "
        "Score is the three-level quality scale: 2 = rule exists untested, "
        "3 = rule tested (fixtures pass, baseline clean). No raw-percentage "
        "coverage claims — see DESIGN.md 12.11 point 4.",
        "techniques": [
            {
                "techniqueID": tid,
                "score": score,
                "color": "#10b981" if score == 3 else "#f59e0b",
                "comment": f"quality {score}/3",
                "enabled": True,
            }
            for tid, score in sorted(techniques.items())
        ],
    }
    if write:
        out = corpus / "coverage" / "navigator-layer.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(layer, indent=2) + "\n")
    result = {"stage": "coverage", "techniques": techniques, "layer": layer}
    emit(report, result)
    print(json.dumps({"techniques_covered": len(techniques), "quality": techniques}, indent=2))
    return 0


def pack_hash(pack: Path):
    digest = hashlib.sha256()
    files = sorted((pack / "rules").rglob("*.yml")) + sorted((pack / "rules").rglob("*.yaml"))
    bindings = pack / "deploy" / "bindings.json"
    if bindings.is_file():
        files.append(bindings)
    for path in files:
        digest.update(str(path.relative_to(pack)).encode())
        digest.update(path.read_bytes())
    return digest.hexdigest()


def cmd_evaluate(pack: Path, events_path: Path, verdicts_path: Path):
    bindings_path = pack / "deploy" / "bindings.json"
    if not bindings_path.is_file():
        # A deployed pack without its bindings manifest is a
        # misconfiguration, not an empty pack: failing silently here
        # would let a broken deploy report a clean evaluation
        # (review finding, PR #16).
        print(f"::error::{bindings_path}: missing - the pack has no deploy manifest")
        return 2
    if not events_path.is_file():
        print(f"::error::{events_path}: events file not found")
        return 2
    try:
        bindings = json.loads(bindings_path.read_text())
    except json.JSONDecodeError as exc:
        print(f"::error::{bindings_path}: malformed JSON: {exc}")
        return 2
    if not isinstance(bindings, dict):
        print(f"::error::{bindings_path}: top level must be an object")
        return 2
    entries = bindings.get("bindings") or []
    if not isinstance(entries, list):
        print(f"::error::{bindings_path}: 'bindings' must be an array")
        return 2
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("id"), str):
            # A bindings entry without a string id is a malformed manifest
            # (the lint stage checks this too) - a named data error, not a
            # KeyError/TypeError traceback (review findings, PR #16).
            print(f"::error::{bindings_path}: bindings entry missing a string 'id': {entry}")
            return 2
    bound = {entry["id"]: entry for entry in entries}
    rules = [r for r in load_rules(pack) if r["data"] and str(r["data"].get("id")) in bound]
    if bound and not rules:
        print("::warning::bindings name rules the pack does not contain - 0 rules will evaluate")
    events = []
    for lineno, line in enumerate(events_path.read_text().splitlines(), 1):
        if not line.strip():
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError as exc:
            # One malformed event line is a data error with the line
            # named — the evaluator must not die with a traceback
            # mid-stream (review finding, PR #16).
            print(f"::error::{events_path}:{lineno}: malformed JSON: {exc}")
            return 2
    print(f"pack_hash={pack_hash(pack)} rules_bound={len(rules)} events={len(events)}")
    written = 0
    with verdicts_path.open("a") as out:
        for rule in rules:
            entry = bound[str(rule["data"]["id"])]
            try:
                hits = matched_indices(rule["data"], events)
            except Exception as exc:
                print(f"::warning::{rule['path']}: cannot convert for evaluation: {exc}")
                continue
            for index in sorted(hits):
                event = events[index]
                out.write(
                    json.dumps(
                        {
                            "rule_id": str(rule["data"]["id"]),
                            "rule": rule["data"].get("title"),
                            "target": entry.get("target"),
                            "mode": entry.get("mode"),
                            "event": event,
                        }
                    )
                    + "\n"
                )
                written += 1
    print(f"verdicts_written={written}")
    return 0


def emit(report, result):
    if report:
        Path(report).write_text(json.dumps(result, indent=2) + "\n")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("lint", "conventions", "replay", "sweep", "compile"):
        p = sub.add_parser(name)
        p.add_argument("corpus", type=Path)
        p.add_argument("--report")
    p = sub.add_parser("coverage")
    p.add_argument("corpus", type=Path)
    p.add_argument("--report")
    p.add_argument("--write", action="store_true")
    p = sub.add_parser("evaluate")
    p.add_argument("pack", type=Path)
    p.add_argument("events", type=Path)
    p.add_argument("verdicts", type=Path)
    args = parser.parse_args(argv)
    if args.cmd == "lint":
        return cmd_lint(args.corpus, args.report)
    if args.cmd == "conventions":
        return cmd_conventions(args.corpus, args.report)
    if args.cmd == "replay":
        return cmd_replay(args.corpus, args.report)
    if args.cmd == "sweep":
        return cmd_sweep(args.corpus, args.report)
    if args.cmd == "compile":
        return cmd_compile(args.corpus, args.report)
    if args.cmd == "coverage":
        return cmd_coverage(args.corpus, args.report, args.write)
    if args.cmd == "evaluate":
        return cmd_evaluate(args.pack, args.events, args.verdicts)
    return 2


if __name__ == "__main__":
    sys.exit(main())
