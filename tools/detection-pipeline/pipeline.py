#!/usr/bin/env python3
"""Detection pipeline harness — the deterministic core of DESIGN.md section 12.3.

One harness, three homes: the org Detection Pipeline reusable (PR CI in the
detections repo), a developer's laptop, and the VPS evaluator. The matcher is
pySigma's SQLite backend in all three, so a rule that passes fixture replay
here behaves the same in evaluation (the residual gap is data realism, named
in DESIGN.md section 12.11 point 6 — fixtures prove logic, the drift job's
positive-control replay proves the deployed path).

Subcommands (each writes a JSON report when --report is given, prints
::error:: lines for failures, and exits 0 pass / 1 fail / 2 usage or
internal error):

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
                         three-level quality scale (1 = rule exists, fixtures
                         fail; 2 = rule exists untested; 3 = rule tested:
                         fixtures pass + baseline clean). Writes the layer to
                         <corpus>/coverage/ when --write.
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
literal keys). Baselines live at baselines/<product>/**/*.jsonl|json, or as one
file baselines/<product>.json|jsonl.
"""

import argparse
import contextlib
import functools
import hashlib
import io
import json
import os
import re
import re._parser as _re_parser
import shutil
import sqlite3
import sys
import tempfile
import traceback
import uuid
from pathlib import Path
from typing import Any

import yaml

STATUSES = {"experimental", "test", "stable", "deprecated"}
LEVELS = {"informational", "low", "medium", "high", "critical"}
# A technique-level tag (attack.t1059 / attack.t1059.004). A tactic-only tag
# (attack.execution) does not satisfy the mandatory ATT&CK mapping.
TECHNIQUE_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$")
# logsource.product becomes a directory name under baselines/: no separators,
# no leading dot, so it can never leave that directory.
PRODUCT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_COLUMNS = 1000
# `evaluate` reads the events file as a stream and matches this many lines (or
# MAX_FILE_BYTES of them) at a time, so the inbox size never stops detection.
EVALUATE_BATCH_EVENTS = 5000
# Reserved column that carries the event's position in the batch. Matching by
# position (not SQLite's rowid) means an event field can never shadow it.
INDEX_COLUMN = "__event_index__"


def fail_lines(lines):
    for line in lines:
        print(f"::error::{line}")


def _describe(exc: BaseException) -> str:
    return f"{type(exc).__name__}: {exc}"


class _UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader that rejects a duplicated mapping key. PyYAML keeps the last
    one silently, so a rule could carry a benign `detection:` shadowed by a
    different one, or an `id` that differs from what a reviewer read."""


def _construct_unique_mapping(loader, node, deep=False):
    seen = set()
    for key_node, _ in node.value:
        if key_node.tag == "tag:yaml.org,2002:merge":
            continue  # `<<: *anchor`: expanded by construct_mapping's flatten_mapping
        key = loader.construct_object(key_node, deep=deep)
        try:
            duplicate = key in seen
        except TypeError:  # unhashable key: SafeLoader reports it itself below
            duplicate = False
        if duplicate:
            raise yaml.constructor.ConstructorError(
                None, None, f"duplicate mapping key {key!r}", key_node.start_mark
            )
        with contextlib.suppress(TypeError):  # unhashable key: not a duplicate
            seen.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep)


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping
)


def inside(path: Path, root: Path):
    """True when `path` really lives under `root` (symlinks resolved)."""
    return path.resolve().is_relative_to(root.resolve())


def _read_text_limited(path: Path, root: Path) -> str:
    """Read a corpus JSON file only when it stays inside `root` and within
    the size cap — the same guards rules and fixtures already get, so a
    symlinked or oversized intel/bindings/pack file cannot exhaust the
    runner (finding 15)."""
    if not inside(path, root):
        raise ValueError(f"{path}: resolves outside the corpus (symlink)")
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError(f"{path}: larger than {MAX_FILE_BYTES} bytes")
    return path.read_text(encoding="utf-8")


def load_rules(corpus: Path):
    if not (corpus / "rules").is_dir():
        raise FileNotFoundError(f"{corpus}/rules: not a directory")
    rules = []
    for path in sorted((corpus / "rules").rglob("*.yml")) + sorted(
        (corpus / "rules").rglob("*.yaml")
    ):
        entry = {"path": path, "stem": path.stem, "data": None, "error": None}
        rules.append(entry)
        if not inside(path, corpus):
            entry["error"] = "resolves outside the corpus (symlink)"
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                entry["error"] = f"larger than {MAX_FILE_BYTES} bytes"
                continue
            data = _UniqueKeyLoader(path.read_text(encoding="utf-8")).get_single_data()
        except (yaml.YAMLError, UnicodeDecodeError, OSError) as exc:
            entry["error"] = str(exc)
            continue
        if not isinstance(data, dict):
            entry["error"] = "rule is not a mapping"
            continue
        entry["data"] = data
    return rules


def load_events_file(path: Path):
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError(f"{path}: larger than {MAX_FILE_BYTES} bytes")
    try:
        text = path.read_text(encoding="utf-8").strip()
    except UnicodeDecodeError as exc:
        raise ValueError(f"{path}: not UTF-8: {exc}") from exc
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


def event_files(directory: Path, corpus: Path, recursive: bool):
    """Event files under `directory`. A file whose real location leaves the
    corpus (a symlink) is refused: fixtures and baselines are corpus data."""
    find = directory.rglob if recursive else directory.glob
    files = sorted(find("*.json")) + sorted(find("*.jsonl"))
    for path in files:
        if not inside(path, corpus):
            raise ValueError(f"{path}: resolves outside the corpus (symlink)")
    return files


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
    queries = backend.convert(collection)
    if not queries:
        raise ValueError("rule converted to zero queries")
    return queries


def qident(name):
    """Quote one SQLite identifier. Event field names come from untrusted
    JSON (fixtures, baselines, live events), so an embedded double quote
    must be escaped by doubling — never interpolated raw into DDL."""
    return '"' + str(name).replace('"', '""') + '"'


def _selection_items(rule_data):
    """Every (field-with-modifiers, value) pair the rule's selections test."""
    detection = rule_data.get("detection")
    if not isinstance(detection, dict):
        return
    for name, body in detection.items():
        if name in ("condition", "timeframe"):
            continue
        for item in body if isinstance(body, list) else [body]:
            if isinstance(item, dict):
                yield from item.items()


def rule_fields(rule_data):
    """Field names the rule references (modifiers stripped). They become
    columns even when no event carries them: SQLite fails a query on an absent
    column, so a rule that names a field no fixture or event has would be an
    "error" verdict instead of the plain non-match it is."""
    fields = set()
    for key, value in _selection_items(rule_data):
        name, *modifiers = str(key).split("|")
        if name:
            fields.add(name)
        if "fieldref" in modifiers and isinstance(value, str):
            fields.add(value)
    return fields


def rule_regexes(rule_data):
    """Every pattern a `|re` selection carries."""
    for key, value in _selection_items(rule_data):
        if "re" in str(key).split("|")[1:]:
            for pattern in value if isinstance(value, list) else [value]:
                if isinstance(pattern, str):
                    yield pattern


# Nested unbounded quantifier, e.g. (a+)+ or (\w+\s?)*: the shape behind
# catastrophic backtracking. Python's `re` cannot be interrupted, so a rule
# carrying one is refused up front. A heuristic guard, not a proof of safety.
# Catastrophic-backtracking shapes are refused by walking the parsed regex
# (re._parser): a multi-repeat whose body itself multi-repeats or branches
# ((a|aa)+, ((a+))+, (a+){50}, ([^)]+)+), and four or more multi-repeats in
# one sequence (the polynomial \d+\d+... and .*.*... shapes). Parsing first
# means a `)` inside a character class cannot hide the nesting.
def _wrapped_subpattern(arg: Any) -> Any:
    return arg[-1] if isinstance(arg, tuple) else arg


def _subpattern_has_repeat_or_branch(seq: Any) -> bool:
    for op, arg in seq:
        if op == _re_parser.BRANCH:
            return True
        if op == _re_parser.IN and sum(1 for member_op, _ in arg if member_op == _re_parser.CATEGORY) >= 2:
            # The parser folds (\w|\d) into one charset of two categories;
            # repeated, the alternatives can match the same character, which
            # is the branch shape above in executed form. Ranges do not
            # overlap by construction, so [a-z0-9]+ stays allowed.
            return True
        if op in (_re_parser.MAX_REPEAT, _re_parser.MIN_REPEAT) and arg[1] > 1:
            return True
        if op in (_re_parser.SUBPATTERN, _re_parser.ATOMIC_GROUP) and _subpattern_has_repeat_or_branch(
            _wrapped_subpattern(arg)
        ):
            return True
    return False


def _sequence_is_catastrophic(seq: Any) -> bool:
    # Four or more multi-repeats in one unbroken run are polynomial shapes
    # (\d+\d+\d+\d+, .*.*.*.*): adjacent repeats partition the same input
    # many ways. A literal between repeats bounds each one, so ordinary
    # patterns like [^ ]+ from [^ ]+ port are not flagged.
    run = 0
    for op, arg in seq:
        if op in (_re_parser.MAX_REPEAT, _re_parser.MIN_REPEAT):
            if arg[1] > 1 and _subpattern_has_repeat_or_branch(arg[2]):
                return True
            if arg[1] > 1:
                run += 1
                if run >= 4:
                    return True
            if _sequence_is_catastrophic(arg[2]):
                return True
        elif op == _re_parser.POSSESSIVE_REPEAT:
            if _sequence_is_catastrophic(arg[2]):
                return True
        elif op in (_re_parser.LITERAL, _re_parser.AT):
            run = 0
        elif op == _re_parser.BRANCH:
            run = 0
            for alternative in arg[1]:
                if _sequence_is_catastrophic(alternative):
                    return True
        elif op in (_re_parser.SUBPATTERN, _re_parser.ATOMIC_GROUP) and _sequence_is_catastrophic(
            _wrapped_subpattern(arg)
        ):
            return True
    return False


def _pattern_is_catastrophic(pattern: str) -> bool:
    try:
        parsed = _re_parser.parse(pattern)
    except re.error:
        return True
    return _sequence_is_catastrophic(parsed)


@functools.lru_cache(maxsize=1024)
def regex_problem(pattern):
    """Why `pattern` must not run in the matcher, or None."""
    try:
        re.compile(pattern)
    except re.error as exc:
        return f"invalid regular expression {pattern!r}: {exc}"
    if _pattern_is_catastrophic(pattern):
        return f"regular expression {pattern!r} nests an unbounded quantifier (ReDoS risk)"
    return None


def _regexp(pattern, value):
    # SQLite's REGEXP operator has no built-in implementation (the pySigma
    # sqlite backend renders |re with it): pattern first, per its convention.
    if value is None:
        return 0
    problem = regex_problem(pattern)
    if problem:
        raise ValueError(problem)
    return 1 if re.search(pattern, str(value)) else 0


def _cell(value):
    """An event value as a SQLite cell. Absent/null is NULL (so `|exists` and
    `field: null` mean what Sigma says), booleans use the spelling the sqlite
    backend compares against ('true'), and containers are canonical JSON."""
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, dict)):
        return json.dumps(value, sort_keys=True, separators=(",", ":"))
    return str(value)


def _columns(events, extra):
    """Map every lowercased field name to its column. SQLite identifiers are
    case-insensitive, so `Image` and `image` are one column; one event that
    carries both would have a value silently dropped, so it is refused."""
    canon: dict[str, str] = {}
    for name in sorted(extra) + sorted({str(k) for e in events if isinstance(e, dict) for k in e}):
        canon.setdefault(name.lower(), name)
    if INDEX_COLUMN in canon:
        raise ValueError(f"field name {INDEX_COLUMN!r} is reserved")
    for name in canon.values():
        if "\x00" in name:
            raise ValueError(f"field name {name!r} contains a NUL byte")
        try:
            name.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError(f"field name {name!r} is not valid UTF-8 text") from exc
    if len(canon) > MAX_COLUMNS:
        raise ValueError(f"events carry {len(canon)} distinct fields (limit {MAX_COLUMNS})")
    for number, event in enumerate(events):
        if isinstance(event, dict):
            lowered = [str(k).lower() for k in event]
            if len(set(lowered)) != len(lowered):
                raise ValueError(
                    f"event {number} has field names that differ only by case; "
                    "SQLite columns are case-insensitive, so it cannot be evaluated unambiguously"
                )
    return canon


def matched_indices(rule_data, events):
    """Indices of `events` the rule matches, via the SQLite backend."""
    queries = rule_queries(rule_data)
    if not events:
        return set()
    canon = _columns(events, rule_fields(rule_data) | {"message"})
    names = sorted(canon.values())
    con = sqlite3.connect(":memory:")
    con.create_function("REGEXP", 2, _regexp)
    try:
        # NUMERIC affinity (not TEXT): a TEXT column compared with a bare
        # numeric literal converts the literal to text, so gt/lt compare
        # lexicographically ('100000' > '5000' is false). NUMERIC affinity
        # converts well-formed numeric strings on insert and applies
        # numeric affinity to the other operand of a comparison, so
        # numeric modifiers compare numerically for int and string values.
        coldefs = ", ".join(f"{qident(c)} NUMERIC" for c in names)
        con.execute(f"CREATE TABLE logs ({qident(INDEX_COLUMN)} INTEGER, {coldefs})")
        collist = ", ".join(qident(c) for c in [INDEX_COLUMN, *names])
        marks = ", ".join("?" for _ in range(len(names) + 1))
        for index, event in enumerate(events):
            row = {}
            if isinstance(event, dict):  # a non-object event contributes no fields
                row = {canon[str(k).lower()]: _cell(v) for k, v in event.items()}
            # collist/marks are qident-quoted identifiers and "?" placeholders only.
            con.execute(
                f"INSERT INTO logs ({collist}) VALUES ({marks})",  # noqa: S608
                [index, *(row.get(name) for name in names)],
            )
        matched = set()
        for query in queries:
            select = query.replace("SELECT *", f"SELECT {qident(INDEX_COLUMN)}, *", 1)
            for row in con.execute(select):
                matched.add(row[0])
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
        for path in event_files(directory, corpus, recursive=False):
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
                text = _read_text_limited(path, corpus)
            except (ValueError, OSError) as exc:
                problems.append(f"{path}: intel drop unreadable: {exc}")
                continue
            try:
                drop = json.loads(text)
            except json.JSONDecodeError as exc:
                problems.append(f"{path}: intel JSON parse failed: {exc}")
                continue
            if not isinstance(drop, dict):
                problems.append(f"{path}: intel drop must be a JSON object")
                continue
            for key in ("source", "summary", "techniques"):
                if key not in drop:
                    problems.append(f"{path}: intel drop missing required key '{key}'")
    bindings_path = corpus / "deploy" / "bindings.json"
    if bindings_path.is_file():
        try:
            bindings_text = _read_text_limited(bindings_path, corpus)
        except (ValueError, OSError) as exc:
            problems.append(str(exc))
            bindings = None
        else:
            try:
                bindings = json.loads(bindings_text)
            except json.JSONDecodeError as exc:
                problems.append(f"bindings.json: parse failed: {exc}")
                bindings = None
        if bindings is not None:
            if not isinstance(bindings, dict):
                problems.append("bindings.json: top level must be an object")
            elif not isinstance(bindings.get("bindings"), list):
                problems.append("bindings.json: 'bindings' must be an array")
            elif not bindings.get("bindings"):
                problems.append("bindings.json: 'bindings' must be a non-empty array")
            else:
                rules_by_id = {
                    str(r["data"].get("id")): r["data"]
                    for r in rules
                    if r["data"] and r["data"].get("id")
                }
                rule_ids = set(rules_by_id)
                bound_ids = set()
                for entry in bindings.get("bindings") or []:
                    if not isinstance(entry, dict):
                        problems.append(f"bindings.json: entry is not an object: {entry!r}")
                        continue
                    for key in ("id", "target", "mode"):
                        if key not in entry:
                            problems.append(f"bindings.json: entry missing '{key}': {entry}")
                    if entry.get("mode") not in ("shadow", "live"):
                        problems.append(f"bindings.json: mode must be shadow|live: {entry}")
                    rid = entry.get("id")
                    if isinstance(rid, str):
                        if rid in bound_ids:
                            problems.append(f"bindings.json: rule {rid} is bound twice")
                        bound_ids.add(rid)
                        if rules_by_id.get(rid, {}).get("status") == "deprecated":
                            problems.append(f"bindings.json: binds deprecated rule {rid}")
                        if rid not in rule_ids:
                            unparsed = sum(1 for r in rules if r["error"])
                            problems.append(
                                f"bindings.json: binds rule {rid}, which no file under rules/ carries"
                                + (
                                    f" (or one of the {unparsed} rule file(s) that failed to parse)"
                                    if unparsed
                                    else ""
                                )
                            )
                    else:
                        problems.append(f"bindings.json: 'id' must be a string: {entry!r}")
    result = {"stage": "lint", "problems": problems, "rules": len(rules)}
    emit(report, result)
    fail_lines(problems)
    return 1 if problems else 0


def cmd_conventions(corpus: Path, report):
    problems = []
    seen_ids: dict[str, str] = {}
    stems: dict[str, str] = {}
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
            if str(rid) in seen_ids:
                problems.append(f"{path}: duplicate id {rid} (also in {seen_ids[str(rid)]})")
            seen_ids[str(rid)] = str(path)
        for key in ("title", "description", "author", "date", "logsource", "detection", "falsepositives"):
            if key not in data:
                problems.append(f"{path}: missing required field '{key}'")
        if not (isinstance(data.get("status"), str) and data["status"] in STATUSES):
            problems.append(f"{path}: status must be one of {sorted(STATUSES)}")
        if not (isinstance(data.get("level"), str) and data["level"] in LEVELS):
            problems.append(f"{path}: level must be one of {sorted(LEVELS)}")
        tags = data.get("tags")
        if not isinstance(tags, list):
            problems.append(f"{path}: tags must be a list")
            tags = []
        if not any(isinstance(t, str) and TECHNIQUE_TAG.match(t) for t in tags):
            problems.append(
                f"{path}: no ATT&CK technique tag such as attack.t1059.004 "
                "(a tactic-only tag does not satisfy the mandatory mapping)"
            )
        product = logsource_product(data)
        if product and not PRODUCT.match(product):
            problems.append(f"{path}: logsource.product {product!r} must match {PRODUCT.pattern}")
        # Fixtures are keyed by the file stem, so two rules sharing one would
        # share (and overwrite) each other's fixtures and report entries.
        if rule["stem"] in stems:
            problems.append(
                f"{path}: rule file stem {rule['stem']!r} also used by {stems[rule['stem']]}; "
                "fixtures are keyed by stem"
            )
        stems.setdefault(rule["stem"], str(path))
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
        if rule["data"] is None:
            failures.append(f"{rule['path']}: unparseable rule (see lint stage)")
            continue
        if rule["data"].get("status") == "deprecated":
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
    if not PRODUCT.match(product):
        # The product names a directory: a separator or `..` would walk out
        # of baselines/ and sweep arbitrary files on the runner.
        raise ValueError(f"invalid logsource.product {product!r} (expected {PRODUCT.pattern})")
    events = []
    base = corpus / "baselines" / product
    if base.is_dir():
        for path in event_files(base, corpus, recursive=True):
            events.extend(load_events_file(path))
    # The detections repo keeps one file per product (baselines/linux.json);
    # the directory form is for larger corpora. Both are the same baseline.
    for suffix in (".json", ".jsonl"):
        single = corpus / "baselines" / f"{product}{suffix}"
        if single.is_file():
            if not inside(single, corpus):
                raise ValueError(f"{single}: resolves outside the corpus (symlink)")
            events.extend(load_events_file(single))
    return events


def cmd_sweep(corpus: Path, report):
    failures, notes, cache = [], {}, {}
    for rule in load_rules(corpus):
        if rule["data"] is None:
            failures.append(f"{rule['path']}: unparseable rule (see lint stage)")
            continue
        if rule["data"].get("status") == "deprecated":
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
            if rule["data"].get("status") == "stable":
                failures.append(
                    f"{rule['path']}: stable rule has no baseline corpus for product '{product}'"
                )
            else:
                notes[rule["stem"]] = f"no baseline corpus for logsource product '{product}'"
            continue
        try:
            hits = match_count(rule["data"], events)
        except Exception as exc:
            failures.append(f"{rule['path']}: sweep error: {_describe(exc)}")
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
            parsed = json.loads(_read_text_limited(bindings_path, corpus))
        except (ValueError, OSError):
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
        if rule["data"] is None:
            failures.append(f"{rule['path']}: unparseable rule (see lint stage)")
            continue
        if rule["data"].get("status") == "deprecated":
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
                failures.append(f"{rule['path']}: sqlite conversion failed: {_describe(exc)}")
        for pattern in rule_regexes(rule["data"]):
            problem = regex_problem(pattern)
            if problem:
                failures.append(f"{rule['path']}: {problem}")
    result = {"stage": "compile", "failures": failures, "backends": backends}
    emit(report, result)
    fail_lines(failures)
    return 1 if failures else 0


def pack_techniques(corpus: Path, errors: list[str] | None = None) -> set[str]:
    """Technique ids tagged by the JSON query packs under packs/ (the schema
    directory is not a pack). Packs are proven by the packs' own runner, so
    this harness scores them 2 at most: they exist, they are not replayed here."""
    found: set[str] = set()
    packs = corpus / "packs"
    if not packs.is_dir():
        return found
    for path in sorted(packs.rglob("*.json")):
        if "schema" in path.relative_to(packs).parts or not inside(path, corpus):
            continue
        try:
            data = json.loads(_read_text_limited(path, corpus))
        except (ValueError, OSError) as exc:
            if errors is not None:
                errors.append(f"{path}: pack JSON unreadable: {exc}")
            continue
        tags = data.get("tags") if isinstance(data, dict) else None
        for tag in tags if isinstance(tags, list) else []:
            match = TECHNIQUE_TAG.match(str(tag))
            if match:
                found.add(match.group(1).upper())
    return found


def cmd_coverage(corpus: Path, report, write: bool):
    techniques: dict[str, int] = {}
    errors = []
    for rule in load_rules(corpus):
        if rule["data"] is None:
            errors.append(f"{rule['path']}: unparseable rule (see lint stage)")
            continue
        if rule["data"].get("status") == "deprecated":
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
            errors.append(str(exc))
            events = []
        if events:
            try:
                base_clean = match_count(rule["data"], events) == 0
            except Exception as exc:
                errors.append(f"{rule['path']}: sweep error: {_describe(exc)}")
                base_clean = False
        if status in ("fail", "error"):
            quality = 1  # the rule exists but its own fixtures do not hold
        elif status == "pass" and base_clean:
            quality = 3
        else:
            quality = 2
        tags = rule["data"].get("tags")
        for tag in tags if isinstance(tags, list) else []:
            match = TECHNIQUE_TAG.match(str(tag))
            if match:
                tid = match.group(1).upper()
                techniques[tid] = max(techniques.get(tid, 0), quality)
    for tid in pack_techniques(corpus, errors):
        techniques.setdefault(tid, 2)
    layer = {
        "name": "swcstudiospace detections — ATT&CK coverage",
        "versions": {"attack": "17", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Generated by the org detection pipeline (DESIGN.md 12.3 stage 6). "
        "Score is the three-level quality scale: 1 = rule exists but its fixtures "
        "fail, 2 = rule exists untested, 3 = rule tested (fixtures pass, baseline "
        "clean). No raw-percentage "
        "coverage claims — see DESIGN.md 12.11 point 4.",
        "techniques": [
            {
                "techniqueID": tid,
                "score": score,
                "color": {3: "#10b981", 2: "#f59e0b"}.get(score, "#ef4444"),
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
    result = {"stage": "coverage", "techniques": techniques, "layer": layer, "errors": errors}
    emit(report, result)
    fail_lines(errors)
    print(json.dumps({"techniques_covered": len(techniques), "quality": techniques}, indent=2))
    return 1 if errors else 0


def pack_hash(pack: Path):
    digest = hashlib.sha256()
    found: dict[str, Path] = {}
    candidates = (
        sorted((pack / "rules").rglob("*.yml"))
        + sorted((pack / "rules").rglob("*.yaml"))
        + sorted((pack / "packs").rglob("*.json"))
        + sorted((pack / "deploy").rglob("*.json"))
    )
    for path in candidates:
        if not path.is_file():
            continue
        rel = path.relative_to(pack)
        if rel.parts[0] == "packs" and "schema" in rel.parts:
            continue
        if not inside(path, pack):
            raise ValueError(f"{path}: resolves outside the pack (symlink)")
        if path.stat().st_size > MAX_FILE_BYTES:
            raise ValueError(f"{path}: larger than {MAX_FILE_BYTES} bytes")
        found[rel.as_posix()] = path
    for name in sorted(found):
        path = found[name]
        for part in (name.encode("utf-8", "surrogateescape"), path.read_bytes()):
            digest.update(len(part).to_bytes(8, "big"))
            digest.update(part)
    return digest.hexdigest()


def verdict_key(rule_id, event):
    """Identity of a verdict: the rule plus the canonical bytes of the event
    it fired on. The inbox is re-read on every run, so without an identity
    the same event is re-verdicted forever; with it, an event yields one
    verdict per rule for as long as it sits in the inbox. Two genuinely
    distinct occurrences must therefore differ in content: producers stamp
    `timestamp` and a unique `event_id` (docs/dac/event-schema.md)."""
    blob = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(f"{rule_id}\n{blob}".encode("utf-8", "surrogatepass")).hexdigest()


def seen_verdict_keys(verdicts_path: Path) -> tuple[set[str], int]:
    """Keys of verdicts already on disk. Lines written before `verdict_key`
    existed are keyed from their own rule_id and event, so the first run after
    an upgrade does not re-verdict the whole backlog. Unreadable lines cannot
    contribute a key; they are counted so the evaluator can say so."""
    seen: set[str] = set()
    unreadable = 0
    if not verdicts_path.is_file():
        return seen, unreadable
    for line in verdicts_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
            key = record.get("verdict_key")
            if not isinstance(key, str) or not key:
                key = verdict_key(record["rule_id"], record["event"])
        except (json.JSONDecodeError, AttributeError, KeyError, TypeError):
            unreadable += 1
            continue
        seen.add(key)
    return seen, unreadable


_LINE_SPLIT = re.compile(rb"\r\n|\xe2\x80[\xa8\xa9]|\xc2\x85|[\n\r\x0b\x0c\x1c\x1d\x1e]")


def _event_lines(path: Path):
    """(line number, bytes) of each non-blank splitlines() segment. Splits
    on every str.splitlines() boundary (LF, CRLF, CR, VT, FF, FS/GS/RS,
    NEL U+0085 and LS/PS U+2028/U+2029 as their UTF-8 bytes); every
    separator is ASCII or an exact UTF-8 encoding, so none can occur
    inside a multibyte character. The size cap applies per segment, not
    per LF chunk: an oversized segment is drained without buffering and
    yielded as None once, with line numbers counting each segment."""
    lineno = 0
    seg = bytearray()
    oversized = False
    has_content = False
    pending = b""
    ready: list[tuple[int, bytes | None]] = []

    def add(frag: bytes) -> None:
        nonlocal oversized, has_content
        if not frag:
            return
        has_content = True
        if oversized:
            return
        if len(seg) + len(frag) > MAX_FILE_BYTES:
            oversized = True
            seg.clear()
            return
        seg.extend(frag)

    def finish() -> None:
        nonlocal lineno, oversized, has_content
        lineno += 1
        if oversized:
            ready.append((lineno, None))
        elif seg.strip():
            # bytes.strip() is ASCII-only; str.strip() also removes
            # Unicode whitespace (NBSP, EM SPACE), matching the old
            # splitlines()/strip() blank-line suppression.
            try:
                text = bytes(seg).decode("utf-8")
            except UnicodeDecodeError:
                ready.append((lineno, bytes(seg)))
            else:
                if text.strip():
                    ready.append((lineno, bytes(seg)))
        seg.clear()
        oversized = False
        has_content = False

    with path.open("rb") as handle:
        while True:
            block = handle.read(65536)
            if not block:
                break
            data = pending + block
            pending = b""
            if data.endswith(b"\r"):
                # A trailing CR may be half of a CRLF split across
                # blocks; hold it so CRLF is one separator, not two.
                pending = b"\r"
                data = data[:-1]
            ready = []
            pos = 0
            for match in _LINE_SPLIT.finditer(data):
                add(data[pos:match.start()])
                finish()
                pos = match.end()
            tail = data[pos:]
            # Hold a trailing partial separator (or CR that may become
            # CRLF) so a separator split across blocks is one boundary.
            for suffix in (b"\xe2\x80", b"\xc2", b"\xe2"):
                if tail.endswith(suffix):
                    # F-47: suffix precedes a held CR in stream order,
                    # so prepend it instead of overwriting the CR.
                    pending = suffix + pending
                    tail = tail[:-len(suffix)]
                    break
            add(tail)
            yield from ready
    ready = []
    if pending.endswith(b"\r"):
        # F-47: pending is b"\r" or suffix+CR; the suffix is segment
        # content and the CR terminates it.
        if pending[:-1]:
            add(pending[:-1])
        finish()
    else:
        if pending:
            add(pending)
        if has_content:
            finish()
    yield from ready


def _parse_event(line: bytes | None) -> Any:
    """One events line as an event; ValueError or TypeError say why it cannot be evaluated."""
    if line is None:
        raise ValueError(f"line is larger than {MAX_FILE_BYTES} bytes")
    try:
        text = line.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"not UTF-8: {exc}") from exc
    # F-12: a deeply nested event raises RecursionError from json.loads
    # (and can from _columns); that is an invalid event, never a crash.
    try:
        parsed = json.loads(text)
        _columns([parsed], set())
        if isinstance(parsed, dict):
            for value in parsed.values():
                if isinstance(value, str):
                    value.encode("utf-8")
    except RecursionError as exc:
        raise ValueError(f"excessively nested event: {exc}") from exc
    return parsed


def _event_batches(events_path: Path, tally: dict[str, int]):
    """Evaluable events in bounded batches; counts lines and names bad ones in
    `tally`. Always yields at least one batch, so every bound rule is converted
    even when there is nothing to match."""
    batch: list[Any] = []
    size = 0
    yielded = False
    for lineno, line in _event_lines(events_path):
        tally["events"] += 1
        try:
            event = _parse_event(line)
        except json.JSONDecodeError as exc:
            # One malformed event line is a data error with the line
            # named — the evaluator must not die with a traceback
            # mid-stream (review finding, PR #16).
            print(f"::error::{events_path}:{lineno}: malformed JSON: {exc}")
            tally["errors"] += 1
            continue
        except (ValueError, TypeError, RecursionError) as exc:
            print(f"::error::{events_path}:{lineno}: invalid event: {exc}")
            tally["errors"] += 1
            continue
        # Bound the batch BEFORE appending: a near-cap line must not ride
        # along on a partial batch and exceed MAX_FILE_BYTES (F-3). A
        # single line is at most the cap (oversized lines yielded None and
        # raised above), so it always fits an empty batch.
        line_len = len(line or b"")
        if batch and (len(batch) >= EVALUATE_BATCH_EVENTS or size + line_len > MAX_FILE_BYTES):
            yield batch
            batch, size, yielded = [], 0, True
        batch.append(event)
        size += line_len
        if len(batch) >= EVALUATE_BATCH_EVENTS or size >= MAX_FILE_BYTES:
            yield batch
            batch, size, yielded = [], 0, True
    if batch or not yielded:
        yield batch


def _ends_mid_line(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            handle.seek(-1, io.SEEK_END)
            return handle.read(1) != b"\n"
    except OSError:  # absent or empty
        return False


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
        bindings = json.loads(_read_text_limited(bindings_path, pack))
    except json.JSONDecodeError as exc:
        print(f"::error::{bindings_path}: malformed JSON: {exc}")
        return 2
    except (ValueError, OSError) as exc:
        print(f"::error::{exc}")
        return 2
    if not isinstance(bindings, dict):
        print(f"::error::{bindings_path}: top level must be an object")
        return 2
    entries = bindings.get("bindings")
    if not isinstance(entries, list):
        print(f"::error::{bindings_path}: 'bindings' must be an array")
        return 2
    if not entries:
        print(f"::error::{bindings_path}: 'bindings' must be a non-empty array")
        return 2
    for entry in entries:
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("id"), str)
            or entry.get("mode") not in ("shadow", "live")
        ):
            # A bindings entry without a string id is a malformed manifest
            # (the lint stage checks this too) - a named data error, not a
            # KeyError/TypeError traceback (review findings, PR #16).
            print(f"::error::{bindings_path}: bindings entry missing a string 'id': {entry}")
            return 2
    bound = {entry["id"]: entry for entry in entries}
    loaded = load_rules(pack)
    rules = [r for r in loaded if r["data"] and str(r["data"].get("id")) in bound]
    rule_ids = [str(r["data"].get("id")) for r in rules]
    if len(rule_ids) != len(set(rule_ids)) or len(entries) != len(bound):
        print(f"::error::{bindings_path}: duplicate rule id in pack or bindings")
        return 2
    errors = 0
    missing_ids = sorted(set(bound) - {str(r["data"].get("id")) for r in rules})
    deprecated = [r for r in rules if r["data"].get("status") == "deprecated"]
    if deprecated:
        rules = [r for r in rules if r["data"].get("status") != "deprecated"]
        for rule in deprecated:
            print(f"::error::{rule['path']}: bound rule {rule['data'].get('id')} is deprecated")
            errors += 1
    unloadable = [r for r in loaded if r["error"]] if missing_ids else []
    for rule in unloadable:
        # A bound rule that cannot load is indistinguishable from an absent
        # one by id: name the files that failed so the cause is visible.
        print(f"::error::{rule['path']}: cannot load rule: {rule['error']}")
    for missing in missing_ids:
        # A binding with no rule behind it is a detection that is not running.
        hint = " (or it is in an unloadable rule file above)" if unloadable else ""
        print(f"::error::{bindings_path}: binds rule {missing}, which the pack does not contain{hint}")
        errors += 1
    tally = {"events": 0, "errors": 0}
    written = deduped = 0
    seen, unreadable = seen_verdict_keys(verdicts_path)
    if unreadable:
        print(f"::warning::{verdicts_path}: {unreadable} unreadable line(s) cannot be used for dedup")
    failed_rules: set[str] = set()
    failed_batches = 0
    torn = _ends_mid_line(verdicts_path)
    # Stage this run's verdicts beside the real file and commit them
    # after the run completes (F-11): a crash mid-run leaves no partial
    # verdicts on disk, and any bad event line discards the staged
    # verdicts below (F-5: fail-closed, exit 2), so a corrected rerun
    # re-verdicts every event.
    stage = tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=verdicts_path.parent, delete=False)
    stage_path = Path(stage.name)
    try:
        with stage as out:
            for events in _event_batches(events_path, tally):
                for rule in rules:
                    rule_id = str(rule["data"]["id"])
                    entry = bound[rule_id]
                    try:
                        hits = matched_indices(rule["data"], events)
                    except Exception as exc:
                        # Fail closed: a rule that cannot evaluate must not read as
                        # "no detections". The other rules (and later batches) still
                        # run and write their verdicts; the exit code carries the failure.
                        failed_batches += 1  # errors= counts failed batches; the ::error:: line prints once per rule
                        if rule_id not in failed_rules:
                            failed_rules.add(rule_id)
                            print(f"::error::{rule['path']}: cannot evaluate: {type(exc).__name__}: {exc}")
                        continue
                    for index in sorted(hits):
                        event = events[index]
                        key = verdict_key(rule_id, event)
                        if key in seen:
                            deduped += 1
                            continue
                        seen.add(key)
                        out.write(
                            json.dumps(
                                {
                                    "verdict_key": key,
                                    "rule_id": rule_id,
                                    "rule": rule["data"].get("title"),
                                    "target": entry.get("target"),
                                    "mode": entry.get("mode"),
                                    "event": event,
                                }
                            )
                            + "\n"
                        )
                        written += 1
            out.flush()
            os.fsync(out.fileno())
    except BaseException:
        stage_path.unlink(missing_ok=True)  # F-12: a crash must not leak the stage file
        raise
    # F-5: any bad event line discards this run's staged verdicts
    # fail-closed (exit 2, verdicts_written=0, real file untouched);
    # a corrected rerun re-verdicts every event. F-10: with nothing
    # staged and no bad line, do not touch the verdicts file at all.
    errors += tally["errors"] + failed_batches
    if tally["errors"]:
        written = deduped = 0
        stage_path.unlink(missing_ok=True)
    elif written:
        # F-23: commit atomically -- build the merged file beside the
        # target, fsync it, then rename over the target, so a crash
        # during the copy leaves the original verdicts file intact.
        target = verdicts_path.resolve() if verdicts_path.is_symlink() else verdicts_path
        merged_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile("wb", dir=target.parent, delete=False) as merged:
                merged_path = Path(merged.name)
                if verdicts_path.is_file():
                    with verdicts_path.open("rb") as existing, stage_path.open("rb") as staged:
                        shutil.copyfileobj(existing, merged)
                        if torn:
                            # A killed run left a partial verdict: close
                            # that line so the next one is not glued to it.
                            merged.write(b"\n")
                        shutil.copyfileobj(staged, merged)
                else:
                    with stage_path.open("rb") as staged:
                        shutil.copyfileobj(staged, merged)
                merged.flush()
                os.fsync(merged.fileno())
            try:
                mode = (verdicts_path.stat().st_mode & 0o7777) if verdicts_path.exists() else 0o644
                os.chmod(merged_path, mode)
            except OSError:
                pass
            os.replace(merged_path, target)
            merged_path = None
            with contextlib.suppress(OSError):
                dir_fd = os.open(target.parent, os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
        except BaseException:
            if merged_path is not None:
                merged_path.unlink(missing_ok=True)
            stage_path.unlink(missing_ok=True)
            raise
        stage_path.unlink(missing_ok=True)
    else:
        stage_path.unlink(missing_ok=True)
    print(f"pack_hash={pack_hash(pack)} rules_bound={len(rules)} events={tally['events']}")
    print(f"verdicts_written={written} errors={errors}")
    print(f"verdicts_deduped={deduped}")
    return 2 if tally["errors"] else (1 if errors else 0)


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
    try:
        return dispatch(args)
    except Exception as exc:  # a crash is not a verdict: exit 2, never the 1 of "fail"
        print(f"::error::{args.cmd}: internal error: {type(exc).__name__}: {exc}")
        traceback.print_exc()
        report = getattr(args, "report", None)
        if report:
            with contextlib.suppress(OSError):
                emit(report, {"stage": args.cmd, "error": f"{type(exc).__name__}: {exc}"})
        return 2


def dispatch(args):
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
