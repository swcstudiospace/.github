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
import functools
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
# A technique-level tag (attack.t1059 / attack.t1059.004). A tactic-only tag
# (attack.execution) does not satisfy the mandatory ATT&CK mapping.
TECHNIQUE_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$")
# logsource.product becomes a directory name under baselines/: no separators,
# no leading dot, so it can never leave that directory.
PRODUCT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_COLUMNS = 1000
# Reserved column that carries the event's position in the batch. Matching by
# position (not SQLite's rowid) means an event field can never shadow it.
INDEX_COLUMN = "__event_index__"


def fail_lines(lines):
    for line in lines:
        print(f"::error::{line}")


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
        try:
            seen.add(key)
        except TypeError:
            pass
    return yaml.SafeLoader.construct_mapping(loader, node, deep)


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping
)


def inside(path: Path, root: Path):
    """True when `path` really lives under `root` (symlinks resolved)."""
    return path.resolve().is_relative_to(root.resolve())


def load_rules(corpus: Path):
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
            data = yaml.load(path.read_text(encoding="utf-8"), Loader=_UniqueKeyLoader)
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
            return [json.loads(line) for line in text.split("\n") if line.strip()]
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
    return backend.convert(collection)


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
_NESTED_QUANTIFIER = re.compile(
    r"\((?:[^()\\]|\\.)*(?:[+*]|\{\d+,\d*\})(?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d+,\d*\})"
)


@functools.lru_cache(maxsize=1024)
def regex_problem(pattern):
    """Why `pattern` must not run in the matcher, or None."""
    try:
        re.compile(pattern)
    except re.error as exc:
        return f"invalid regular expression {pattern!r}: {exc}"
    if _NESTED_QUANTIFIER.search(pattern):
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
    canon = {}
    for name in sorted(extra) + sorted({str(k) for e in events if isinstance(e, dict) for k in e}):
        canon.setdefault(name.lower(), name)
    if INDEX_COLUMN in canon:
        raise ValueError(f"field name {INDEX_COLUMN!r} is reserved")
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
        coldefs = ", ".join(f"{qident(c)} TEXT" for c in names)
        con.execute(f"CREATE TABLE logs ({qident(INDEX_COLUMN)} INTEGER, {coldefs})")
        collist = ", ".join(qident(c) for c in [INDEX_COLUMN, *names])
        marks = ", ".join("?" for _ in range(len(names) + 1))
        for index, event in enumerate(events):
            row = {}
            if isinstance(event, dict):  # a non-object event contributes no fields
                row = {canon[str(k).lower()]: _cell(v) for k, v in event.items()}
            con.execute(
                f"INSERT INTO logs ({collist}) VALUES ({marks})",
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
                drop = json.loads(path.read_text())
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
                rule_ids = {
                    str(r["data"].get("id")) for r in rules if r["data"] and r["data"].get("id")
                }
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
    result = {"stage": "lint", "problems": problems, "rules": len(rules)}
    emit(report, result)
    fail_lines(problems)
    return 1 if problems else 0


def cmd_conventions(corpus: Path, report):
    problems = []
    seen_ids = {}
    stems = {}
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
        for pattern in rule_regexes(rule["data"]):
            problem = regex_problem(pattern)
            if problem:
                failures.append(f"{rule['path']}: {problem}")
    result = {"stage": "compile", "failures": failures, "backends": backends}
    emit(report, result)
    fail_lines(failures)
    return 1 if failures else 0


def pack_techniques(corpus: Path):
    """Technique ids tagged by the JSON query packs under packs/ (the schema
    directory is not a pack). Packs are proven by the packs' own runner, so
    this harness scores them 2 at most: they exist, they are not replayed here."""
    found = set()
    packs = corpus / "packs"
    if not packs.is_dir():
        return found
    for path in sorted(packs.rglob("*.json")):
        if "schema" in path.relative_to(packs).parts or not inside(path, corpus):
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError, OSError):
            continue
        tags = data.get("tags") if isinstance(data, dict) else None
        for tag in tags if isinstance(tags, list) else []:
            match = TECHNIQUE_TAG.match(str(tag))
            if match:
                found.add(match.group(1).upper())
    return found


def cmd_coverage(corpus: Path, report, write: bool):
    techniques = {}
    errors = []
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
            errors.append(str(exc))
            events = []
        if events:
            try:
                base_clean = match_count(rule["data"], events) == 0
            except Exception:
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
    for tid in pack_techniques(corpus):
        techniques[tid] = max(techniques.get(tid, 0), 2)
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
    files = sorted((pack / "rules").rglob("*.yml")) + sorted((pack / "rules").rglob("*.yaml"))
    bindings = pack / "deploy" / "bindings.json"
    if bindings.is_file():
        files.append(bindings)
    for path in files:
        digest.update(str(path.relative_to(pack)).encode())
        digest.update(path.read_bytes())
    return digest.hexdigest()


def rule_hash(rule_data, binding_entry):
    """Hash of the rule content plus its binding: editing either changes it,
    so events verdicted by an older rule version are re-evaluated."""
    blob = json.dumps(
        {"rule": rule_data, "binding": binding_entry},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str,
    )
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def verdict_key(rule_id, event, rule_hash_value=None):
    """Identity of a verdict: the rule, its content hash, and the canonical
    bytes of the event it fired on. The inbox is re-read on every run, so
    without an identity the same event is re-verdicted forever; with it, an
    event yields one verdict per rule version for as long as it sits in the
    inbox. Editing a rule changes its hash, so its inbox backlog is
    re-evaluated instead of staying deduped under the old version. Two
    genuinely distinct occurrences must therefore differ in content:
    producers stamp `timestamp` and a unique `event_id`
    (docs/dac/event-schema.md). Without a rule hash (direct callers and
    pre-hash verdict lines) the key is the legacy rule+event hash."""
    blob = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    if rule_hash_value is None:
        return hashlib.sha256(f"{rule_id}\n{blob}".encode("utf-8")).hexdigest()
    return hashlib.sha256(f"{rule_id}\n{rule_hash_value}\n{blob}".encode("utf-8")).hexdigest()


def seen_verdict_keys(verdicts_path: Path, rule_hashes=None):
    """Keys of verdicts already on disk. Lines written before `verdict_key`
    existed carry no rule version, so they are keyed by the legacy
    rule+event hash (no rule hash) below — never recomputed with the
    current rule hash, which would suppress their event under every future
    rule version and block backlog re-evaluation forever. A legacy key
    never equals the current key `cmd_evaluate` computes, so the first run
    writes a keyed replacement verdict for the event (migrating it); from
    then on dedup and re-evaluation are governed by the keyed line. Keyed
    lines written by an older rule version keep their old key and so no
    longer suppress the event under the edited rule. `rule_hashes` is
    accepted for callers that pass it but no longer consulted. Unreadable
    lines cannot contribute a key; they are counted so the evaluator can
    say so."""
    seen, unreadable = set(), 0
    if not verdicts_path.is_file():
        return seen, unreadable
    # Split on "\n" only (like load_events_file/cmd_evaluate): splitlines()
    # also breaks on U+2028/U+2029/U+0085 inside a JSON string.
    for line in verdicts_path.read_text(encoding="utf-8", errors="replace").split("\n"):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
            if not record.get("verdict_key"):
                key = verdict_key(record["rule_id"], record["event"])
            else:
                key = record["verdict_key"]
            if not isinstance(key, str):
                raise TypeError(f"verdict_key is not a string: {key!r}")
            seen.add(key)
        except (json.JSONDecodeError, AttributeError, KeyError, TypeError):
            unreadable += 1
            continue
    return seen, unreadable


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
    loaded = load_rules(pack)
    rules = [r for r in loaded if r["data"] and str(r["data"].get("id")) in bound]
    errors = 0
    missing_ids = sorted(set(bound) - {str(r["data"].get("id")) for r in rules})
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
    if events_path.stat().st_size > MAX_FILE_BYTES:
        print(f"::error::{events_path}: larger than {MAX_FILE_BYTES} bytes")
        return 2
    try:
        events_text = events_path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        print(f"::error::{events_path}: not UTF-8: {exc}")
        return 2
    events = []
    for lineno, line in enumerate(events_text.split("\n"), 1):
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
    written = deduped = 0
    rule_hashes = {
        str(rule["data"]["id"]): rule_hash(rule["data"], bound[str(rule["data"]["id"])])
        for rule in rules
    }
    # Pre-verdict_key lines sit in `seen` under their legacy key, which never
    # matches the current key computed below, so their events are migrated by
    # writing a keyed replacement verdict on this run instead of deduping.
    seen, unreadable = seen_verdict_keys(verdicts_path, rule_hashes)
    if unreadable:
        print(f"::warning::{verdicts_path}: {unreadable} unreadable line(s) cannot be used for dedup")
    with verdicts_path.open("a") as out:
        for rule in rules:
            entry = bound[str(rule["data"]["id"])]
            try:
                hits = matched_indices(rule["data"], events)
            except Exception as exc:
                # Fail closed: a rule that cannot evaluate must not read as
                # "no detections". The other rules still run and write their
                # verdicts; the exit code carries the failure.
                print(f"::error::{rule['path']}: cannot evaluate: {type(exc).__name__}: {exc}")
                errors += 1
                continue
            for index in sorted(hits):
                event = events[index]
                key = verdict_key(str(rule["data"]["id"]), event, rule_hashes[str(rule["data"]["id"])])
                if key in seen:
                    deduped += 1
                    continue
                seen.add(key)
                out.write(
                    json.dumps(
                        {
                            "verdict_key": key,
                            "rule_hash": rule_hashes[str(rule["data"]["id"])],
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
    print(f"verdicts_written={written} errors={errors}")
    print(f"verdicts_deduped={deduped}")
    return 1 if errors else 0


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
        report = getattr(args, "report", None)
        if report:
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
