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
import math
import os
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
TECHNIQUE_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)
# Bare technique ids ('T1059.004') as emitted by JSON query packs.
BARE_TECHNIQUE_TAG = re.compile(r"^(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)
# logsource.product becomes a directory name under baselines/: no separators,
# no leading/trailing dot, no consecutive dots, so it can never leave that
# directory (or collide with the single-file baselines/<product>.json form).
PRODUCT = re.compile(r"^[A-Za-z0-9]+(?:[._-][A-Za-z0-9]+)*$")


def _valid_product(product):
    """A directory-safe product name: PRODUCT shape (single-char and
    mixed-case products such as 'A'/'Windows' are legitimate) and not
    ending in .json/.jsonl (which would collide with the single-file
    baselines/<product>.json form and make e.g. product 'linux.json'
    read both baselines/linux.json/ and baselines/linux.json.json).
    PRODUCT alone prevents traversal; case variants are the corpus's
    own naming choice."""
    return bool(
        isinstance(product, str)
        and not product.lower().endswith((".json", ".jsonl"))
        and PRODUCT.match(product)
    )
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

    def construct_document(self, node):
        # Pre-pass over the pristine node graph (before flatten_mapping
        # mutates merged sources during construction): every mapping node
        # is checked exactly once, in its explicit form.
        _check_unique_keys(self, node)
        return super().construct_document(node)


def _key_fingerprint(loader, key_node):
    """A hashable stand-in for a mapping key without constructing it.

    Constructing every key (notably a complex/aliased mutable key) and then
    constructing it again in construct_mapping can raise or behave
    differently on the second pass. Scalar keys are immutable, so they are
    constructed directly (normalising e.g. `yes`/`true`); sequence/mapping
    keys are fingerprinted structurally from their nodes."""
    if isinstance(key_node, yaml.ScalarNode):
        def _freeze(v):
            if isinstance(v, dict):
                return ("dict", tuple(sorted(( _freeze(k), _freeze(val)) for k, val in v.items()), key=repr))
            if isinstance(v, (list, tuple)):
                return ("seqv", tuple(_freeze(x) for x in v))
            if isinstance(v, (set, frozenset)):
                return ("setv", tuple(sorted((_freeze(x) for x in v), key=repr)))
            try:
                hash(v)
                return ("value", v)
            except Exception:
                return ("unhashable", type(v).__name__, repr(v))
        try:
            # deep=True: never cache a partially constructed object;
            # also drop the cache entry so later construction re-builds
            # (a mutable scalar-derived key such as a !!set must not be
            # shared/mutated via the pre-pass cache).
            key = loader.construct_object(key_node, deep=True)
            for _cache in (getattr(loader, "constructed_objects", None),):
                if isinstance(_cache, dict):
                    _cache.pop(key_node, None)
            try:
                loader.deep_constructed.discard(key_node)
            except Exception:
                pass
            return _freeze(key)
        except Exception:
            pass
        # Fallback without construction: normalise common scalar spellings
        # so `1`/`0x1`, `true`/`yes` etc. collide as duplicates.
        tag, val = key_node.tag or "", key_node.value
        suffix = tag.rsplit(":", 1)[-1] if ":" in tag else tag
        try:
            if suffix == "int":
                return ("value", int(str(val).replace("_", ""), 0))
            if suffix == "bool":
                return ("value", str(val).lower() in ("true", "yes", "on", "y", "1"))
            if suffix == "float":
                return ("value", float(val))
            if suffix == "null":
                return ("value", None)
        except Exception:
            pass
        return ("scalar", key_node.tag, key_node.value)
    if isinstance(key_node, yaml.SequenceNode):
        return ("seq", key_node.tag, tuple(_key_fingerprint(loader, c) for c in key_node.value))
    if isinstance(key_node, yaml.MappingNode):
        return (
            "map",
            key_node.tag,
            tuple(
                (_key_fingerprint(loader, k), _key_fingerprint(loader, v))
                for k, v in key_node.value
            ),
        )
    return (type(key_node).__name__, getattr(key_node, "tag", None), repr(getattr(key_node, "value", None)))


def _check_mapping_keys(loader, node):
    seen = set()
    for key_node, _ in node.value:
        if key_node.tag == "tag:yaml.org,2002:merge":
            continue
        fingerprint = _key_fingerprint(loader, key_node)
        if fingerprint in seen:
            raise yaml.constructor.ConstructorError(
                None,
                None,
                f"duplicate mapping key {key_node.value!r}"
                if isinstance(key_node, yaml.ScalarNode)
                else "duplicate mapping key",
                key_node.start_mark,
            )
        seen.add(fingerprint)


def _check_unique_keys(loader, node, visited=None):
    """Reject duplicate keys within one mapping's own explicit pairs.

    Merge sources are checked as mappings in their own right (so a duplicate
    inside one merged source is still caught), but keys are never compared
    across different merged sources or against a source's own merged
    sources: YAML merge precedence defines the winner there (explicit over
    merged, earlier sequence entries over later ones).

    The whole document node graph is walked ONCE, before any construction
    (see _UniqueKeyLoader.construct_document): flatten_mapping mutates
    merged source nodes in place during construction, so checking lazily
    per-mapping during construction would mark a node checked in one
    context and skip it (in flattened form) in another, letting an anchored
    duplicate slip or false-flagging merged keys. `visited` here is the
    set of node ids already expanded in this pre-pass only.
    """
    if visited is None:
        visited = set()
    if id(node) in visited:
        return
    visited.add(id(node))
    if isinstance(node, yaml.MappingNode):
        _check_mapping_keys(loader, node)
        for key_node, value_node in node.value:
            _check_unique_keys(loader, key_node, visited)
            _check_unique_keys(loader, value_node, visited)
    elif isinstance(node, yaml.SequenceNode):
        for item in node.value:
            _check_unique_keys(loader, item, visited)
    elif isinstance(node, yaml.ScalarNode):
        return
    else:
        for child in getattr(node, "value", []) or []:
            if isinstance(child, (list, tuple)):
                for item in child:
                    if isinstance(item, yaml.Node):
                        _check_unique_keys(loader, item, visited)
            elif isinstance(child, yaml.Node):
                _check_unique_keys(loader, child, visited)


def _construct_unique_mapping(loader, node, deep=False):
    # Generator-based like SafeLoader.construct_yaml_map: yield the empty
    # dict first so an alias to this (ancestor) mapping resolves to the
    # partially built dict instead of tripping the recursive_objects check
    # in construct_mapping. Duplicate keys were already rejected for the
    # whole document in construct_document's pre-pass, on pristine nodes.
    pass
    data = {}
    yield data
    value = yaml.SafeLoader.construct_mapping(loader, node, deep=deep)
    data.update(value)


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping
)


def inside(path: Path, root: Path):
    """True when `path` really lives under `root` (symlinks resolved).
    Pre-check only: a check-then-open race remains for plain callers, so
    security-sensitive reads go through _read_bytes_inside (fd-verified)."""
    return path.resolve().is_relative_to(root.resolve())


def _read_bytes_inside(path: Path, root: Path):
    """Read `path` via one fd, verifying the opened file lives under `root`.

    The fd is verified through /proc/self/fd where available (Linux VPS),
    so a symlink swapped between inside() and open cannot redirect the
    read outside `root`; elsewhere the path is rechecked after opening.
    Raises ValueError when the opened file resolves outside `root`."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    try:
        import stat as _stat
        if not _stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"{path}: not a regular file")
        root_resolved = root.resolve()
        try:
            opened_text = os.readlink(f"/proc/self/fd/{fd}")
        except OSError:
            # No /proc (macOS/Windows/non-Linux): fall back to resolving
            # the path and verifying it names the SAME inode as the open
            # fd. A symlink swapped after open has a different inode and
            # fails; the fd itself pins the opened file either way.
            opened = path.resolve()
            if not opened.is_relative_to(root_resolved):
                raise ValueError(f"{path}: resolves outside the corpus (symlink)")
            try:
                path_stat = os.stat(opened)
            except OSError as exc:
                raise ValueError(f"{path}: cannot verify opened file location: {exc}") from exc
            fd_stat = os.fstat(fd)
            if (path_stat.st_dev, path_stat.st_ino) != (fd_stat.st_dev, fd_stat.st_ino):
                raise ValueError(f"{path}: resolves outside the corpus (symlink)")
            opened_text = None
        if opened_text is not None:
            if opened_text.endswith(" (deleted)"):
                # Unlinked/replaced mid-read: the path is gone, so the
                # inside-check cannot be honoured. Fail closed.
                raise ValueError(f"{path}: file deleted during read (symlink race)")
            opened = Path(opened_text)
            if not opened.is_relative_to(root_resolved):
                raise ValueError(f"{path}: resolves outside the corpus (symlink)")
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_FILE_BYTES:
                raise ValueError(f"{path}: larger than {MAX_FILE_BYTES} bytes")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _read_bytes_bounded(path: Path):
    """Bounded fd read with no corpus root (e.g. evaluator events file,
    which may live outside the pack): regular-file check plus a hard
    streaming size cap, so a swapped/sparse/device file cannot OOM."""
    import stat as _stat
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    try:
        if not _stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"{path}: not a regular file")
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_FILE_BYTES:
                raise ValueError(f"{path}: larger than {MAX_FILE_BYTES} bytes")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _load_jsonl_bounded(path: Path):
    """Stream a .jsonl events file line by line under the byte cap, so a
    large file is parsed per-event instead of materialised whole (plus a
    splitlines copy). A single line is still bounded by the remaining cap."""
    import stat as _stat
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    events = []
    try:
        if not _stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"{path}: not a regular file")
        total = 0
        with os.fdopen(fd, "rb") as fh:
            fd = None
            for lineno, raw_line in enumerate(fh, 1):
                total += len(raw_line)
                if total > MAX_FILE_BYTES:
                    raise ValueError(f"{path}: larger than {MAX_FILE_BYTES} bytes")
                line = raw_line.decode("utf-8")
                if not line.strip():
                    continue
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError as exc:
                    raise ValueError(f"{path}:{lineno}: malformed JSON: {exc}") from exc
        return events
    finally:
        if fd is not None:
            os.close(fd)


def _iter_files(directory: Path, suffixes, recursive=True):
    """Files under `directory` whose suffix (case-insensitive) is in
    `suffixes`, sorted deterministically by path. Symlinked directories
    are not descended into (followlinks=False), so a directory symlink
    cannot pull in files from outside the tree."""
    if not directory.is_dir():
        return []
    found = []
    for dirpath, dirnames, filenames in os.walk(directory, followlinks=False):
        dirnames[:] = [d for d in dirnames if not (Path(dirpath) / d).is_symlink()]
        for name in filenames:
            if Path(name).suffix.lower() in suffixes:
                found.append(Path(dirpath) / name)
    if not recursive:
        found = [p for p in found if p.parent == directory]
    return sorted(found)


def _rule_files(rules_dir: Path):
    return _iter_files(rules_dir, {".yml", ".yaml"}, recursive=True)


def load_rules(corpus: Path):
    rules = []
    for path in _rule_files(corpus / "rules"):
        entry = {"path": path, "stem": path.stem, "data": None, "error": None}
        rules.append(entry)
        if not inside(path, corpus):
            entry["error"] = "resolves outside the corpus (symlink)"
            continue
        try:
            raw = _read_bytes_inside(path, corpus)
            data = yaml.load(raw.decode("utf-8"), Loader=_UniqueKeyLoader)
        except (yaml.YAMLError, UnicodeDecodeError, OSError, ValueError) as exc:
            entry["error"] = str(exc)
            continue
        if not isinstance(data, dict):
            entry["error"] = "rule is not a mapping"
            continue
        entry["data"] = data
    return rules


def load_events_file(path: Path, corpus=None):
    try:
        raw = _read_bytes_inside(path, corpus) if corpus is not None else _read_bytes_bounded(path)
    except ValueError:
        raise
    except OSError as exc:
        raise ValueError(f"{path}: {exc}") from exc
    try:
        text = raw.decode("utf-8").strip()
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
    files = _iter_files(directory, {".json", ".jsonl"}, recursive=recursive)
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
    # A selection may be a mapping, a list of mappings (OR), or a list of
    # lists of mappings (OR of AND groups); keyword selections are lists of
    # scalars and contribute no fields. Walk any nesting depth so fields
    # and |re patterns in nested groups are not skipped.
    def walk(node):
        if isinstance(node, dict):
            yield from node.items()
        elif isinstance(node, (list, tuple)):
            for item in node:
                yield from walk(item)

    for name, body in detection.items():
        if name in ("condition", "timeframe"):
            continue
        yield from walk(body)


def _aggregation_fields(rule_data):
    """Field names an aggregation condition references (`count(TargetUser)`,
    `count() by User`, ...). Those become columns too: the generated query
    groups/having on them, and an absent column is an error, not NULL."""
    detection = rule_data.get("detection") if isinstance(rule_data, dict) else None
    if not isinstance(detection, dict):
        return set()
    condition = detection.get("condition")
    conditions = condition if isinstance(condition, list) else [condition]
    fields = set()
    keywords = {"and", "or", "not", "in", "by", "near", "count", "min", "max", "avg", "sum", "distinct"}
    def strip_quoted(s):
        out, i = [], 0
        while i < len(s):
            c = s[i]
            if c in ("'", '"'):
                i += 1
                while i < len(s):
                    if s[i] == "\\" and i + 1 < len(s):
                        i += 2
                        continue
                    if s[i] == c:
                        if i + 1 < len(s) and s[i + 1] == c:
                            i += 2
                            continue
                        i += 1
                        break
                    i += 1
                out.append(" ")
            else:
                out.append(c)
                i += 1
        return "".join(out)
    for text in conditions:
        if not isinstance(text, str):
            continue
        stripped = strip_quoted(text)
        if "|" not in stripped:
            continue
        aggregation = stripped.split("|", 1)[1]
        for identifier in re.findall(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*", aggregation):
            # Only the exact lowercase spelling is a keyword/function:
            # a field literally named Count/COUNT is a field, not count().
            if identifier in keywords:
                continue
            fields.add(identifier)
    return fields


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
    return fields | _aggregation_fields(rule_data)


def rule_regexes(rule_data):
    """Every pattern a `|re` selection carries."""
    for key, value in _selection_items(rule_data):
        if "re" in str(key).split("|")[1:]:
            for pattern in value if isinstance(value, list) else [value]:
                if isinstance(pattern, str):
                    yield pattern


# Nested quantifier, e.g. (a+)+, (\w+\s?)* or ((a)+)+: the shape behind
# catastrophic backtracking. Python's `re` cannot be interrupted, so a rule
# carrying one is refused up front. A flat scan cannot see quantifiers
# nested through redundant groups (((a)+)+, (a(b+)+)+), so detection walks
# the `re` parse tree looking for a variable-width repeat node inside
# another variable-width repeat node (transitively, through groups and
# branches). A heuristic guard, not a proof of safety.
_NESTED_QUANTIFIER = re.compile(
    r"\((?:[^()\\]|\\.)*(?:[+*]|\{\d+,\d*\})(?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d+,\d*\})"
)


def _repeat_ops():
    """The repeat opcodes of the stdlib regex parser, across versions."""
    ops = set()
    for module_name in ("re._constants", "sre_constants", "re._parser", "sre_parse"):
        try:
            module = __import__(module_name, fromlist=["x"])
        except ImportError:
            continue
        for attr in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
            if hasattr(module, attr):
                ops.add(getattr(module, attr))
    return ops


def _branch_overlap(node):
    """True when some BRANCH under `node` has two alternatives whose
    first-sets overlap (a|a, a|aa, (a|ab)+, ([a-z]|a)+, (.*|x)+, (a|a?)+).
    First-sets are expanded through groups/branches/nullable repeats and
    zero-width assertions, with full (untruncated) token signatures."""
    found = []
    repeat_names = set()
    for _op in _repeat_ops():
        repeat_names.add(getattr(_op, "name", str(_op)).rsplit(".", 1)[-1])
    def opname(op):
        return getattr(op, "name", str(op)).rsplit(".", 1)[-1]
    def toks_of(x):
        data = getattr(x, "data", None)
        if isinstance(data, list):
            return data
        if isinstance(x, (list, tuple)):
            return list(x)
        return []
    def nullable(x, depth=0):
        if depth > 40:
            return False
        for item in toks_of(x):
            if not (isinstance(item, tuple) and len(item) == 2):
                return False
            name, arg = opname(item[0]), item[1]
            if name.endswith("REPEAT") or name in repeat_names:
                if not (isinstance(arg, tuple) and arg and arg[0] == 0):
                    return False
            elif name == "SUBPATTERN":
                if not nullable(arg[-1] if isinstance(arg, tuple) and arg else arg, depth + 1):
                    return False
            elif name == "BRANCH":
                alts = arg[1] if isinstance(arg, tuple) and len(arg) == 2 else []
                if not any(nullable(a, depth + 1) for a in alts):
                    return False
            elif name in ("ASSERT", "ASSERT_NOT", "AT"):
                pass
            else:
                return False
        return True
    def in_info(arg):
        negate, lits, ranges, cats = False, set(), [], set()
        for item in toks_of(arg):
            if not (isinstance(item, tuple) and len(item) == 2):
                continue
            name, a = opname(item[0]), item[1]
            if name == "NEGATE":
                negate = True
            elif name == "LITERAL" and isinstance(a, int):
                lits.add(a)
            elif name == "RANGE" and isinstance(a, tuple) and len(a) == 2:
                ranges.append(a)
            elif name in ("CATEGORY", "IN"):
                cats.add(repr(a))
            else:
                cats.add(f"{name}:{a!r}")
        return (negate, frozenset(lits), tuple(sorted(ranges)), frozenset(cats))
    def alt_first(x, depth=0):
        if depth > 40:
            return {("DEEP", "")}
        toks, sigs, i = toks_of(x), set(), 0
        while i < len(toks):
            item = toks[i]
            if not (isinstance(item, tuple) and len(item) == 2):
                break
            name, arg = opname(item[0]), item[1]
            if name.endswith("REPEAT") or name in repeat_names:
                sub = arg[2] if isinstance(arg, tuple) and len(arg) == 3 else arg
                sigs |= alt_first(sub, depth + 1)
                if isinstance(arg, tuple) and arg and arg[0] == 0:
                    i += 1
                    continue
                break
            if name == "SUBPATTERN":
                sub = arg[-1] if isinstance(arg, tuple) and arg else arg
                sigs |= alt_first(sub, depth + 1)
                if nullable(sub, depth + 1):
                    i += 1
                    continue
                break
            if name == "BRANCH":
                alts = arg[1] if isinstance(arg, tuple) and len(arg) == 2 else []
                for a in alts:
                    sigs |= alt_first(a, depth + 1)
                if any(nullable(a, depth + 1) for a in alts):
                    i += 1
                    continue
                break
            if name in ("ASSERT", "ASSERT_NOT", "AT"):
                i += 1
                continue
            if name in ("ANY", "ANY_ALL"):
                sigs.add(("ANY", ""))
                break
            if name == "IN":
                sigs.add(("IN", in_info(arg)))
                break
            sigs.add((name, repr(arg)))
            break
        return sigs or {("EMPTY", "")}
    def sigs_overlap(a, b):
        for x in a:
            for y in b:
                if x == y:
                    return True
                if x[0] == "ANY" or y[0] == "ANY":
                    return True
                pair = (x, y) if x[0] == "IN" else (y, x)
                if pair[0][0] == "IN" and pair[1][0] == "LITERAL":
                    try:
                        code = int(pair[1][1])
                    except Exception:
                        continue
                    negate, lits, ranges, cats = pair[0][1]
                    inside = code in lits or any(lo <= code <= hi for lo, hi in ranges)
                    if negate and not cats:
                        inside = not inside
                    if inside:
                        return True
                if x[0] == "IN" and y[0] == "IN":
                    _, l1, r1, c1 = x[1]
                    _, l2, r2, c2 = y[1]
                    if l1 & l2:
                        return True
                    if any(max(lo1, lo2) <= min(hi1, hi2) for lo1, hi1 in r1 for lo2, hi2 in r2):
                        return True
        return False
    def first_sig(alt):
        return alt_first(alt)
    def scan(n, depth=0):
        if depth > 40:
            return
        if isinstance(n, tuple) and len(n) == 2 and str(n[0]).endswith("BRANCH"):
            arg = n[1]
            alts = arg[1] if isinstance(arg, tuple) and len(arg) == 2 else []
            sets = [first_sig(a) for a in alts]
            if any(sigs_overlap(sets[i], sets[j]) for i in range(len(sets)) for j in range(i + 1, len(sets))):
                found.append(True)
            for a in alts:
                scan(a, depth + 1)
            return
        data = getattr(n, "data", None)
        if isinstance(data, list):
            for item in data:
                scan(item, depth + 1)
            return
        if isinstance(n, tuple) and len(n) == 2:
            scan(n[1], depth + 1)
            return
        if isinstance(n, (list, tuple)):
            for item in n:
                scan(item, depth + 1)
    scan(node)
    return bool(found)


def _has_nested_repeat(pattern):
    """True when a variable-width repeat contains another such repeat."""
    try:
        from re import _parser as _re_parser
    except ImportError:
        try:
            import sre_parse as _re_parser
        except ImportError:
            return bool(_NESTED_QUANTIFIER.search(pattern))
    repeat_ops = _repeat_ops()
    if not repeat_ops:
        return bool(_NESTED_QUANTIFIER.search(pattern))
    try:
        parsed = _re_parser.parse(pattern)
    except (RecursionError, MemoryError):
        # Fail closed: a pattern too deep to parse may hide nested repeats
        # the flat heuristic cannot see; re.compile in regex_problem
        # likewise rejects RecursionError patterns.
        return True
    except Exception:
        # Parser failure alone is not proof of nesting: re.compile (checked
        # in regex_problem) may accept patterns this parser rejects on some
        # versions (possessive/atomic forms). Fall back to the flat nested
        # heuristic only, so valid flat patterns are not false-flagged.
        return bool(_NESTED_QUANTIFIER.search(pattern))

    budget = [10000]

    def walk(node, inside_repeat, depth=0):
        # Bounded: a hostile deeply-nested pattern must be reported, not
        # crash the walk with RecursionError.
        if depth > 200 or budget[0] <= 0:
            # Depth/budget exhaustion is not proof of nesting (a legitimate
            # deeply-nested fixed pattern must not be rejected); repeat
            # nodes on the path here were already checked above this depth.
            return False
        budget[0] -= 1
        # A repeat token is (op, (min, max, subpattern)); a variable-width
        # repeat (max > min) nested in one is the dangerous shape. Fixed
        # repeats such as {2} or {3} cannot vary their iteration count.
        is_repeat = False
        if isinstance(node, tuple) and len(node) == 2:
            try:
                is_repeat = node[0] in repeat_ops
            except TypeError:
                is_repeat = False
        if is_repeat:
            arg = node[1]
            if isinstance(arg, tuple) and len(arg) == 3:
                lo, hi, subpattern = arg
                _opname = getattr(node[0], "name", str(node[0])).rsplit(".", 1)[-1]
                # Possessive repeats never backtrack: not a dangerous
                # variable repeat, and they do not compound an outer one.
                if _opname == "POSSESSIVE_REPEAT":
                    return walk(subpattern, inside_repeat, depth + 1)
                variable = isinstance(lo, int) and isinstance(hi, int) and hi > lo
                if inside_repeat and variable:
                    return True
                # Overlapping alternation under a repeat ((a|a)+, (a|aa)+$)
                # backtracks catastrophically without nesting quantifiers.
                if variable and _branch_overlap(subpattern):
                    return True
                return walk(subpattern, inside_repeat or variable, depth + 1)
            return walk(arg, inside_repeat, depth + 1)
        if isinstance(node, tuple) and len(node) == 2:
            _nm = getattr(node[0], "name", str(node[0])).rsplit(".", 1)[-1]
            if _nm in ("ASSERT", "ASSERT_NOT"):
                # A lookahead's contents do not iterate with the outer
                # repeat: nested repeats inside it are not compounded.
                return walk(node[1], False, depth + 1)
            return walk(node[1], inside_repeat, depth + 1)
        if isinstance(node, (list, tuple)):
            return any(walk(item, inside_repeat, depth + 1) for item in node)
        if isinstance(node, (str, bytes)):
            return False
        # SubPattern and friends iterate as (op, arg) tokens.
        data = getattr(node, "data", None)
        if isinstance(data, list):
            return any(walk(item, inside_repeat, depth + 1) for item in data)
        try:
            iterator = iter(node)
        except TypeError:
            return False
        return any(walk(item, inside_repeat, depth + 1) for item in iterator)

    return walk(parsed, False)


@functools.lru_cache(maxsize=1024)
def regex_problem(pattern):
    """Why `pattern` must not run in the matcher, or None."""
    try:
        re.compile(pattern)
    except (re.error, OverflowError, RecursionError) as exc:
        return f"invalid regular expression {pattern!r}: {exc}"
    try:
        nested = _has_nested_repeat(pattern)
    except (OverflowError, RecursionError) as exc:
        return f"invalid regular expression {pattern!r}: {exc}"
    if nested:
        return f"regular expression {pattern!r} nests an unbounded quantifier (ReDoS risk)"
    return None


def _regexp(pattern, value):
    # SQLite's REGEXP operator has no built-in implementation (the pySigma
    # sqlite backend renders |re with it): pattern first, per its convention.
    # NOTE: sqlite3 converts any UDF exception to OperationalError at
    # execute time, so this ValueError never reaches callers as-is;
    # matched_indices pre-checks regex_problem and translates
    # OperationalError back to ValueError (see there).
    if value is None:
        return 0
    problem = regex_problem(pattern)
    if problem:
        raise ValueError(problem)
    return 1 if re.search(pattern, str(value)) else 0


def _safe_ordering(op, left, right):
    try:
        return _ordering_compare(op, left, right)
    except Exception:
        return 0


def _cell(value):
    """An event value as a SQLite cell. Absent/null is NULL (so `|exists` and
    `field: null` mean what Sigma says), booleans use the spelling the sqlite
    backend compares against ('true'), containers are canonical JSON, and
    numbers stay numbers so numeric Sigma comparisons (equality, |gte,
    |in, ...) are numeric rather than lexicographic TEXT comparisons."""
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, dict)):
        return json.dumps(value, sort_keys=True, separators=(",", ":"))
    if isinstance(value, (int, float)):
        return value
    return str(value)


_NUMERIC_TEXT = re.compile(r"^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$")
_ORDERING_FUNCS = {">=": "_ordering_ge", ">": "_ordering_gt", "<=": "_ordering_le", "<": "_ordering_lt"}


def _numeric_operand(value):
    """The number `value` represents, or None when it is not numeric."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, str):
        text = value.strip()
        if not _NUMERIC_TEXT.match(text):
            return None
        try:
            parsed = int(text) if re.fullmatch(r"[+-]?\d+", text) else float(text)
        except ValueError:
            return None
        # float('1e999') overflows to inf, which SQLite never produces
        # from this text: treat overflow as non-numeric, not as infinity.
        return parsed if math.isfinite(parsed) else None
    return None


def _ordering_compare(op, left, right):
    """Type-aware ordering for the generated query's >=/>/<=/< operators.

    SQLite orders every TEXT value above every number, so a plain
    `EventID >= 4625` matches arbitrary text such as 'evil'. Here a numeric
    operand may be a number or a numeric string (so '9999' >= 4625 holds
    for the right reason and '1' does not); a non-numeric operand against a
    numeric one never holds. Text against text keeps lexicographic order.
    Equality is untouched and stays type-strict.
    """
    if left is None or right is None:
        return 0
    left_num, right_num = _numeric_operand(left), _numeric_operand(right)
    if left_num is not None and right_num is not None:
        pair = (left_num, right_num)
    elif isinstance(left, str) and isinstance(right, str):
        pair = (left, right)
    else:
        return 0
    return 1 if {">=": pair[0] >= pair[1], ">": pair[0] > pair[1], "<=": pair[0] <= pair[1], "<": pair[0] < pair[1]}[op] else 0


_SQL_NUMBER = re.compile(r"\d+(?:\.\d*)?(?:[eE][+-]?\d+)?|\.\d+(?:[eE][+-]?\d+)?")
_SQL_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_$]*")


def _sql_tokens(sql):
    tokens, index, end = [], 0, len(sql)
    while index < end:
        char = sql[index]
        if sql.startswith("--", index) and (index + 2 >= end or sql[index + 2] in " \t\r\n"):
            newline = sql.find("\n", index)
            index = end if newline < 0 else newline
            continue
        if sql.startswith("/*", index):
            stop = sql.find("*/", index + 2)
            if stop < 0:
                raise ValueError("unterminated SQL comment")
            index = stop + 2
            continue
        if char.isspace():
            index += 1
        elif char in ("'", '"'):
            stop = index + 1
            while stop < end:
                if sql[stop] == char:
                    if stop + 1 < end and sql[stop + 1] == char:
                        stop += 2
                        continue
                    break
                stop += 1
            kind = "string" if char == "'" else "qident"
            tokens.append((kind, sql[index : stop + 1]))
            index = stop + 1
        elif char == "`":
            stop = sql.find("`", index + 1)
            stop = end - 1 if stop < 0 else stop
            tokens.append(("qident", sql[index : stop + 1]))
            index = stop + 1
        elif char == "[":
            stop = sql.find("]", index + 1)
            stop = end - 1 if stop < 0 else stop
            tokens.append(("qident", sql[index : stop + 1]))
            index = stop + 1
        elif char.isdigit() or (char == "." and index + 1 < end and sql[index + 1].isdigit()):
            match = _SQL_NUMBER.match(sql, index)
            tokens.append(("number", match.group()))
            index = match.end()
        elif char in ("x", "X") and index + 1 < end and sql[index + 1] == "'" and re.fullmatch(r"[0-9A-Fa-f]*", sql[index + 2:sql.find("'", index + 2)] if sql.find("'", index + 2) >= 0 else ""):
            stop = index + 2
            while stop < end:
                if sql[stop] == "'":
                    if stop + 1 < end and sql[stop + 1] == "'":
                        stop += 2
                        continue
                    break
                stop += 1
            tokens.append(("string", sql[index : stop + 1]))
            index = stop + 1
        elif char.isalpha() or char == "_":
            match = _SQL_IDENT.match(sql, index)
            tokens.append(("ident", match.group()))
            index = match.end()
        elif sql[index : index + 3] == "->>":
            tokens.append(("op", "->>"))
            index += 3
        elif sql[index : index + 2] in (">=", "<=", "<>", "!=", "==", "||", "<<", ">>", "->"):
            tokens.append(("op", sql[index : index + 2]))
            index += 2
        else:
            tokens.append(("op", char))
            index += 1
    return tokens


def _sql_primary_end(tokens, start):
    if start >= len(tokens):
        return None
    if tokens[start][1] in ("-", "+") and start + 1 < len(tokens) and tokens[start + 1][0] == "number":
        return start + 2
    kind, text = tokens[start]
    if text == "(":
        depth = 0
        for position in range(start, len(tokens)):
            if tokens[position][1] == "(":
                depth += 1
            elif tokens[position][1] == ")":
                depth -= 1
                if depth == 0:
                    return position + 1
        return None
    if kind in ("ident", "qident"):
        position = start + 1
        if position < len(tokens) and tokens[position][1] == "(":
            return _sql_primary_end(tokens, position)
        while (
            position + 1 < len(tokens)
            and tokens[position][1] == "."
            and tokens[position + 1][0] in ("ident", "qident")
        ):
            position += 2
        return position
    if kind in ("string", "number"):
        return start + 1
    return None


def _sql_primary_start(tokens):
    if not tokens:
        return None
    kind, text = tokens[-1]
    if text == ")":
        depth, start = 0, None
        for position in range(len(tokens) - 1, -1, -1):
            if tokens[position][1] == ")":
                depth += 1
            elif tokens[position][1] == "(":
                depth -= 1
                if depth == 0:
                    start = position
                    break
        if start is None:
            return None
        if start > 0 and tokens[start - 1][0] in ("ident", "qident"):
            start -= 1
            while (
                start >= 2
                and tokens[start - 1][1] == "."
                and tokens[start - 2][0] in ("ident", "qident")
            ):
                start -= 2
        return start
    if kind in ("string", "number", "ident", "qident"):
        start = len(tokens) - 1
        while (
            start >= 2
            and tokens[start - 1][1] == "."
            and tokens[start - 2][0] in ("ident", "qident")
        ):
            start -= 2
        if kind == "number" and start > 0 and tokens[start - 1][1] in ("-", "+"):
            before = tokens[start - 2][1] if start > 1 else None
            if before is None or before in ("(", ",", "=", "==", "!=", "<>", ">=", "<=", ">", "<") or (
                start > 1 and tokens[start - 2][0] == "ident" and tokens[start - 2][1].upper() in ("AND", "OR", "NOT", "WHEN", "THEN", "ELSE")
            ):
                start -= 1
        return start
    return None


def _is_simple_primary(toks):
    """Single primary only: literal, dotted column, signed number, a
    parenthesised simple primary, or a function/CAST call (balanced parens
    covering the whole span). Arithmetic/complex operands are not simple,
    so they are left as plain SQL rather than rewritten on a wrong span."""
    if not toks:
        return False
    if len(toks) == 1 and toks[0][0] in ("ident", "qident", "string", "number"):
        return not (toks[0][0] == "ident" and toks[0][1].upper() in ("END", "ELSE", "THEN", "WHEN"))
    if len(toks) == 2 and toks[0][1] in ("-", "+") and toks[1][0] == "number":
        return True
    if all(t[0] in ("ident", "qident") or t[1] == "." for t in toks) and toks[0][0] in ("ident", "qident") and toks[-1][0] in ("ident", "qident"):
        return all((t[0] in ("ident", "qident")) == (i % 2 == 0) for i, t in enumerate(toks))
    if toks[0][1] == "(" and toks[-1][1] == ")":
        depth = 0
        for i, t in enumerate(toks):
            depth += t[1] == "("
            depth -= t[1] == ")"
            if depth == 0 and i < len(toks) - 1:
                return False
        return _is_simple_primary(toks[1:-1])
    if toks[0][0] in ("ident", "qident") and len(toks) >= 3 and toks[1][1] == "(" and toks[-1][1] == ")":
        depth = 0
        for i, t in enumerate(toks[1:], 1):
            depth += t[1] == "("
            depth -= t[1] == ")"
            if depth == 0 and i < len(toks) - 1:
                return False
        return depth == 0
    return False


def _type_strict_ordering(sql):
    """Rewrite ordering comparisons in a backend query as _ordering_* calls.

    Only simple primaries on both sides are rewritten, and only when the
    LHS is not the suffix of a larger arithmetic expression (e.g. the `b`
    in `a+b >= 5`) and the RHS is not followed by an arithmetic operator.
    Anything else is left as plain SQL on its original span.
    """
    tokens, out, index = _sql_tokens(sql), [], 0
    while index < len(tokens):
        kind, text = tokens[index]
        if kind == "op" and text in _ORDERING_FUNCS:
            start = _sql_primary_start(out)
            stop = _sql_primary_end(tokens, index + 1) if start is not None else None
            if start is None or stop is None:
                out.append(tokens[index]); index += 1; continue
            left, right = out[start:], tokens[index + 1 : stop]
            before = out[start - 1] if start > 0 else None
            after = tokens[stop] if stop < len(tokens) else None
            lhs_suffix = before is not None and (
                (before[0] in ("string", "number") or before[1] == ")")
                or (before[0] in ("ident", "qident") and before[1].upper() not in ("AND", "OR", "NOT", "WHEN", "THEN", "ELSE", "SELECT", "WHERE", "AS", "HAVING", "ON"))
                or before[1] in ("+", "-", "*", "/", "%", ".")
            )
            rhs_continues = after is not None and (after[1] in ("+", "-", "*", "/", "%", ".", "("))
            adjacent_op = (
                (before is not None and before[0] == "op" and before[1] not in ("(", ","))
                or (after is not None and after[0] == "op" and after[1] not in (")", ","))
            )
            collate_adjacent = (
                (before is not None and before[0] == "ident" and before[1].upper() == "COLLATE")
                or (after is not None and after[0] == "ident" and after[1].upper() in ("COLLATE", "IS", "IN", "LIKE", "GLOB", "BETWEEN", "REGEXP", "MATCH"))
            )
            chained = (
                left[0][1] in _ORDERING_FUNCS.values()
                or any(t[0] == "op" and t[1] in _ORDERING_FUNCS for t in left)
                or (before is not None and before[0] == "op" and before[1] in _ORDERING_FUNCS)
                or (after is not None and after[0] == "op" and after[1] in _ORDERING_FUNCS)
            )
            if adjacent_op or collate_adjacent or lhs_suffix or rhs_continues or chained or not _is_simple_primary(left) or not _is_simple_primary(right):
                out.append(tokens[index]); index += 1; continue
            # Simple primaries contain no ordering op by construction:
            # reuse their tokens verbatim instead of re-tokenising a
            # space-joined rendering (which can mangle string literals).
            _l, _r = left, right
            out = out[:start] + [("ident", _ORDERING_FUNCS[text]), ("op", "(")] + _l + [("op", ",")] + _r + [("op", ")")]
            index = stop
            continue
        out.append(tokens[index])
        index += 1
    return " ".join(token for _, token in out)


def _columns(events, extra, dynamic=()):
    """Map every lowercased field name to its column. SQLite identifiers are
    case-insensitive, so `Image` and `image` are one column; one event that
    carries both would have a value silently dropped, so it is refused."""
    # Rule fields are never dropped: if they alone exceed the cap the
    # batch fails closed (a dropped rule field would silently turn a
    # match into a non-match). Only event-only fields beyond the cap are
    # dropped, and dropped fields are exempt from the case-collision and
    # reserved-name checks below so they cannot poison the batch.
    if len({str(n).lower() for n in extra}) > MAX_COLUMNS:
        raise ValueError(f"rule references more than {MAX_COLUMNS} fields")
    canon = {}
    for name in sorted(extra):
        canon.setdefault(name.lower(), name)
    # Dynamic fieldref targets are event-derived, not rule fields: they
    # fill remaining capacity instead of failing the batch when many
    # distinct values appear (only one target is used per event).
    for name in sorted({str(n) for n in dynamic}):
        key = name.lower()
        if key in canon or len(canon) >= MAX_COLUMNS:
            continue
        canon[key] = name
    for name in sorted({str(k) for e in events if isinstance(e, dict) for k in e}):
        key = name.lower()
        if key in canon or len(canon) >= MAX_COLUMNS:
            continue
        canon[key] = name
    if INDEX_COLUMN.lower() in canon:
        raise ValueError(f"field name {INDEX_COLUMN!r} is reserved")
    for number, event in enumerate(events):
        if isinstance(event, dict):
            lowered = [str(k).lower() for k in event if str(k).lower() in canon]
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
    dynamic = set()
    for _key, _value in _selection_items(rule_data):
        _name, *_mods = str(_key).split("|")
        if "fieldref" in _mods:
            for _event in events:
                if isinstance(_event, dict) and isinstance(_event.get(_name), str):
                    dynamic.add(_event[_name])
    canon = _columns(events, rule_fields(rule_data) | {"message"}, dynamic)
    dropped = {str(k).lower() for e in events if isinstance(e, dict) for k in e if str(k).lower() not in canon}
    if dropped:
        referenced = set()
        for _q in queries:
            for _kind, _tok in _sql_tokens(_q):
                if _kind in ("ident", "qident", "string"):
                    referenced.add(_tok.strip("\"`[]").lower())
        bad = dropped & referenced
        if bad:
            raise ValueError(f"field {sorted(bad)[0]!r} referenced by the rule exceeds {MAX_COLUMNS} columns")
    for _pattern in rule_regexes(rule_data):
        _problem = regex_problem(_pattern)
        if _problem:
            raise ValueError(_problem)
    names = sorted(canon.values())
    con = sqlite3.connect(":memory:")
    con.create_function("REGEXP", 2, _regexp)
    for _op, _func in _ORDERING_FUNCS.items():
        con.create_function(_func, 2, functools.partial(_safe_ordering, _op))
    try:
        # No type name: a TEXT column would coerce inserted numbers back to
        # text and restore lexicographic comparison. Untyped columns keep
        # each value's own storage class (numbers numeric, strings text).
        coldefs = ", ".join(qident(c) for c in names)
        con.execute(f"CREATE TABLE logs ({qident(INDEX_COLUMN)} INTEGER, {coldefs})")
        collist = ", ".join(qident(c) for c in [INDEX_COLUMN, *names])
        marks = ", ".join("?" for _ in range(len(names) + 1))
        for index, event in enumerate(events):
            row = {}
            if isinstance(event, dict):  # a non-object event contributes no fields
                row = {canon[str(k).lower()]: _cell(v) for k, v in event.items() if str(k).lower() in canon}
            con.execute(
                f"INSERT INTO logs ({collist}) VALUES ({marks})",
                [index, *(row.get(name) for name in names)],
            )
        matched = set()
        for query in queries:
            select, replaced = re.subn(
                r"\bSELECT\s+\*",
                f"SELECT {qident(INDEX_COLUMN)}, *",
                query,
                count=1,
                flags=re.IGNORECASE,
            )
            if not replaced:
                # row[0] would be the query's first result column, not the
                # event index: fail closed instead of misattributing.
                raise ValueError(f"backend query does not contain 'SELECT *': {query!r}")
            try:
                for row in con.execute(_type_strict_ordering(select)):
                    matched.add(row[0])
            except sqlite3.OperationalError as exc:
                # sqlite3 masks UDF exceptions (e.g. _regexp's ValueError)
                # as OperationalError; surface a named ValueError so
                # per-rule callers catching ValueError handle it, while
                # other OperationalErrors propagate unchanged.
                if "user-defined function raised exception" in str(exc):
                    raise ValueError(f"evaluation failed: {exc}") from exc
                raise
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
            events.extend(load_events_file(path, corpus))
    return events


def cmd_lint(corpus: Path, report):
    problems = []
    rules = load_rules(corpus)
    for rule in rules:
        if rule["error"]:
            problems.append(f"{rule['path']}: YAML parse failed: {rule['error']}")
    intel_dir = corpus / "intel"
    if intel_dir.is_dir():
        for path in _iter_files(intel_dir, {".json"}, recursive=False):
            if not inside(path, corpus):
                problems.append(f"{path}: resolves outside the corpus (symlink)")
                continue
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    problems.append(f"{path}: larger than {MAX_FILE_BYTES} bytes")
                    continue
                raw = _read_bytes_inside(path, corpus)
                if len(raw) > MAX_FILE_BYTES:
                    problems.append(f"{path}: larger than {MAX_FILE_BYTES} bytes")
                    continue
                drop = json.loads(raw.decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError, OSError, ValueError) as exc:
                problems.append(f"{path}: intel JSON parse failed: {exc}")
                continue
            if not isinstance(drop, dict):
                problems.append(f"{path}: intel drop must be a JSON object")
                continue
            for key in ("source", "summary", "techniques"):
                if key not in drop:
                    problems.append(f"{path}: intel drop missing required key '{key}'")
    bindings_path = corpus / "deploy" / "bindings.json"
    if bindings_path.is_file() or bindings_path.is_symlink():
        bindings = None
        if not inside(bindings_path, corpus):
            problems.append("bindings.json: resolves outside the corpus (symlink)")
        else:
            try:
                if bindings_path.stat().st_size > MAX_FILE_BYTES:
                    problems.append(f"bindings.json: larger than {MAX_FILE_BYTES} bytes")
                else:
                    raw = _read_bytes_inside(bindings_path, corpus)
                    if len(raw) > MAX_FILE_BYTES:
                        problems.append(f"bindings.json: larger than {MAX_FILE_BYTES} bytes")
                    else:
                        bindings = json.loads(raw.decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError, OSError, ValueError) as exc:
                problems.append(f"bindings.json: parse failed: {exc}")
                bindings = None
        if bindings is not None:
            if not isinstance(bindings, dict):
                problems.append("bindings.json: top level must be an object")
            elif bindings.get("bindings") is not None and not isinstance(bindings.get("bindings"), list):
                problems.append("bindings.json: 'bindings' must be an array")
            else:
                rule_ids = {
                    r["data"].get("id") for r in rules
                    if r["data"] and isinstance(r["data"].get("id"), str) and r["data"].get("id")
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
                    if "id" in entry and not isinstance(rid, str):
                        # Same string-id requirement evaluate enforces.
                        problems.append(f"bindings.json: entry 'id' must be a string: {entry!r}")
                    if isinstance(rid, str):
                        if rid in bound_ids:
                            problems.append(f"bindings.json: rule {rid} is bound twice")
                            continue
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
        if product and not _valid_product(product):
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
    if not _valid_product(product):
        # The product names a directory: a separator or `..` would walk out
        # of baselines/ and sweep arbitrary files on the runner.
        raise ValueError(f"invalid logsource.product {product!r} (expected {PRODUCT.pattern})")
    events = []
    base = corpus / "baselines" / product
    if base.is_dir():
        for path in event_files(base, corpus, recursive=True):
            events.extend(load_events_file(path, corpus))
    # The detections repo keeps one file per product (baselines/linux.json);
    # the directory form is for larger corpora. Both are the same baseline.
    for suffix in (".json", ".jsonl"):
        single = corpus / "baselines" / f"{product}{suffix}"
        if single.is_file() or single.is_symlink():
            if not inside(single, corpus):
                raise ValueError(f"{single}: resolves outside the corpus (symlink)")
            events.extend(load_events_file(single, corpus))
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
            parsed = json.loads(_read_bytes_inside(bindings_path, corpus).decode("utf-8"))
        except Exception:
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
    for path in _iter_files(packs, {".json"}, recursive=True):
        try:
            relative = path.relative_to(packs)
        except ValueError:
            relative = path
        # Only the top-level schema/ directory is not a pack; a pack named
        # schema.json, myschema/, or foo/schema2.json is still a pack.
        if relative.parts and relative.parts[0] == "schema":
            continue
        # Fail closed: a symlinked-out, oversized or malformed pack is a
        # named error, never a silently dropped technique.
        if not inside(path, corpus):
            raise ValueError(f"{path}: resolves outside the corpus (symlink)")
        try:
            data = json.loads(_read_bytes_inside(path, corpus).decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ValueError(f"{path}: malformed pack: {exc}") from exc
        except ValueError:
            raise
        except OSError as exc:
            raise ValueError(f"{path}: malformed pack: {exc}") from exc
        tags = data.get("tags") if isinstance(data, dict) else None
        for tag in tags if isinstance(tags, list) else []:
            text = str(tag).strip()
            match = TECHNIQUE_TAG.match(text) or BARE_TECHNIQUE_TAG.match(text)
            if match:
                found.add(match.group(1).upper())
    return found


def cmd_coverage(corpus: Path, report, write: bool):
    techniques = {}
    errors = []
    baseline_cache = {}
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
        baseline_failed = False
        if product in baseline_cache:
            events, baseline_failed = baseline_cache[product]
        else:
            try:
                events = baseline_events(corpus, product)
                baseline_cache[product] = (events, False)
            except ValueError as exc:  # malformed baseline: surface once per product, score 1
                errors.append(str(exc))
                events = []
                baseline_failed = True
                baseline_cache[product] = ([], True)
        if events:
            try:
                base_clean = match_count(rule["data"], events) == 0
            except Exception:
                base_clean = False
        if status in ("fail", "error") or baseline_failed:
            quality = 1  # fixtures fail, or the baseline itself is broken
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
    pack_failed = False
    try:
        pack_tids = pack_techniques(corpus)
    except ValueError as exc:
        errors.append(str(exc))
        pack_tids = set()
        pack_failed = True
    for tid in pack_tids:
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
    if write and not pack_failed:
        out = corpus / "coverage" / "navigator-layer.json"
        try:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(layer, indent=2) + "\n")
        except OSError as exc:
            errors.append(f"{out}: cannot write coverage layer: {exc}")
    result = {"stage": "coverage", "techniques": techniques, "layer": layer, "errors": errors}
    emit(report, result)
    fail_lines(errors)
    print(json.dumps({"techniques_covered": len(techniques), "quality": techniques}, indent=2))
    return 1 if errors else 0


def pack_hash(pack: Path):
    digest = hashlib.sha256()
    files = _rule_files(pack / "rules")
    bindings = pack / "deploy" / "bindings.json"
    if bindings.is_file():
        files.append(bindings)
    for path in files:
        if not inside(path, pack):
            raise ValueError(f"{path}: resolves outside the pack (symlink)")
        try:
            raw = _read_bytes_inside(path, pack)
        except OSError as exc:
            raise ValueError(f"{path}: {exc}") from exc
        digest.update(str(path.relative_to(pack)).encode())
        digest.update(raw)
    return digest.hexdigest()


def cmd_evaluate(pack: Path, events_path: Path, verdicts_path: Path, report=None):
    bindings_path = pack / "deploy" / "bindings.json"
    problems = []

    def fail(message, code=2):
        print(f"::error::{message}")
        problems.append(message)
        # Snapshot every problem collected so far (e.g. unloadable/missing
        # rules) so this single report is complete; callers `return fail(...)`
        # so no later success emit can overwrite it.
        emit(report, {"stage": "evaluate", "error": "\n".join(problems), "problems": list(problems)})
        return code

    if not bindings_path.is_file():
        return fail(f"{bindings_path}: missing - the pack has no deploy manifest")
    if not inside(bindings_path, pack):
        return fail(f"{bindings_path}: resolves outside the pack (symlink)")
    try:
        if bindings_path.stat().st_size > MAX_FILE_BYTES:
            return fail(f"{bindings_path}: larger than {MAX_FILE_BYTES} bytes")
    except OSError as exc:
        return fail(f"{bindings_path}: {exc}")
    if not events_path.is_file():
        return fail(f"{events_path}: events file not found")
    try:
        bindings = json.loads(_read_bytes_inside(bindings_path, pack).decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        return fail(f"{bindings_path}: malformed JSON: {exc}")
    except (OSError, ValueError) as exc:
        return fail(f"{bindings_path}: {exc}")
    if not isinstance(bindings, dict):
        return fail(f"{bindings_path}: top level must be an object")
    entries = bindings.get("bindings") or []
    if not isinstance(entries, list):
        return fail(f"{bindings_path}: 'bindings' must be an array")
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("id"), str):
            return fail(f"{bindings_path}: bindings entry missing a string 'id': {entry}")
    bound = {}
    for entry in entries:
        if entry["id"] in bound:
            return fail(f"{bindings_path}: rule {entry['id']} is bound twice (duplicate binding id)")
        bound[entry["id"]] = entry
    loaded = load_rules(pack)
    rules = [r for r in loaded if r["data"] and isinstance(r["data"].get("id"), str) and r["data"].get("id") in bound]
    errors = 0
    missing_ids = sorted(set(bound) - {r["data"].get("id") for r in rules})
    unloadable = [r for r in loaded if r["error"]] if missing_ids else []
    for rule in unloadable:
        message = f"{rule['path']}: cannot load rule: {rule['error']}"
        print(f"::error::{message}")
        problems.append(message)
    for missing in missing_ids:
        hint = " (or it is in an unloadable rule file above)" if unloadable else ""
        message = f"{bindings_path}: binds rule {missing}, which the pack does not contain{hint}"
        print(f"::error::{message}")
        problems.append(message)
        errors += 1
    try:
        events = _load_jsonl_bounded(events_path)
    except UnicodeDecodeError as exc:
        return fail(f"{events_path}: not UTF-8: {exc}")
    except (OSError, ValueError) as exc:
        return fail(str(exc))
    try:
        digest = pack_hash(pack)
    except (ValueError, OSError) as exc:
        return fail(str(exc))
    # Missing/unloadable bound rules are recorded above (errors>0, rc 1
    # below) but present rules still evaluate and write verdicts, per the
    # README fail-closed contract. Fatal events/pack_hash problems took
    # the `return fail(...)` path above with a snapshotted report.
    print(f"pack_hash={digest} rules_bound={len(rules)} events={len(events)}")
    written = 0
    with verdicts_path.open("a") as out:
        for rule in rules:
            entry = bound[str(rule["data"]["id"])]
            try:
                hits = matched_indices(rule["data"], events)
            except Exception as exc:
                # Fail closed: a rule that cannot evaluate must not read as
                # "no detections". The other rules still run and write their
                # verdicts; the exit code carries the failure.
                message = f"{rule['path']}: cannot evaluate: {type(exc).__name__}: {exc}"
                print(f"::error::{message}")
                problems.append(message)
                errors += 1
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
    print(f"verdicts_written={written} errors={errors}")
    emit(
        report,
        {
            "stage": "evaluate",
            "pack_hash": digest,
            "rules_bound": len(rules),
            "events": len(events),
            "verdicts_written": written,
            "errors": errors,
            "problems": problems,
        },
    )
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
    p.add_argument("--report")
    args = parser.parse_args(argv)
    try:
        return dispatch(args)
    except (MemoryError, RecursionError) as exc:
        print(f"::error::{args.cmd}: internal error: {type(exc).__name__}: {exc}")
        report = getattr(args, "report", None)
        if report:
            try:
                message = f"{type(exc).__name__}: {exc}"
                emit(report, {"stage": args.cmd, "error": message, "problems": [message]})
            except Exception:
                pass
        return 2
    except Exception as exc:  # a crash is not a verdict: exit 2, never the 1 of "fail"
        print(f"::error::{args.cmd}: internal error: {type(exc).__name__}: {exc}")
        report = getattr(args, "report", None)
        if report:
            try:
                message = f"{type(exc).__name__}: {exc}"
                emit(report, {"stage": args.cmd, "error": message, "problems": [message]})
            except Exception:
                pass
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
        return cmd_evaluate(args.pack, args.events, args.verdicts, args.report)
    return 2


if __name__ == "__main__":
    sys.exit(main())
