#!/usr/bin/env python3
"""Trusted-side admission of model output.

A workflow that runs a model must not hold a write token in the same job:
the model controls the work tree, `.git` and any process it leaves behind.
The model job therefore uploads its output as an artifact, and a second job
that never runs model code calls this module to admit that output into a
fresh checkout. Nothing in the artifact is trusted: every value is
re-validated here and only the paths named below are ever written.

  author   admit a drafted detection: one new rule and two new fixtures;
           the shadow binding is written here, never by the model
  intake   admit mapped intel drops against the items the fetch job found
  tune     build the tune report from counted clusters and drafted proposals

Exit 0 = admitted. Exit 1 = refused (reason on stdout). Exit 2 = usage.
"""
from __future__ import annotations

import argparse
import contextlib
import json
import re
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any, cast

import yaml

MAX_JSON_BYTES = 256 * 1024
MAX_RULE_BYTES = 64 * 1024
MAX_SUMMARY_CHARS = 1000
MAX_LIST_ITEMS = 100
MAX_ITEM_CHARS = 300

BINDINGS = "deploy/bindings.json"
PLATFORMS = ("github", "linux", "stack")
DRAFT_AUTHOR = "Spectrum Web Co (Detection Author)"
STEM_RE = re.compile(r"[a-z0-9][a-z0-9_]{0,63}")
# Shapes of live credentials. A draft is pushed to a branch, so a fixture or
# rule that carries one publishes it; the prompt's "documentation examples
# only" rule is enforced here.
SECRET_SHAPES = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}"
    r"|\bgithub_pat_[A-Za-z0-9_]{60,}"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{32,}"
    r"|\bxox[abprs]-[A-Za-z0-9-]{20,}"
    r"|\beyJ[A-Za-z0-9_-]{20,}\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}"
)
# Summary/free text also refuses credential *assignments* shapes the binary
# SECRET_SHAPES set does not cover: URL userinfo passwords and `password:` lines.
# Both are prose-only contexts (never applied to rule/fixture bytes, where the
# word "password" is legitimate detection content).
CREDENTIAL_TEXT_RE = re.compile(r"://[^/\s:@]+:[^/\s@]+@|\bpassword\s*[:=]\s*\S+", re.I)


def refuse_credential_text(text: str, what: str) -> None:
    if SECRET_SHAPES.search(text) or CREDENTIAL_TEXT_RE.search(text):
        raise Refused(f"{what} carries a credential-shaped value; use a documentation example")


TECHNIQUE_TAG_RE = re.compile(r"attack\.t\d{4}(\.\d{3})?")
TECHNIQUE_ID_RE = re.compile(r"T\d{4}(\.\d{3})?")
REQUIRED_RULE_FIELDS = (
    "title", "id", "status", "description", "author",
    "date", "tags", "logsource", "detection", "level",
)
PROPOSAL_FIELDS = ("rule_id", "mechanism", "change", "risk")
TUNE_MARKER = "<!-- muse-detection-tune -->"


class Refused(Exception):
    """The hand-off is not admitted; the message is the reason shown to the operator."""


def clean(value: object, limit: int = 600) -> str:
    """Model text made inert for an issue or PR body.

    One line and bounded; no mention, HTML, heading or issue reference
    (`Closes #12` would close an issue on merge), link, image or autolink.
    """
    # Strip C0 controls except whitespace (collapsed next), DEL, zero-width and
    # bidi controls, which would otherwise survive into the rendered body.
    text = re.sub(r"[\x00-\x08\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]",
                  "", str(value or ""))
    text = re.sub(r"\s+", " ", text).strip()[:limit]
    # `&` first: the entities introduced below must not be escaped themselves, and
    # a model-supplied `&#64;` must not decode back into an `@` mention.
    for raw, inert in (("&", "&amp;"), ("@", "@\u200b"), ("<", "&lt;"), ("#", "#\u200b"),
                       ("[", "&#91;"), ("://", ":\u200b//")):
        text = text.replace(raw, inert)
    return text


def plain_file(path: Path, root: Path, limit: int) -> Path:
    """`path` if it is a regular file inside `root`, reached through no symlink, within `limit` bytes."""
    if path.is_symlink() or not path.is_file():
        raise Refused(f"{path.name}: missing or not a plain file")
    if root.resolve() not in path.resolve().parents:
        raise Refused(f"{path.name}: resolves outside the hand-off directory")
    if path.stat().st_size > limit:
        raise Refused(f"{path.name}: larger than {limit} bytes")
    return path


def untrusted_json(path: Path, root: Path) -> Any:
    try:
        return json.loads(plain_file(path, root, MAX_JSON_BYTES).read_bytes())
    except ValueError as exc:  # JSONDecodeError and UnicodeDecodeError
        raise Refused(f"{path.name}: not valid JSON ({exc})") from exc


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], text=True, capture_output=True, check=True
    ).stdout


# --- author -----------------------------------------------------------------


class _UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader that refuses duplicate mapping keys.

    The detection pipeline's lint stage rejects duplicate keys, so a draft
    that handoff read last-key-wins could mean a different rule downstream
    than the one that was admitted (review finding, PR #82 round 3).
    """

    def construct_mapping(self, node, deep=False):
        seen: set[Any] = set()
        for key_node, _value_node in node.value:
            if getattr(key_node, "value", None) == "<<" and getattr(key_node, "tag", None) == "tag:yaml.org,2002:merge":
                # A merge key can smuggle a second definition of id/status past
                # this pre-pass; drafted rules simply do not use merges.
                raise Refused("merge keys (<<) are not allowed in drafted rules")
            key = self.construct_object(key_node, deep=deep)
            try:
                if key in seen:
                    raise Refused(f"duplicate YAML key {key!r}")
                seen.add(key)
            except TypeError:
                # Unhashable (sequence/mapping) keys cannot be tracked in
                # `seen`; refuse them cleanly instead of letting the base
                # constructor fail later with a raw ConstructorError.
                raise Refused(f"unhashable YAML key in drafted rule: {str(key)[:80]!r}") from None
        try:
            return super().construct_mapping(cast(yaml.MappingNode, node), deep=deep)
        except yaml.YAMLError as exc:
            raise Refused(f"draft rule is not valid YAML ({exc})") from exc


def _load_yaml(source: str | bytes, loader_cls: type[yaml.SafeLoader], what: str) -> Any:
    """Parse YAML through `loader_cls`, always disposing the loader.

    One error contract for every call site: Refused raised by the loader
    passes through, yaml.YAMLError becomes a Refused naming `what`.
    """
    loader = loader_cls(source)
    try:
        return loader.get_single_data()
    except Refused:
        raise
    except yaml.YAMLError as exc:
        raise Refused(f"{what} is not valid YAML ({exc})") from exc
    finally:
        with contextlib.suppress(Exception):
            loader.dispose()


def corpus_rule_ids(repo: Path) -> set[str]:
    """Ids already in the corpus, read leniently.

    Existing rules predate the strict drafted-rule loader: they may use
    merge keys or duplicate keys (read last-key-wins, as always), so one
    legacy file must not refuse every new draft. A malformed legacy file
    is a clean Refused here, matching check_rule's contract.
    """
    ids = set()
    for path in sorted([*repo.glob("rules/**/*.yml"), *repo.glob("rules/**/*.yaml")]):
        try:
            text = path.read_bytes()
        except OSError as exc:
            raise Refused(f"corpus rule {path.name}: cannot read ({exc})") from exc
        data = _load_yaml(text, yaml.SafeLoader, f"corpus rule {path.name}")
        if isinstance(data, dict):
            ids.add(str(data.get("id")))
    return ids


def check_rule(raw: bytes, existing_ids: set[str]) -> str:
    """The drafted rule's id, once the rule meets the org's shape for a draft and its id is new."""
    rule = _load_yaml(raw, _UniqueKeyLoader, "draft rule")
    if not isinstance(rule, dict):
        raise Refused("draft rule is not a YAML mapping")
    for field in REQUIRED_RULE_FIELDS:
        if not rule.get(field):
            raise Refused(f"draft rule missing required field: {field}")
    tags = rule["tags"]
    if not isinstance(tags, list) or not any(TECHNIQUE_TAG_RE.fullmatch(str(t)) for t in tags):
        raise Refused("draft rule carries no ATT&CK technique tag (attack.tNNNN)")
    if rule["status"] != "test":
        raise Refused("draft rule status must be 'test'")
    if rule["author"] != DRAFT_AUTHOR:
        raise Refused(f"draft rule author must be {DRAFT_AUTHOR!r}")
    rule_id = str(rule["id"])
    try:
        canonical = str(uuid.UUID(rule_id))
    except ValueError as exc:
        raise Refused("draft rule id is not a UUID") from exc
    if canonical != rule_id:
        raise Refused("draft rule id is not a lower-case hyphenated UUID")
    if rule_id in existing_ids:
        raise Refused("draft rule id already exists in the corpus")
    return rule_id


def with_shadow_binding(repo: Path, rule_id: str) -> bytes:
    """HEAD's bindings file with one shadow binding for `rule_id` appended."""
    doc = json.loads(git(repo, "show", f"HEAD:{BINDINGS}"))
    if any(isinstance(b, dict) and b.get("id") == rule_id for b in doc["bindings"]):
        raise Refused("a binding for the draft rule id already exists")
    doc["bindings"].append(
        {"target": "vps-evaluator", "mode": "shadow", "backends": ["sqlite"], "id": rule_id}
    )
    return (json.dumps(doc, indent=2) + "\n").encode()


def _ensure_parent(parent: Path, created_dirs: list[Path], root: Path | None = None) -> None:
    """mkdir `parent`, recording directories that did not exist for rollback."""
    # Walk every existing component before creating anything under it: an
    # intermediate symlink would redirect the writes outside the checkout.
    # With `root`, only components at or below it are checked, so a symlinked
    # ancestor above the checkout itself does not refuse a legitimate write.
    if root is not None:
        try:
            relative = parent.relative_to(root)
        except ValueError:
            relative = Path(parent.name)
            chain = [parent]
        else:
            chain = []
            cursor = root
            for part in relative.parts:
                cursor = cursor / part
                chain.append(cursor)
            if not chain:
                chain = [parent]
    else:
        chain = []
        cursor = parent
        while True:
            chain.append(cursor)
            if cursor.parent == cursor:
                break
            cursor = cursor.parent
    for prefix in chain:
        if prefix.is_symlink():
            raise Refused(f"{prefix.name or prefix}: parent directory is a symlink")
    missing = []
    cursor = parent
    while not cursor.exists():
        missing.append(cursor)
        if cursor.parent == cursor:
            break
        cursor = cursor.parent
    try:
        parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise Refused(f"{parent.name}: could not create parent directory ({exc})") from exc
    created_dirs.extend(missing)


def _rollback(written: list[Path], created_dirs: list[Path]) -> None:
    """Undo a partial multi-file write: remove files we wrote, then dirs we made.

    Files another writer created meanwhile are never in `written`, so a
    concurrent winner's file survives; only our own writes are removed.
    """
    for path in written:
        with contextlib.suppress(FileNotFoundError, IsADirectoryError, OSError):
            path.unlink(missing_ok=True)
    for directory in sorted(set(created_dirs), key=lambda p: len(p.parts), reverse=True):
        with contextlib.suppress(OSError):
            directory.rmdir()


def admit_author(draft: Path, repo: Path) -> dict[str, Any]:
    """Copy a drafted detection from `draft` into the clean checkout `repo`.

    `draft` holds `verdict.json` and `files/<repo-relative path>`. Three
    paths are read from it (the rule and its two fixtures); anything else in
    the artifact is ignored. The binding is generated here.
    """
    verdict = untrusted_json(draft / "verdict.json", draft)
    if not isinstance(verdict, dict):
        raise Refused("verdict is not an object")
    stem = verdict.get("stem")
    if not isinstance(stem, str) or not STEM_RE.fullmatch(stem):
        raise Refused(f"verdict stem is not a plain rule name: {stem!r}")
    rule_rel = str(verdict.get("rule_path", "")).removeprefix("work/")
    if not re.fullmatch(rf"rules/({'|'.join(PLATFORMS)})/{stem}\.yml", rule_rel):
        raise Refused(f"verdict rule_path must be rules/<{'|'.join(PLATFORMS)}>/{stem}.yml, got: {rule_rel!r}")
    summary_value = verdict.get("summary")
    if summary_value is not None and not isinstance(summary_value, str):
        # clean() would str() this into the PR body, credentials included.
        raise Refused("verdict summary must be a string")
    if isinstance(summary_value, str):
        refuse_credential_text(summary_value, "verdict summary")
    fixtures = [f"tests/{stem}/positive/001.json", f"tests/{stem}/negative/001.json"]

    staged: dict[str, bytes] = {}
    for rel in (rule_rel, *fixtures):
        dest = repo / rel
        if dest.exists() or dest.is_symlink():
            raise Refused(f"{rel} already exists: a draft adds a detection, it never replaces one")
        staged[rel] = plain_file(draft / "files" / rel, draft, MAX_RULE_BYTES).read_bytes()
        if SECRET_SHAPES.search(staged[rel].decode("utf-8", "replace")):
            raise Refused(f"{rel} carries a credential-shaped value; use a documentation example")

    rule_id = check_rule(staged[rule_rel], corpus_rule_ids(repo))
    for rel in fixtures:
        try:
            event = json.loads(staged[rel])
        except ValueError as exc:
            raise Refused(f"fixture {rel} is not valid JSON ({exc})") from exc
        if not isinstance(event, dict):
            raise Refused(f"fixture {rel} is not a JSON object")
    bindings = with_shadow_binding(repo, rule_id)

    paths = sorted([*staged, BINDINGS])
    written: list[Path] = []
    created_dirs: list[Path] = []
    bindings_path = repo / BINDINGS
    try:
        original_bindings = bindings_path.read_bytes()
    except OSError:
        original_bindings = None
    bindings_written = False
    try:
        for rel, data in staged.items():
            dest = repo / rel
            _ensure_parent(dest.parent, created_dirs, repo)
            written.append(dest)
            try:
                with dest.open("xb") as handle:  # exclusive: never through a path that appeared meanwhile
                    handle.write(data)
            except FileExistsError:
                written.remove(dest)
                raise Refused(f"{rel} already exists: a draft adds a detection, it never replaces one") from None
            except OSError as exc:
                raise Refused(f"could not write {rel} ({exc})") from exc
        bindings_written = True
        try:
            bindings_path.write_bytes(bindings)
        except OSError as exc:
            raise Refused(f"could not write {BINDINGS} ({exc})") from exc
        require_exact_changes(repo, paths)
    except BaseException:
        # A failure halfway must not leave a partial admission behind.
        _rollback(written, created_dirs)
        if bindings_written:
            with contextlib.suppress(OSError):
                if original_bindings is not None:
                    bindings_path.write_bytes(original_bindings)
                else:
                    bindings_path.unlink(missing_ok=True)
        raise
    return {"stem": stem, "rule_path": rule_rel, "paths": paths,
            "summary": clean(verdict.get("summary"))}


def require_exact_changes(repo: Path, paths: list[str]) -> None:
    """The checkout differs from HEAD by exactly `paths`.

    A path git ignores would be dropped by `git add` without a word, and a
    path outside the list would be one nobody validated.
    """
    status = git(repo, "status", "--porcelain", "--no-renames", "--untracked-files=all")
    changed = {line[3:] for line in status.splitlines()}
    if changed != set(paths):
        raise Refused(f"checkout differs from the admitted paths: {sorted(changed ^ set(paths))}")


# --- intake -----------------------------------------------------------------


def bounded_strings(value: object, name: str) -> list[str]:
    if not isinstance(value, list) or len(value) > MAX_LIST_ITEMS:
        raise Refused(f"'{name}' must be a list of at most {MAX_LIST_ITEMS} strings")
    if not all(isinstance(v, str) and len(v) <= MAX_ITEM_CHARS for v in value):
        raise Refused(f"'{name}' entries must be strings of at most {MAX_ITEM_CHARS} characters")
    return value


def item_text(item: dict[str, Any]) -> str:
    """Every string the source gave for an item: what an indicator may be quoted from."""
    return "\n".join(str(v) for v in item.values() if isinstance(v, str)).lower()


def admit_drop(drop: object, known: dict[str, dict[str, Any]], seen: set[str]) -> dict[str, Any]:
    """One intel drop in the org schema. Identity and references come from the fetched item."""
    if not isinstance(drop, dict):
        raise Refused("not an object")
    drop_id = str(drop.get("id"))
    if drop_id not in known:
        raise Refused(f"id {drop.get('id')!r} is not a fetched item")
    if drop_id in seen:
        raise Refused("duplicate drop for one item")
    seen.add(drop_id)
    summary = drop.get("summary")
    if not isinstance(summary, str) or not summary.strip() or len(summary) > MAX_SUMMARY_CHARS:
        raise Refused(f"'summary' must be a non-empty string of at most {MAX_SUMMARY_CHARS} characters")
    if re.search(r"[\x00-\x08\x0b-\x1f\x7f]", summary):
        raise Refused("'summary' carries control characters")
    refuse_credential_text(summary, "'summary'")
    techniques = bounded_strings(drop.get("techniques"), "techniques")
    if not all(TECHNIQUE_ID_RE.fullmatch(t) for t in techniques):
        raise Refused("techniques must be ATT&CK ids (T1059 or T1059.004)")
    item = known[drop_id]
    indicators = bounded_strings(drop.get("indicators", []), "indicators")
    source_text = item_text(item)
    invented = [i for i in indicators if not i.strip() or i.lower() not in source_text]
    if invented:
        raise Refused(f"indicators not present in the fetched item: {invented[:3]!r}")
    if drop.get("sample_events", []) != []:
        raise Refused("'sample_events' must be empty: the source carries no events")
    context_only = drop.get("context_only", not indicators)
    if not isinstance(context_only, bool):
        raise Refused("'context_only' must be true or false")
    return {
        "id": item["id"],
        "source": item["source"],
        "summary": summary,
        "techniques": techniques,
        "indicators": indicators,
        "sample_events": [],
        "references": item.get("references", []),
        # No literal indicator means nothing a detection could match, whatever the model says.
        "context_only": context_only or not indicators,
    }


def admit_intake(items_path: Path, drops_path: Path, repo: Path, today: str) -> list[str]:
    """Write one `intel/<today>-<slug>.json` per admitted drop; return the paths written.

    `items_path` is the fetch job's own output (the workflow checks its digest);
    `drops_path` is the model's.
    """
    known = {str(item["id"]): item for item in json.loads(items_path.read_text())}
    payload = untrusted_json(drops_path, drops_path.parent)
    drops = payload.get("drops") if isinstance(payload, dict) else None
    if not isinstance(drops, list):
        raise Refused("drops.json carries no drops list")
    seen: set[str] = set()
    admitted = []
    for drop in drops:
        try:
            admitted.append(admit_drop(drop, known, seen))
        except Refused as exc:
            raise Refused(f"refused drop {drop!r:.120}: {exc}") from exc
    # Stage every write first (destinations checked for all drops), then write.
    # Staging cannot make the write loop atomic against a concurrent writer
    # or a mid-loop failure, so a failure rolls back the files this run wrote
    # (never a file another writer created) to leave the checkout as found.
    staged: list[tuple[Path, str, bytes]] = []
    staged_rels: set[str] = set()
    for drop in admitted:
        slug = re.sub(r"[^a-z0-9]+", "-", str(drop["id"]).lower()).strip("-")
        if not slug:
            raise Refused(f"drop id {drop['id']!r} produces an empty intel slug")
        rel = f"intel/{today}-{slug}.json"
        if rel in staged_rels:
            raise Refused(f"{rel} is the destination of two drops")
        staged_rels.add(rel)
        dest = repo / rel
        if dest.exists() or dest.is_symlink():
            raise Refused(f"{rel} already exists")
        staged.append((dest, rel, (json.dumps(drop, indent=2) + "\n").encode()))
    written: list[str] = []
    written_paths: list[Path] = []
    created_dirs: list[Path] = []
    try:
        for dest, rel, payload in staged:
            _ensure_parent(dest.parent, created_dirs, repo)
            written_paths.append(dest)
            try:
                with dest.open("xb") as handle:  # exclusive: never through a path that appeared meanwhile
                    handle.write(payload)
            except FileExistsError:
                written_paths.remove(dest)
                raise Refused(f"{rel} already exists") from None
            except OSError as exc:
                raise Refused(f"could not write {rel} ({exc})") from exc
            written.append(rel)
        require_exact_changes(repo, written)
    except BaseException:
        _rollback(written_paths, created_dirs)
        raise
    return written


# --- tune -------------------------------------------------------------------


def build_tune_report(clusters_path: Path, proposals_path: Path | None, threshold: float) -> str:
    """The tune issue body. Counts come from the cluster job; proposals are model text."""
    data = json.loads(clusters_path.read_text())
    if not isinstance(data, dict) or not isinstance(data.get("clusters"), list):
        raise Refused("clusters file is not a clusters object")
    clusters = data["clusters"]
    def _numeric(entry: dict, field: str) -> bool:
        value = entry.get(field)
        return isinstance(value, (int, float)) and not isinstance(value, bool)

    for entry in clusters:
        # alerts/false_positive drive eligibility and must be present. The
        # producer (.github/workflows/detection-tune.yml) always emits
        # true_positive, but older files may omit it: default it to 0
        # instead of breaking the report, while a present non-numeric
        # value is still malformed.
        if not isinstance(entry, dict) or not isinstance(entry.get("rule_id"), str) or any(
            not _numeric(entry, field) for field in ("alerts", "false_positive")
        ) or ("true_positive" in entry and not _numeric(entry, "true_positive")):
            raise Refused(f"cluster entry malformed: {str(entry)[:80]!r}")
    eligible = {c["rule_id"] for c in clusters if c["false_positive"] >= threshold}
    proposals = []
    if proposals_path is not None:
        payload = untrusted_json(proposals_path, proposals_path.parent)
        drafted = payload.get("proposals") if isinstance(payload, dict) else None
        open_rules = set(eligible)
        for p in drafted if isinstance(drafted, list) else []:
            # One proposal per rule, and only for a rule that crossed the threshold.
            if isinstance(p, dict) and p.get("rule_id") in open_rules:
                open_rules.discard(p["rule_id"])
                proposals.append({k: clean(p.get(k)) for k in PROPOSAL_FIELDS})
            else:
                print(f"dropped a proposal (rule under the threshold, or already proposed): {str(p)[:80]!r}")
    lines = [
        TUNE_MARKER, "## Detection tune report", "",
        "| Rule | Alerts | False-positive | True-positive |",
        "| --- | --- | --- | --- |",
    ]
    lines += [
        f"| `{c['rule_id']}` | {c['alerts']} | {c['false_positive']} | {c.get('true_positive', 0)} |"
        for c in clusters
    ]
    if proposals:
        lines += [
            "",
            "## Tuning proposals (drafts - a proposal becomes a change only as a "
            "human-merged PR that re-proves the rule's fixtures)",
            "",
        ]
        for p in proposals:
            lines += [
                f"### `{p['rule_id']}`", "",
                f"- Mechanism: {p['mechanism']}",
                f"- Proposed change: {p['change']}",
                f"- Blinding risk: {p['risk']}", "",
            ]
    elif eligible:
        lines += ["", f"{len(eligible)} rule(s) crossed the false-positive threshold; no usable proposal was drafted."]
    else:
        lines += ["", "No rule crossed the false-positive threshold this cycle."]
    if data.get("truncated"):
        lines += ["", "> The alert list hit the 200-issue cap: counts are a lower bound."]
    return "\n".join(lines) + "\n"


# --- CLI --------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    sub = parser.add_subparsers(dest="command", required=True)
    author = sub.add_parser("author", help="admit a drafted detection into a clean checkout")
    author.add_argument("--draft", type=Path, required=True, help="downloaded artifact directory")
    author.add_argument("--repo", type=Path, required=True, help="clean detections checkout")
    author.add_argument("--out", type=Path, required=True, help="where to write the admitted summary JSON")
    intake = sub.add_parser("intake", help="admit mapped intel drops into a clean checkout")
    intake.add_argument("--items", type=Path, required=True, help="the fetch job's new-items.json")
    intake.add_argument("--drops", type=Path, required=True, help="the model job's drops.json")
    intake.add_argument("--repo", type=Path, required=True, help="clean detections checkout")
    intake.add_argument("--date", required=True, help="YYYY-MM-DD prefix for the drop files")
    intake.add_argument("--out", type=Path, required=True, help="where to write the admitted paths JSON")
    tune = sub.add_parser("tune", help="build the tune report body")
    tune.add_argument("--clusters", type=Path, required=True, help="the cluster job's clusters.json")
    tune.add_argument("--proposals", type=Path, help="the model job's proposals.json, if it ran")
    tune.add_argument("--threshold", type=float, required=True)
    tune.add_argument("--out", type=Path, required=True, help="where to write the issue body")
    args = parser.parse_args(argv)
    try:
        if args.command == "author":
            admitted = admit_author(args.draft, args.repo)
            args.out.write_text(json.dumps(admitted, indent=2) + "\n")
            print(f"draft admitted: {admitted['rule_path']}")
        elif args.command == "intake":
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", args.date):
                parser.error("--date must be YYYY-MM-DD")
            written = admit_intake(args.items, args.drops, args.repo, args.date)
            args.out.write_text(json.dumps({"paths": written}, indent=2) + "\n")
            print(f"{len(written)} drop(s) admitted")
        else:
            args.out.write_text(build_tune_report(args.clusters, args.proposals, args.threshold))
            print("report built")
    except Refused as exc:
        print(f"refused: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
