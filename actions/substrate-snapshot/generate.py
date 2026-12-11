#!/usr/bin/env python3
"""Repo-scoped Substrate snapshot generator (stdlib only).

Wave 3 W3b, programme P-SPE-21 (SPE-47514). See
docs/transport-decision-w3.md for the transport decision this
implements: Substrate is NOT reachable live from a GitHub-hosted
runner (FORENSIC-W3 s5, probe run 48714289293), so the boot pipeline
consumes a repo-scoped snapshot instead. A snapshot is data carried
as a run artefact / checked-in generated file -- it is never a live
connection, and the consumer (ultrathink PR #506,
src/ship/boot/pipeline.ts) stamps substrate.mode=snapshot in every
boot manifest.

Inputs: a repo identifier plus an allowlisted source set -- a
directory of repo-scoped memory items for THAT repo only:

  * *.json files: a list of item objects (or one object), each
    {"type": ..., "content": ..., "source": ...} with optional
    extra fields (review outcomes may carry pr / score / note).
  * *.md files: first line "type: <tag>", optional second line
    "source: <ref>", remaining lines are the content.

Allowlist (enforced, fail-closed): item types are exactly
  decision | convention | review-outcome
Any other type ABORTS generation naming the item. Any item whose
content matches a credential-shaped pattern (the boot-config
pattern discipline: secret markers + credential regexes) ABORTS
generation naming the item -- a snapshot is inspectable by design
and must never carry a credential.

Output: ONE pretty-printed JSON snapshot in the exact shape the
PR #506 consumer reads:

  {"repo", "generatedAt", "decisions", "conventions",
   "priorReviewOutcomes", "contentHash"}

decisions / conventions entries are {"content", "source"};
priorReviewOutcomes entries are {"content", "source", ...extras}.
contentHash is the sha256 of the canonical JSON of every other
field, so tampering is detectable by validate.py.
"""
import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

ALLOWED_TYPES = ("decision", "convention", "review-outcome")
TYPE_TO_FIELD = {
    "decision": "decisions",
    "convention": "conventions",
    "review-outcome": "priorReviewOutcomes",
}

# Credential-shaped patterns: the boot-config marker discipline
# (actions/boot-config/resolve.py SECRET_SHAPED_MARKERS) plus
# credential-assignment / token regexes.
SECRET_MARKERS = (
    "-----BEGIN", "ghp_", "gho_", "github_pat_", "sk-live",
    "sk-proj-", "AKIA", "xoxb-", "xoxp-",
)
SECRET_REGEXES = (
    re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{8,}"),
    re.compile(r"(?i)\b(api[_-]?key|secret|token|password|passwd)"
               r"\s*[:=]\s*\S{4,}"),
    re.compile(r"\b[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{10,}"
               r"\.[A-Za-z0-9_\-]{10,}\b"),  # JWT shape
)


class SnapshotError(Exception):
    pass


def item_label(item, origin):
    return (f"item from {origin}: type={item.get('type')!r} "
            f"content={str(item.get('content', ''))[:60]!r}")


def check_content(item, origin):
    content = item.get("content")
    if not isinstance(content, str) or not content.strip():
        raise SnapshotError(
            f"{item_label(item, origin)}: content must be a "
            f"non-empty string")
    for marker in SECRET_MARKERS:
        if marker in content:
            raise SnapshotError(
                f"{item_label(item, origin)}: content matches "
                f"credential-shaped marker {marker!r}; generation "
                f"aborted")
    for rx in SECRET_REGEXES:
        if rx.search(content):
            raise SnapshotError(
                f"{item_label(item, origin)}: content matches "
                f"credential-shaped pattern {rx.pattern!r}; "
                f"generation aborted")


def load_items(sources_dir):
    items = []
    paths = sorted(Path(sources_dir).iterdir())
    if not paths:
        raise SnapshotError(f"sources directory {sources_dir} is empty")
    for path in paths:
        if path.suffix == ".json":
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise SnapshotError(f"{path.name}: unreadable JSON: {exc}")
            entries = data if isinstance(data, list) else [data]
            for i, entry in enumerate(entries):
                if not isinstance(entry, dict):
                    raise SnapshotError(
                        f"{path.name}[{i}]: item must be an object")
                entry = dict(entry)
                entry.setdefault("source", path.name)
                items.append((entry, f"{path.name}[{i}]"))
        elif path.suffix == ".md":
            lines = path.read_text(encoding="utf-8").splitlines()
            if not lines or not lines[0].startswith("type:"):
                raise SnapshotError(
                    f"{path.name}: markdown item must start with "
                    f"'type: <tag>'")
            item = {"type": lines[0][len("type:"):].strip(),
                    "source": path.name}
            body = lines[1:]
            if body and body[0].startswith("source:"):
                item["source"] = body[0][len("source:"):].strip()
                body = body[1:]
            item["content"] = "\n".join(body).strip()
            items.append((item, path.name))
        else:
            raise SnapshotError(
                f"{path.name}: unsupported source file type "
                f"{path.suffix!r} (only .json and .md are allowlisted)")
    return items


def build_snapshot(repo, sources_dir, generated_at=None):
    grouped = {"decisions": [], "conventions": [],
               "priorReviewOutcomes": []}
    for item, origin in load_items(sources_dir):
        itype = item.get("type")
        if itype not in ALLOWED_TYPES:
            raise SnapshotError(
                f"{item_label(item, origin)}: type {itype!r} is not "
                f"in the allowlist {list(ALLOWED_TYPES)}; generation "
                f"aborted")
        check_content(item, origin)
        entry = {"content": item["content"],
                 "source": item.get("source", origin)}
        for key, value in item.items():
            if key not in ("type", "content", "source"):
                entry[key] = value
        grouped[TYPE_TO_FIELD[itype]].append(entry)
    stamp = generated_at or datetime.now(timezone.utc)
    snapshot = {
        "repo": repo,
        "generatedAt": stamp.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        **grouped,
    }
    snapshot["contentHash"] = content_hash(snapshot)
    return snapshot


def canonical(snapshot_without_hash):
    return json.dumps(snapshot_without_hash, sort_keys=True,
                      separators=(",", ":"), ensure_ascii=False)


def content_hash(snapshot):
    body = {k: v for k, v in snapshot.items() if k != "contentHash"}
    return hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", required=True,
                    help="repo identifier, e.g. swcstudiospace/katalyst")
    ap.add_argument("--sources", required=True,
                    help="directory of allowlisted source items")
    ap.add_argument("--out", required=True, help="snapshot JSON path")
    ap.add_argument("--generated-at", default=None,
                    help="ISO timestamp override (tests); default now UTC")
    args = ap.parse_args(argv)
    stamp = None
    if args.generated_at:
        stamp = datetime.fromisoformat(
            args.generated_at.replace("Z", "+00:00"))
    try:
        snapshot = build_snapshot(args.repo, args.sources, stamp)
    except SnapshotError as exc:
        print(f"snapshot generation aborted: {exc}", file=sys.stderr)
        return 1
    Path(args.out).write_text(
        json.dumps(snapshot, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8")
    print(f"wrote {args.out}: repo={snapshot['repo']} "
          f"decisions={len(snapshot['decisions'])} "
          f"conventions={len(snapshot['conventions'])} "
          f"priorReviewOutcomes={len(snapshot['priorReviewOutcomes'])} "
          f"contentHash={snapshot['contentHash']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
