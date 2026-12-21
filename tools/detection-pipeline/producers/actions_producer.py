#!/usr/bin/env python3
"""GitHub Actions runs -> evaluator inbox producer (the estate-signal source).

Turns completed workflow runs into events (docs/dac/event-schema.md) so the
estate-signal packs can see the estate's own machinery fail: review-leg
outages and CI failure bursts. Uses `gh` (already authenticated on the
host).

Each poll reads a repository's runs newest first, back to the resume point the
previous poll stored: the oldest run that was still unfinished, or else the
newest run. A busy hour is therefore read in full, and a run that finishes
late is read again. `--max-runs` bounds a poll; when it is reached before the
resume point, one `producer_overflow` event records the gap and the exit code is 1.

  actions_producer.py --inbox /var/lib/detections-evaluator/events.jsonl \
      --repos swcstudiospace/.github,swcstudiospace/detections

`--input FILE` replays a JSON object {"org/repo": [<gh run list entries>]}.
Stdlib only.
"""

import argparse
import json
import subprocess
import sys
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import inbox as inbox_mod

# No `attempt`: field availability varies by gh version (the installed gh rejects
# unknown fields and exits 1); event identity falls back to attempt 1 below.
RUN_FIELDS = ("databaseId,workflowName,workflowDatabaseId,name,conclusion,status,headBranch,headSha,event,"
              "updatedAt,url")


def convert(run: Any, repo: str) -> dict[str, Any] | None:
    """One `gh run list` entry -> an event dict, or None for a run that has not finished."""
    if not isinstance(run, dict) or run.get("status") != "completed" or not run.get("conclusion"):
        return None
    stamp = inbox_mod.parse_ts(run.get("updatedAt"))
    if stamp is None or run.get("databaseId") is None:
        return None
    org, _, name = repo.partition("/")
    workflow = run.get("workflowName") or run.get("name") or "unknown"
    branch = run.get("headBranch")
    event = {
        "timestamp": inbox_mod.iso(stamp),
        "event_id": f"actions:{repo}:{run['databaseId']}:{run.get('attempt') or 1}",
        "source": "github_actions",
        "host": "github",
        "org": org,
        "repo": name,
        "workflow": workflow,
        # The display name is free text any workflow file can claim; the id is GitHub's.
        "workflow_id": run.get("workflowDatabaseId"),
        "conclusion": run["conclusion"],
        "branch": branch,
        "head_sha": run.get("headSha"),
        "trigger": run.get("event"),
        "run_id": run["databaseId"],
        "run_url": run.get("url"),
        "message": f"{workflow} {run['conclusion']} on {repo}@{branch}",
    }
    return {key: value for key, value in event.items() if value is not None}


def fetch(repo: str, limit: int) -> list[Any]:
    """The newest `limit` runs of `repo`, newest first."""
    cmd = [inbox_mod.system_binary("gh"), "run", "list", "-R", repo, "--limit", str(limit), "--json", RUN_FIELDS]
    done = subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=False)
    if done.returncode != 0:
        raise RuntimeError(f"gh run list -R {repo} exited {done.returncode}: {done.stderr.strip()[:200]}")
    return json.loads(done.stdout)


def run_ids(runs: Iterable[Any]) -> list[int]:
    return [run["databaseId"] for run in runs if isinstance(run, dict) and isinstance(run.get("databaseId"), int)]


def fetch_since(repo: str, resume_id: int | None, page: int, cap: int) -> tuple[list[Any], bool]:
    """Runs of `repo`, newest first, reaching back to `resume_id`. Returns (runs, overflowed).

    `gh run list` cannot start from a run id, so the window is widened (page, 2 x page, ...)
    until it contains `resume_id`, the repository has no older runs, or `cap` runs were read.
    Only the last is an overflow: runs older than the window and newer than `resume_id`
    were not read. Without a resume point (the first poll) one page is read.
    """
    limit = min(page, cap)
    while True:
        runs = fetch(repo, limit)
        ids = run_ids(runs)
        if resume_id is None or len(runs) < limit or (ids and min(ids) <= resume_id):
            return runs, False
        if limit >= cap:
            return runs, True
        limit = min(limit * 2, cap)


def resume_point(runs: Sequence[Any]) -> int | None:
    """The run id the next poll must reach back to: the oldest run still unfinished, else the newest run."""
    unfinished = run_ids(run for run in runs if isinstance(run, dict) and run.get("status") != "completed")
    return min(unfinished) if unfinished else max(run_ids(runs), default=None)


def positive(value: str) -> int:
    count = int(value)
    if count < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return count


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--inbox", type=Path, required=True)
    ap.add_argument("--repos", default="", help="comma-separated org/repo list")
    ap.add_argument("--limit", type=positive, default=100,
                    help="runs read per repository before reading further back for the resume point")
    ap.add_argument("--max-runs", type=positive, default=1000,
                    help="hard cap on runs read per repository per poll; reaching it is a producer_overflow")
    ap.add_argument("--cursor-file", type=Path,
                    help="per-repository resume points (default: actions.cursor next to the inbox)")
    ap.add_argument("--retain-hours", type=float, default=168)
    ap.add_argument("--input", type=Path, help="replay {repo: [runs]} JSON instead of calling gh")
    args = ap.parse_args(argv)
    if args.input:  # a replay says nothing about where the live poll stands: the cursor is neither read nor written
        by_repo = json.loads(args.input.read_text())
        events = [e for repo, runs in by_repo.items() for run in runs if (e := convert(run, repo))]
        appended, trimmed = inbox_mod.append_events(args.inbox, events, args.retain_hours)
        runs_seen = sum(len(runs) for runs in by_repo.values())
        print(f"repos={len(by_repo)} runs_seen={runs_seen} appended={appended} trimmed={trimmed}")
        return 0
    repos = [r for r in args.repos.split(",") if r]
    if not repos:
        print("::error::no --repos given and no --input")
        return 2
    cursor_file = args.cursor_file or args.inbox.with_name("actions.cursor")
    resume: dict[str, int] = json.loads(cursor_file.read_text()) if cursor_file.is_file() else {}
    blind = polled = runs_seen = appended = trimmed = 0
    for repo in repos:
        resume_id = resume.get(repo)
        try:
            runs, overflowed = fetch_since(repo, resume_id, args.limit, args.max_runs)
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
            # One unreachable repository must not blind the others.
            print(f"::error::{exc}")
            blind += 1
            continue
        events = [e for run in runs if (e := convert(run, repo))]
        if overflowed:
            oldest = min(run_ids(runs), default=None)
            print(
    f"::error::{repo}: more than {args.max_runs} runs since run {resume_id}; "
    "the older ones were not read")
            blind += 1
            org, _, name = repo.partition("/")
            events.append(inbox_mod.overflow_event(
                "github_actions",
                f"actions:overflow:{repo}:{resume_id}",
                f"more than {args.max_runs} runs on {repo} since run {resume_id}; "
f"runs older than {oldest} were not read",
                host="github",
                org=org,
                repo=name,
                limit=args.max_runs,
                last_seen_run_id=resume_id,
                oldest_fetched_run_id=oldest,
            ))
        # Written per repository: a slow or failing later repository cannot cost this one its events.
        added, cut = inbox_mod.append_events(args.inbox, events, args.retain_hours)
        point = resume_point(runs)
        if point is not None:  # only after the inbox write: a failed write re-reads, never skips
            resume[repo] = point
            inbox_mod.atomic_write(cursor_file, json.dumps(resume, sort_keys=True) + "\n")
        polled += 1
        runs_seen += len(runs)
        appended += added
        trimmed += cut
    print(f"repos={polled} runs_seen={runs_seen} appended={appended} trimmed={trimmed}")
    return 1 if blind else 0  # the reachable runs were still ingested; the exit code carries the blind spot


if __name__ == "__main__":
    sys.exit(main())
