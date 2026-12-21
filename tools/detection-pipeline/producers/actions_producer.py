#!/usr/bin/env python3
"""GitHub Actions runs -> evaluator inbox producer (the estate-signal source).

Turns completed workflow runs into events (docs/dac/event-schema.md) so the
estate-signal packs can see the estate's own machinery fail: review-leg
outages and CI failure bursts. Uses `gh` (already authenticated on the
host); one `gh run list` call per repository.

  actions_producer.py --inbox /var/lib/detections-evaluator/events.jsonl \
      --repos swcstudiospace/.github,swcstudiospace/detections

`--input FILE` replays a JSON object {"org/repo": [<gh run list entries>]}.
Stdlib only.
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import inbox as inbox_mod  # noqa: E402

RUN_FIELDS = "databaseId,workflowName,name,conclusion,status,headBranch,headSha,event,updatedAt,url,attempt"


def convert(run, repo):
    """One `gh run list` entry -> an event dict, or None for a run that has not finished."""
    if not isinstance(run, dict) or run.get("status") != "completed" or not run.get("conclusion"):
        return None
    stamp = inbox_mod.parse_ts(run.get("updatedAt"))
    if stamp is None or run.get("databaseId") is None:
        return None
    org, _, name = repo.partition("/")
    workflow = run.get("workflowName") or run.get("name") or "unknown"
    branch = run.get("headBranch")
    message = f"{workflow} {run['conclusion']} on {repo}@{branch}" if branch else f"{workflow} {run['conclusion']} on {repo}"
    event = {
        "timestamp": inbox_mod.iso(stamp),
        "event_id": f"actions:{repo}:{run['databaseId']}:{run.get('attempt') or 1}",
        "source": "github_actions",
        "host": "github",
        "org": org,
        "repo": name,
        "workflow": workflow,
        "conclusion": run["conclusion"],
        "branch": branch,
        "head_sha": run.get("headSha"),
        "trigger": run.get("event"),
        "run_id": run["databaseId"],
        "run_url": run.get("url"),
        "message": message,
    }
    return {key: value for key, value in event.items() if value is not None}


def fetch(repo, limit):
    cmd = ["gh", "run", "list", "-R", repo, "--limit", str(limit), "--json", RUN_FIELDS]
    done = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if done.returncode != 0:
        raise RuntimeError(f"gh run list -R {repo} exited {done.returncode}: {done.stderr.strip()[:200]}")
    return json.loads(done.stdout)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--inbox", type=Path, required=True)
    ap.add_argument("--repos", default="", help="comma-separated org/repo list")
    ap.add_argument("--limit", type=int, default=50, help="runs read per repository")
    ap.add_argument("--retain-hours", type=float, default=168)
    ap.add_argument("--input", type=Path, help="replay {repo: [runs]} JSON instead of calling gh")
    args = ap.parse_args(argv)
    failed = 0
    if args.input:
        by_repo = json.loads(args.input.read_text())
    else:
        repos = [r for r in args.repos.split(",") if r]
        if not repos:
            print("::error::no --repos given and no --input")
            return 2
        by_repo = {}
        for repo in repos:
            try:
                by_repo[repo] = fetch(repo, args.limit)
            except (RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
                # One unreachable repository must not blind the others.
                print(f"::error::{exc}")
                failed += 1
    events = [e for repo, runs in by_repo.items() for run in runs if (e := convert(run, repo))]
    appended, trimmed = inbox_mod.append_events(args.inbox, events, args.retain_hours)
    print(f"repos={len(by_repo)} runs_seen={sum(len(r) for r in by_repo.values())} appended={appended} trimmed={trimmed}")
    return 1 if failed else 0  # the reachable repos were still ingested; the exit code carries the blind spot


if __name__ == "__main__":
    sys.exit(main())
