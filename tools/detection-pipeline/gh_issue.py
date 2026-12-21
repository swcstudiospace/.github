#!/usr/bin/env python3
"""One GitHub issue per subject, kept current: the estate's notification channel.

The dead-man check and the soak report both report through an issue in the
detections repository. An issue is identified by an HTML-comment marker in
its body, so a rerun edits the open issue instead of filing another.

Everything goes through the `gh` CLI the host is already signed in with; no
token is read, stored or passed by this module.
"""
from __future__ import annotations

import json
import subprocess
from collections.abc import Callable

Runner = Callable[[list[str]], str]
GH_TIMEOUT_SECONDS = 60


def run_gh(argv: list[str]) -> str:
    """Run `gh <argv>`; return stdout. Raises CalledProcessError or TimeoutExpired."""
    return subprocess.run(
        ["gh", *argv], text=True, capture_output=True, check=True, timeout=GH_TIMEOUT_SECONDS
    ).stdout


def find_open(repo: str, marker: str, label: str, *, run: Runner = run_gh) -> int | None:
    """Number of the open issue labelled `label` whose body carries `marker`, oldest first."""
    listed = run(["issue", "list", "--repo", repo, "--label", label, "--state", "open",
                  "--limit", "100", "--json", "number,body"])
    numbers = sorted(i["number"] for i in json.loads(listed) if marker in (i.get("body") or ""))
    return numbers[0] if numbers else None


def upsert(repo: str, marker: str, title: str, body: str, label: str, *, run: Runner = run_gh) -> int:
    """Create the issue for `marker`, or replace the body of the open one. Returns its number.

    `body` must contain `marker`: it is how the next run finds this issue.
    """
    if marker not in body:
        raise ValueError("issue body must carry its marker")
    run(["label", "create", label, "--repo", repo, "--force"])
    number = find_open(repo, marker, label, run=run)
    if number is not None:
        run(["issue", "edit", str(number), "--repo", repo, "--body", body])
        return number
    url = run(["issue", "create", "--repo", repo, "--title", title, "--label", label, "--body", body])
    return int(url.strip().rsplit("/", 1)[-1])


def comment(repo: str, number: int, body: str, *, run: Runner = run_gh) -> None:
    run(["issue", "comment", str(number), "--repo", repo, "--body", body])


def close(repo: str, number: int, reason: str, *, run: Runner = run_gh) -> None:
    """Close the issue, leaving `reason` as its last comment."""
    run(["issue", "close", str(number), "--repo", repo, "--comment", reason])
