#!/usr/bin/env python3
"""Deterministic half of the CI first responder: check the verdict, then act once.

The model classifies; this module decides what may happen. A run is re-run at
most once, judged from the run's own attempt counter, and every GitHub write
is checked so that a lost handoff fails the job.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

MARKER = "<!-- muse-ci-first-responder -->"
LABEL = "muse:session-lane"
CLASSES = ("flake", "infra", "real", "external")
ACTIONS = ("rerun", "session-lane", "report")
KEYS = ("class", "diagnosis", "evidence_lines", "action")

Runner = Callable[[list[str]], "subprocess.CompletedProcess[str]"]


def run_command(argv: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, text=True, capture_output=True, check=False)


def _verdict_object(raw: str) -> dict[str, Any]:
    """The one JSON object in the model output that has every verdict key."""
    decoder = json.JSONDecoder()
    found: list[dict[str, Any]] = []
    start = raw.find("{")
    while start >= 0:
        try:
            value, end = decoder.raw_decode(raw, start)
        except ValueError:
            end = start + 1
        else:
            # A model may print its verdict twice; only differing ones are ambiguous.
            if isinstance(value, dict) and all(key in value for key in KEYS) and value not in found:
                found.append(value)
        start = raw.find("{", end)
    if len(found) != 1:
        raise ValueError(f"expected one verdict object with keys {', '.join(KEYS)}, found {len(found)}")
    return found[0]


def _inert(text: object) -> str:
    """Model text echoes the failed log: it must not open an HTML comment or forge the marker."""
    return str(text).replace("<!--", "&lt;!--")


def validate(raw: str, run_attempt: int) -> dict[str, Any]:
    """Parse the model verdict and apply the rerun guardrails. Raises ValueError."""
    verdict = _verdict_object(raw)
    if verdict["class"] not in CLASSES:
        raise ValueError("invalid class")
    if verdict["action"] not in ACTIONS:
        raise ValueError("invalid action")
    if not isinstance(verdict["evidence_lines"], list):
        raise ValueError("evidence_lines must be a list")
    if verdict["action"] == "rerun":
        held = ""
        if verdict["class"] != "flake":
            held = "rerun downgraded to report: rerun is flake-only"
        elif run_attempt > 1:
            held = f"held: this run was already re-run (attempt {run_attempt}), so a person takes it from here"
        if held:
            verdict["action"] = "report"
            verdict["diagnosis"] = f"{verdict['diagnosis']} [det: {held}]"
    return verdict


def dispose(verdict: dict[str, Any], *, repo: str, run_id: str, run_attempt: int, pr_number: int,
            run: Runner = run_command) -> tuple[dict[str, Any], list[str]]:
    """Carry out the verdict. Returns the outcome record and every write that failed."""
    failures: list[str] = []

    def call(*argv: str) -> str | None:
        result = run(["gh", *argv])
        if result.returncode != 0:
            failures.append(f"gh {' '.join(argv[:3])} (rc={result.returncode}): {result.stderr.strip()}")
            return None
        return result.stdout

    # One code span per entry: no newline or backtick may end it early.
    evidence = "\n".join("- `" + _inert(" ".join(str(line).split()).replace("`", "'")) + "`"
                         for line in verdict["evidence_lines"])
    body = (f"{MARKER}\n## CI first responder\n\nClass: **{verdict['class']}** — action: **{verdict['action']}** "
            f"(run attempt {run_attempt})\n\n{_inert(verdict['diagnosis'])}\n\nEvidence:\n{evidence}\n")
    outcome: dict[str, Any] = {"class": verdict["class"], "action": verdict["action"],
                               "run_attempt": run_attempt, "rerun_run_id": None}
    if pr_number:
        # REST ids (PATCH needs them), matched on the full marker so a user
        # comment that merely names the responder is never edited.
        found = call("api", "--paginate", f"repos/{repo}/issues/{pr_number}/comments",
                     "--jq", f'.[] | select(.body | contains("{MARKER}")) | .id')
        ids = (found or "").split()
        if found is None:
            written = None  # the sticky comment may exist: fail the job rather than post a second one
        elif ids:
            written = call("api", "--method", "PATCH", f"repos/{repo}/issues/comments/{ids[0]}", "-f", f"body={body}")
        else:
            written = call("pr", "comment", str(pr_number), "--body", body)
        if written is not None:
            outcome["diagnosis_comment"] = "pr"
    title = f"(run {run_id}): {verdict['class']}"
    if verdict["action"] == "rerun":
        if call("run", "rerun", run_id, "--failed") is not None:
            outcome["rerun_run_id"] = run_id
    elif verdict["action"] == "session-lane":
        call("label", "create", LABEL, "--force")
        if call("issue", "create", "--label", LABEL, "--title", f"CI failure {title}", "--body", body) is not None:
            outcome.setdefault("diagnosis_comment", "session-lane-issue")
    elif not pr_number and call("issue", "create", "--title", f"CI failure report {title}", "--body", body) is not None:
        outcome["diagnosis_comment"] = "issue"
    outcome["failures"] = failures
    return outcome, failures


def main() -> int:
    run_attempt = int(json.loads(Path("run-meta.json").read_text(encoding="utf-8"))["attempt"])
    invalid = False
    try:
        verdict = validate(Path("verdict-raw.txt").read_text(encoding="utf-8"), run_attempt)
    except ValueError as exc:
        print(f"invalid verdict: {exc}", file=sys.stderr)
        # Unclassifiable is still reported (never re-run or handed off), and the job stays red.
        invalid = True
        verdict = {"class": "unclassified", "action": "report", "evidence_lines": [],
                   "diagnosis": f"The model verdict could not be used: {exc}"}
    Path("verdict.json").write_text(json.dumps(verdict, indent=2), encoding="utf-8")
    outcome, failures = dispose(verdict, repo=os.environ["GITHUB_REPOSITORY"], run_id=os.environ["RUN_ID"],
                                run_attempt=run_attempt, pr_number=int(os.environ["PR_NUMBER"] or 0))
    Path("result.json").write_text(json.dumps(outcome, indent=2), encoding="utf-8")
    for failure in failures:
        print(f"::error::{failure}")
    return 1 if failures or invalid else 0


if __name__ == "__main__":
    sys.exit(main())
