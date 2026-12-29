#!/usr/bin/env python3
"""PR review escalation continuum - Runner Upgrades W5 (Plane GITHUB-1).

WHY THIS EXISTS
---------------
The estate's PR review pipeline (each repo's muse-review.yml calling the
Ultrathink driver in swcstudiospace/ultrathink) can leave a PR stuck in two
ways that nothing else notices:

  * SILENT ROUND - the review run for the PR's head completes (usually as a
    failed "Ultrathink Muse Review" check run) but no verdict comment is
    ever posted. Specimen: agent-substrate PR #551 (2026-12-27) - two failed
    review check runs, the only bot comment was the KB-pack note, and the PR
    merged with nothing ever escalating.
  * NON-CONVERGENCE - review rounds accumulate (the verdict comment's
    review-continuum block records them) without the score ever reaching
    the 5/5 gate, and the PR just sits. The driver's own escalation only
    ever handed the PR to a surface; it never escalated the tier.

This engine is the escalation continuum the W5 design specifies: a
scheduled sweep over the estate's reviewed repos that detects both
conditions from the GitHub API and escalates automatically to a more
capable reviewer/seat, with the round history attached, RECEIPTED ON THE
PR as a comment carrying the `muse-review-escalation-receipt` marker.
The tier ladder is the estate's OD-1 Option A ruling:

  level 1 -> Claude Sonnet-class reviewer seat (Session Lane)
  level 2 -> stronger OpenRouter :free tier seat (Session Lane)
  level 3 -> Super Intelligence seat (Session Lane) - PR-stall escalation

DETECTION RULES (deterministic; fixtures in tests/ are real API captures)
-------------------------------------------------------------------------
The verdict is ONE living comment per PR, posted by muse-code-review[bot]
and carrying the `muse-code-review-verdict` marker; it is updated in
place after every review. Its header carries the incumbent score and its
review-continuum block lists the rounds (`round-N held|landed (X/5, K
open)`); the muse-findings-ledger blob carries lastRound as a fallback
round count.

  silent        - at least one review check run for the current head has
                  completed with a conclusion showing the run executed
                  (failure / success / timed_out), the latest such run
                  finished longer than the grace window ago, and no
                  verdict comment was created or updated at or after that
                  run started (no verdict at all, or a stale verdict from
                  an older head). A head whose only completed review
                  checks are `action_required` never ran - that is
                  awaiting_approval, not silence.

Check runs are only counted with provenance: both estate-controlled
provenances count - the gating check posted by the muse-code-review
App and the caller workflow's github-actions job check, which carries
the run's real timing - and same-named checks from any other app are
ignored. Receipts are likewise only credited from the sweep's own
posting identities (RECEIPT_AUTHORS) and only when the marker opens
the comment, and the scheduled workflow restricts its sweep to the
sweep-repos.txt allowlist via --restrict-to-file, so neither a forged
receipt nor a dispatch input can widen or suppress escalation.
  non_converged - a fresh verdict exists, it records >= 2 rounds, and the
                  PR has not converged: incumbent score < 5 and the
                  verdict outcome is not "passed".
  converged     - incumbent score >= 5 or outcome passed (or PR merged -
                  merged PRs are out of scope; the sweep lists open PRs).
  in_flight     - a review check for the head is queued or in progress.

IDEMPOTENCE
-----------
A receipt is posted at most once per condition state:
  * silent: once per head SHA.
  * non_converged: once per round count - the PR escalates one level
    further only when MORE rounds have landed since the last receipt and
    it still has not converged.
Draft PRs are skipped. Posting failures (e.g. a read-only token on a
foreign repo) are recorded per PR and never abort the sweep.

TOKEN
-----
Reads and writes go through the `gh` CLI. The scheduled workflow posts
receipts with the REVIEW_ESCALATION_TOKEN PAT: receipts must carry the
token owner's identity to be credited on later sweeps (see
RECEIPT_AUTHORS), so every workflow run fails loudly when the secret is
absent or its login is not a credited author - the workflow token is
scoped to this repo and cannot read the swept repos at all. Manual
runs use the operator's own gh auth and identity.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from datetime import UTC, datetime

VERDICT_MARKER = "muse-code-review-verdict"
RECEIPT_MARKER = "muse-review-escalation-receipt"
REVIEW_CHECK_NAME = "Ultrathink Muse Review"
REVIEW_BOT = "muse-code-review[bot]"
REVIEW_APP = "muse-code-review"
REVIEW_CHECK_APPS = frozenset({REVIEW_APP, "github-actions"})
ESCALATED_LABEL = "review-escalated"
ESCALATED_LABEL_COLOR = "b60205"
DEFAULT_GRACE_SECONDS = 1800
IN_FLIGHT_MAX_SECONDS = 7200
CLOCK_SKEW_SECONDS = 300
GH_TIMEOUT_SECONDS = 120
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
EXECUTED_CONCLUSIONS = ("failure", "success", "timed_out")

LADDER = (
    "Claude Sonnet-class reviewer seat (Session Lane)",
    "stronger OpenRouter :free tier seat (Session Lane)",
    "Super Intelligence seat (Session Lane) - PR-stall escalation",
)

SCORE_RE = re.compile(r"\*\*Score:\*\* (\d+(?:\.\d+)?)/5")
ROUND_RE = re.compile(r"^round-(\d+) (held|landed) \((\d+(?:\.\d+)?)/5, (\d+) open\)", re.MULTILINE)
OUTCOME_RE = re.compile(r"\*\*Outcome:\*\* ([^\n]+)")
LEDGER_RE = re.compile(r"<!-- muse-findings-ledger:v2 ([A-Za-z0-9+/=]+) -->")
RECEIPT_RE = re.compile(
    r"<!-- muse-review-escalation-receipt condition=(\w+) head=([0-9a-f]+) level=(\d+) rounds=(\d+) -->"
)
# A genuine receipt comment STARTS with its marker (render_receipt puts
# it on the first line). Crediting only a marker anchored at the start
# of a credited author's comment means a marker quoted mid-comment - in
# a discussion, a disposition note, or an embedded PR title - can never
# mint a receipt (W5 review F-32).
RECEIPT_START_RE = re.compile(
    r"\A\s*<!-- muse-review-escalation-receipt condition=(\w+) head=([0-9a-f]+) level=(\d+) rounds=(\d+) -->"
)


def parse_ts(value: str) -> datetime:
    """Parse a GitHub ISO-8601 timestamp into an aware datetime.

    Malformed or missing timestamps (the API occasionally omits them on
    cancelled runs) parse to the epoch instead of raising, so one bad
    record can never crash the sweep (W5 review F-2).
    """
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return datetime(1970, 1, 1, tzinfo=UTC)
    # An offset-less timestamp parses naive; every comparison in the
    # classifier is against aware UTC datetimes (W5 review F-60).
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


@dataclass
class Round:
    number: int
    state: str
    score: float
    open_findings: int


@dataclass
class Verdict:
    score: float | None
    rounds: list[Round]
    rounds_total: int
    outcome_passed: bool
    updated_at: datetime


@dataclass
class Receipt:
    condition: str
    head: str
    level: int
    rounds: int


@dataclass
class Classification:
    kind: str
    reason: str
    verdict: Verdict | None
    receipts: list[Receipt]
    review_checks: list[dict[str, object]]


def parse_verdict(body: str, updated_at: datetime) -> Verdict:
    """Parse the living verdict comment body into a Verdict."""
    score_match = SCORE_RE.search(body)
    score = float(score_match.group(1)) if score_match else None
    rounds = [
        Round(
            number=int(m.group(1)),
            state=m.group(2),
            score=float(m.group(3)),
            open_findings=int(m.group(4)),
        )
        for m in ROUND_RE.finditer(body)
    ]
    rounds_total = len(rounds)
    ledger_match = LEDGER_RE.search(body)
    if ledger_match:
        try:
            ledger = json.loads(base64.b64decode(ledger_match.group(1)))
            # The blob is data, not a promise: it can decode to any JSON
            # type, so only a dict may be queried (W5 review F-24), and
            # a bool is not a round count even though bool subclasses
            # int (W5 review F-50).
            last_round = ledger.get("lastRound") if isinstance(ledger, dict) else None
            if isinstance(last_round, int) and not isinstance(last_round, bool):
                rounds_total = max(rounds_total, last_round)
        except (ValueError, TypeError):
            pass
    outcome_match = OUTCOME_RE.search(body)
    outcome_passed = outcome_match is not None and outcome_match.group(1).strip().startswith("passed")
    return Verdict(
        score=score,
        rounds=rounds,
        rounds_total=rounds_total,
        outcome_passed=outcome_passed,
        updated_at=updated_at,
    )


def find_verdict(comments: list[dict[str, object]]) -> Verdict | None:
    """Return the living verdict comment's parsed form, or None."""
    verdict: Verdict | None = None
    for comment in comments:
        body = str(comment.get("body") or "")
        user = comment.get("user") or {}
        login = str(user.get("login") or "") if isinstance(user, dict) else ""
        if login == REVIEW_BOT and VERDICT_MARKER in body:
            parsed = parse_verdict(body, parse_ts(str(comment.get("updated_at") or "")))
            if verdict is None or parsed.updated_at >= verdict.updated_at:
                verdict = parsed
    return verdict


# Receipts are credited ONLY from the sweep operator's own identity.
# The scheduled workflow posts with the REVIEW_ESCALATION_TOKEN PAT, so
# its receipts carry the token owner's login - NOT github-actions[bot],
# which is the shared identity of every workflow in a repo and would let
# any merged workflow forge a receipt (W5 review F-1/F-6/F-18). The
# workflow therefore refuses live runs without the PAT. Operators with a
# different token identity set ESCALATION_RECEIPT_AUTHORS (comma list).
RECEIPT_AUTHORS = frozenset(
    author.strip()
    for author in os.environ.get("ESCALATION_RECEIPT_AUTHORS", "SomeRandmGuyy").split(",")
    if author.strip()
)


def find_receipts(comments: list[dict[str, object]]) -> list[Receipt]:
    """Return every credited escalation receipt already posted on the PR.

    A receipt counts only when its marker opens the comment (see
    RECEIPT_START_RE) in a comment by a credited author, so quoted
    markers - in discussion text or an embedded PR title - never mint
    one (W5 review F-7/F-32).
    """
    receipts: list[Receipt] = []
    for comment in comments:
        user = comment.get("user") or {}
        login = str(user.get("login") or "") if isinstance(user, dict) else ""
        if login not in RECEIPT_AUTHORS:
            continue
        match = RECEIPT_START_RE.search(str(comment.get("body") or ""))
        if match:
            receipts.append(
                Receipt(
                    condition=match.group(1),
                    head=match.group(2),
                    level=int(match.group(3)),
                    rounds=int(match.group(4)),
                )
            )
    return receipts


def check_app_slug(check: dict[str, object]) -> str:
    """Return the slug of the GitHub App that created a check run ('' if none)."""
    app = check.get("app")
    if isinstance(app, dict):
        return str(app.get("slug") or "")
    return ""


def select_review_checks(check_runs: list[dict[str, object]]) -> list[dict[str, object]]:
    """Select the genuine review check runs for a head, by provenance.

    Two check runs share the name "Ultrathink Muse Review": the gating
    artifact posted by the muse-code-review App, and the caller workflow's
    own job check (github-actions), which carries the run's real timing.
    Both are estate-controlled provenances, so both are used - the App
    check alone is an instant marker and discarding the job check would
    lose the in-progress signal and the true run window (W5 review
    F-31). Checks from any other app are ignored, so a PR author cannot
    shadow the review with a same-named check from an app they control
    (W5 review F-9).
    """
    return [c for c in check_runs if c.get("name") == REVIEW_CHECK_NAME and check_app_slug(c) in REVIEW_CHECK_APPS]


def classify(
    head_sha: str,
    draft: bool,
    comments: list[dict[str, object]],
    check_runs: list[dict[str, object]],
    now: datetime,
    grace_seconds: int = DEFAULT_GRACE_SECONDS,
) -> Classification:
    """Classify one open PR's review state from its comments + head check runs."""
    verdict = find_verdict(comments)
    receipts = find_receipts(comments)
    review_checks = select_review_checks(check_runs)

    def done(kind: str, reason: str) -> Classification:
        return Classification(
            kind=kind,
            reason=reason,
            verdict=verdict,
            receipts=receipts,
            review_checks=review_checks,
        )

    if draft:
        return done("draft", "draft PRs are out of scope")
    if not review_checks:
        return done("not_started", "no review check runs for the current head")
    executed = [
        c for c in review_checks if c.get("status") == "completed" and c.get("conclusion") in EXECUTED_CONCLUSIONS
    ]
    running = [c for c in review_checks if c.get("status") in ("queued", "in_progress")]
    # A running check only shields the PR while it is plausibly alive.
    # Beyond the maximum plausible review duration it is stale - a
    # same-named check held open forever must not suppress escalation
    # indefinitely (W5 review F-30).
    running_fresh = [
        c
        for c in running
        if -CLOCK_SKEW_SECONDS
        <= (now - parse_ts(str(c.get("started_at") or ""))).total_seconds()
        <= IN_FLIGHT_MAX_SECONDS
    ]
    if running_fresh:
        return done("in_flight", "a review check for the current head is still running")
    if not executed:
        if running:
            return done(
                "stale_checks",
                "review checks stuck queued/in_progress beyond the maximum plausible review duration",
            )
        return done("awaiting_approval", "review checks never executed (action_required / cancelled / skipped only)")
    latest = max(executed, key=lambda c: parse_ts(str(c.get("completed_at") or "")))
    latest_completed = parse_ts(str(latest.get("completed_at") or ""))
    # Freshness has two conditions. (1) The verdict must belong to a
    # run on this head: checks are fetched per head, so a verdict
    # updated at or after the latest App check's start (the App check
    # marks the driver run) belongs to that run (F-47/F-55). (2) The
    # verdict must sit inside the completion window: no more than the
    # grace before the latest executed completion, and no more than
    # the clock-skew allowance after it - a verdict edited arbitrarily
    # later is not this run's answer (F-58/F-65). Missing timestamps
    # prove nothing, so freshness fails closed (F-59).
    app_executed = [c for c in executed if check_app_slug(c) == REVIEW_APP]
    not_left_behind = (
        verdict is not None
        and latest_completed > EPOCH
        and (latest_completed - verdict.updated_at).total_seconds() <= grace_seconds
        and (verdict.updated_at - latest_completed).total_seconds() <= CLOCK_SKEW_SECONDS
    )
    if app_executed:
        anchor = max(app_executed, key=lambda c: parse_ts(str(c.get("completed_at") or "")))
        anchor_completed = parse_ts(str(anchor.get("completed_at") or ""))
        anchor_started = parse_ts(str(anchor.get("started_at") or ""))
        if anchor_started > EPOCH:
            belongs_to_run = verdict is not None and verdict.updated_at >= anchor_started
        else:
            belongs_to_run = (
                verdict is not None and anchor_completed > EPOCH and verdict.updated_at >= anchor_completed
            )
        verdict_fresh = belongs_to_run and not_left_behind
    else:
        latest_started = parse_ts(str(latest.get("started_at") or ""))
        if latest_completed <= EPOCH:
            verdict_fresh = False
        elif latest_started <= EPOCH:
            # started_at missing/malformed: only a verdict updated at
            # or shortly after this run completed can belong to it
            # (F-25).
            verdict_fresh = (
                verdict is not None
                and verdict.updated_at >= latest_completed
                and (verdict.updated_at - latest_completed).total_seconds() <= CLOCK_SKEW_SECONDS
            )
        else:
            verdict_fresh = verdict is not None and verdict.updated_at >= latest_started and not_left_behind
    if not verdict_fresh:
        age = (now - latest_completed).total_seconds()
        if age < grace_seconds:
            return done(
                "in_flight",
                f"latest review run finished {int(age)}s ago, inside the {grace_seconds}s grace window",
            )
        which = "no verdict comment exists" if verdict is None else "the verdict predates the current head's review run"
        return done(
            "silent",
            f"review run completed at {latest.get('completed_at')} with conclusion "
            f"{latest.get('conclusion')} and {which}",
        )
    if verdict is not None and (verdict.outcome_passed or (verdict.score is not None and verdict.score >= 5)):
        return done("converged", f"incumbent score {verdict.score}/5, outcome passed={verdict.outcome_passed}")
    if verdict is not None and verdict.rounds_total >= 2:
        return done(
            "non_converged",
            f"{verdict.rounds_total} rounds recorded, incumbent score {verdict.score}/5, gate not reached",
        )
    return done(
        "awaiting_rounds",
        f"one round at {verdict.score if verdict else '?'}/5 - below the gate, rounds still accruing",
    )


def escalation_due(classification: Classification, head_sha: str) -> tuple[bool, int, str]:
    """Decide whether to escalate, and at which ladder level / seat.

    The level counts receipts of the SAME condition only - a prior
    non-convergence receipt must not push a first silent-round
    escalation up the ladder (W5 review F-33) - and is capped at the
    top of the ladder, like the seat.
    """
    # A receipt claiming more rounds than the verdict records is
    # erroneous data, not history: it counts for nothing, so a bad
    # rounds value can never suppress escalation forever (F-53).
    rounds_now = classification.verdict.rounds_total if classification.verdict is not None else 0
    credible = [
        r
        for r in classification.receipts
        if r.condition != "non_converged" or rounds_now == 0 or r.rounds <= rounds_now
    ]
    same_condition = sum(1 for r in credible if r.condition == classification.kind)
    level = min(same_condition + 1, len(LADDER))
    seat = LADDER[level - 1]
    if classification.kind in ("silent", "stale_checks"):
        # Stuck checks are a stall too: escalate once per head, like a
        # silent round (W5 review F-66).
        already = any(r.condition == classification.kind and r.head == head_sha for r in credible)
        return (not already), level, seat
    if classification.kind == "non_converged" and classification.verdict is not None:
        already = any(r.condition == "non_converged" and r.rounds >= rounds_now for r in credible)
        return (not already), level, seat
    return False, level, seat


def md_cell(value: object) -> str:
    """Render an API-supplied value as an inert markdown table cell (F-69)."""
    return " ".join(str(value or "").replace("|", "/").replace("`", "'").split())


def render_receipt(
    repo: str,
    number: int,
    title: str,
    head_sha: str,
    classification: Classification,
    level: int,
    seat: str,
    now: datetime,
) -> str:
    """Render the escalation receipt comment body for one PR."""
    verdict = classification.verdict
    rounds_now = verdict.rounds_total if verdict else 0
    # The PR title is author-controlled text embedded in a bot-posted
    # comment: collapse it to a single inert line with backticks, angle
    # brackets, link syntax, mentions and issue references stripped, so
    # it cannot inject markdown structure - or a forged receipt marker -
    # into the receipt (W5 review F-7/F-20/F-43).
    safe_title = " ".join(
        title.replace("`", "'")
        .replace("<", "")
        .replace(">", "")
        .replace("[", "")
        .replace("]", "")
        .replace("(", "")
        .replace(")", "")
        .replace("@", "")
        .replace("#", "")
        .split()
    )[:200]
    # The classification reason embeds API-supplied strings (check
    # conclusions, timestamps): render it inert too (W5 review F-51).
    safe_reason = " ".join(classification.reason.replace("`", "'").replace("<", "").replace(">", "").split())[:300]
    marker = (
        f"<!-- {RECEIPT_MARKER} condition={classification.kind} head={head_sha} level={level} rounds={rounds_now} -->"
    )
    lines = [
        marker,
        "## Review escalation receipt",
        "",
        f"**PR:** {repo}#{number} - {safe_title}",
        f"**Head:** `{head_sha}`",
        f"**Condition:** `{classification.kind}` - {safe_reason}",
        f"**Escalated to:** {seat} (escalation level {level})",
        f"**Detected:** {now.astimezone(UTC).strftime('%Y-%m-%dT%H:%M:%SZ')} "
        "by the PR review escalation continuum (Runner Upgrades W5, GITHUB-1).",
        "",
    ]
    if classification.kind in ("silent", "stale_checks"):
        lines += [
            "### Review check runs for this head",
            "",
            "| Check run | App | Status | Conclusion | Completed |",
            "|---|---|---|---|---|",
        ]
        for check in classification.review_checks:
            lines.append(
                f"| {md_cell(check.get('name'))} | {md_cell(check_app_slug(check))} | {md_cell(check.get('status'))} "
                f"| {md_cell(check.get('conclusion'))} | {md_cell(check.get('completed_at'))} |"
            )
        closing = (
            "The review run finished without posting a verdict - a silent round. "
            if classification.kind == "silent"
            else "The review checks for this head never finished - they are stuck queued or "
            "in progress beyond any plausible review duration. "
        )
        lines += [
            "",
            closing + "This PR escalates automatically; the named seat re-drives the review "
            "with this receipt as the record.",
        ]
    elif verdict is not None:
        lines += [
            "### Round history (from the verdict's review-continuum record)",
            "",
            "| Round | State | Driver score | Open findings |",
            "|---|---|---|---|",
        ]
        for round_ in verdict.rounds:
            lines.append(f"| {round_.number} | {round_.state} | {round_.score:g}/5 | {round_.open_findings} |")
        lines += [
            "",
            f"Incumbent score: {verdict.score}/5 after {verdict.rounds_total} rounds - "
            "the 5/5 gate has not been reached and the rounds are not converging, so "
            "this PR escalates automatically under the OD-1 Option A ladder. The named "
            "seat picks the PR up with this history attached; the final score is "
            "recorded on the PR as achieved.",
        ]
    lines += ["", f"<!-- {RECEIPT_MARKER}-end -->"]
    return "\n".join(lines)


class GhError(RuntimeError):
    """A gh CLI call failed."""


def gh_api(args: list[str], payload: dict[str, object] | None = None) -> object:
    """Run one gh api call and return the parsed JSON body."""
    cmd = ["gh", "api", *args]
    stdin: str | None = None
    if payload is not None:
        cmd += ["--input", "-"]
        stdin = json.dumps(payload)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, input=stdin, check=False, timeout=GH_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired as exc:
        raise GhError(f"gh timed out after {GH_TIMEOUT_SECONDS}s: {' '.join(cmd[:3])}") from exc
    if proc.returncode != 0:
        raise GhError(f"gh api {' '.join(args)} failed: {proc.stderr.strip()[:400]}")
    text = proc.stdout.strip()
    return json.loads(text) if text else None


MAX_PAGES = 50


def gh_api_pages(path: str) -> list[dict[str, object]]:
    """Fetch pages of a list endpoint (100 per page, capped - F-36).

    Hitting the cap with a full page raises instead of silently
    truncating: a receipt or verdict beyond the cap must surface as an
    error on the record, never as a false classification (F-44).
    """
    items: list[dict[str, object]] = []
    page = 1
    while page <= MAX_PAGES:
        sep = "&" if "?" in path else "?"
        batch = gh_api([f"{path}{sep}per_page=100&page={page}"])
        if not isinstance(batch, list) or not batch:
            return items
        items.extend(item for item in batch if isinstance(item, dict))
        if len(batch) < 100:
            return items
        page += 1
    # Exactly at the cap: one probe page decides whether the data was
    # really truncated or exactly full (W5 review F-67).
    sep = "&" if "?" in path else "?"
    probe = gh_api([f"{path}{sep}per_page=100&page={MAX_PAGES + 1}"])
    if isinstance(probe, list) and not probe:
        return items
    raise GhError(f"pagination cap ({MAX_PAGES} pages) reached for {path}; refusing to classify on truncated data")


def fetch_check_runs(repo: str, head_sha: str) -> list[dict[str, object]]:
    """Fetch all check runs for one commit, across every page (W5 review F-4)."""
    runs: list[dict[str, object]] = []
    page = 1
    while page <= MAX_PAGES:
        data = gh_api([f"repos/{repo}/commits/{head_sha}/check-runs?per_page=100&page={page}"])
        if not isinstance(data, dict) or not isinstance(data.get("check_runs"), list):
            return runs
        batch = [c for c in data["check_runs"] if isinstance(c, dict)]
        runs.extend(batch)
        total = data.get("total_count")
        if not batch or (isinstance(total, int) and len(runs) >= total):
            return runs
        page += 1
    # Exactly at the cap: probe one more page before refusing (F-67).
    probe = gh_api([f"repos/{repo}/commits/{head_sha}/check-runs?per_page=100&page={MAX_PAGES + 1}"])
    if isinstance(probe, dict):
        probe_runs = probe.get("check_runs")
        if isinstance(probe_runs, list) and not probe_runs:
            return runs
    raise GhError(f"pagination cap ({MAX_PAGES} pages) reached for check runs of {head_sha}; refusing truncated data")


_LABELS_ENSURED: set[str] = set()


def ensure_label(repo: str) -> None:
    """Create the escalation label if the repo does not have it yet (once per run).

    The repo is only marked ensured when the label is confirmed to
    exist: a create that fails (422 = already exists) is verified with
    a GET, and a transient failure leaves the repo unensured so the
    next receipt in the same run retries (W5 review F-42). A failure is
    not fatal here - the add-label call in post_receipt surfaces any
    real failure on the PR record.
    """
    if repo in _LABELS_ENSURED:
        return
    try:
        gh_api(
            [
                f"repos/{repo}/labels",
                "-f",
                f"name={ESCALATED_LABEL}",
                "-f",
                f"color={ESCALATED_LABEL_COLOR}",
                "-f",
                "description=Escalated by the PR review escalation continuum (W5)",
            ],
        )
        _LABELS_ENSURED.add(repo)
    except GhError:
        with contextlib.suppress(GhError):
            gh_api([f"repos/{repo}/labels/{ESCALATED_LABEL}"])
            _LABELS_ENSURED.add(repo)


def post_receipt(repo: str, number: int, body: str) -> None:
    """Apply the escalation label, then post the receipt comment.

    Label first (W5 review F-3): if the comment post then fails, the next
    sweep still finds no receipt marker and retries cleanly; the reverse
    order could strand a posted receipt behind a failed label call and
    misreport the PR as unprocessed.
    """
    ensure_label(repo)
    gh_api([f"repos/{repo}/issues/{number}/labels"], payload={"labels": [ESCALATED_LABEL]})
    gh_api([f"repos/{repo}/issues/{number}/comments"], payload={"body": body})


def sweep_repo(repo: str, only_pr: int | None, dry_run: bool, grace_seconds: int) -> list[dict[str, object]]:
    """Classify every open PR in one repo; escalate where due. Returns per-PR records."""
    records: list[dict[str, object]] = []
    prs = gh_api_pages(f"repos/{repo}/pulls?state=open")
    seen: set[int] = set()
    for pr in prs:
        raw_number = pr.get("number")
        number = raw_number if isinstance(raw_number, int) else 0
        if only_pr is not None and number != only_pr:
            continue
        seen.add(number)
        head = pr.get("head") or {}
        head_sha = str(head.get("sha") or "") if isinstance(head, dict) else ""
        record: dict[str, object] = {"repo": repo, "pr": number, "head": head_sha}
        try:
            # Freshness is judged against the moment of THIS PR's
            # classification, not the sweep's start (W5 review F-68).
            now = datetime.now(UTC)
            comments = gh_api_pages(f"repos/{repo}/issues/{number}/comments")
            check_runs = fetch_check_runs(repo, head_sha)
            result = classify(head_sha, bool(pr.get("draft")), comments, check_runs, now, grace_seconds)
            record["classification"] = result.kind
            record["reason"] = result.reason
            due, level, seat = escalation_due(result, head_sha)
            record["escalation_due"] = due
            if due:
                record["level"] = level
                record["seat"] = seat
                body = render_receipt(repo, number, str(pr.get("title") or ""), head_sha, result, level, seat, now)
                if dry_run:
                    record["action"] = "dry_run_receipt"
                    record["receipt_preview"] = body
                else:
                    post_receipt(repo, number, body)
                    record["action"] = "receipt_posted"
        except Exception as exc:  # per-PR isolation: one bad record never aborts the sweep (F-2)
            record["error"] = f"{type(exc).__name__}: {exc}"
        records.append(record)
    if only_pr is not None and only_pr not in seen:
        # An explicit --pr that matches no open PR is an operator
        # error, not a clean sweep (W5 review F-70).
        records.append(
            {"repo": repo, "pr": only_pr, "error": "not an open PR (closed, merged or nonexistent)"}
        )
    return records


def read_repo_file(path: str) -> list[str]:
    """Read a repos file: one owner/repo per line, '#' comments allowed."""
    with open(path, encoding="utf-8") as handle:
        lines = []
        for raw in handle:
            line = raw.strip()
            if line and not line.startswith("#"):
                lines.append(line)
        return lines


REPO_SHAPE_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def load_repos(args: argparse.Namespace) -> list[str]:
    repos: list[str] = list(args.repo or [])
    if getattr(args, "repos_json", None):
        # The workflow passes its dispatch input through this argument
        # instead of shell-parsing JSON: parsed and shape-validated
        # here, then held to the same allowlist rules (W5 review F-48).
        try:
            parsed: object = json.loads(args.repos_json)
        except json.JSONDecodeError as exc:
            raise SystemExit(f"--repos-json is not valid JSON: {exc}") from exc
        if not isinstance(parsed, list) or not all(isinstance(item, str) for item in parsed):
            raise SystemExit("--repos-json must be a JSON array of owner/repo strings")
        repos += parsed
    if args.repos_file:
        repos += read_repo_file(args.repos_file)
    # Segments of "." or ".." pass the shape regex but would be
    # normalised inside gh api paths, retargeting the call (F-77).
    malformed = [
        repo
        for repo in repos
        if not REPO_SHAPE_RE.match(repo) or any(segment in (".", "..") for segment in repo.split("/"))
    ]
    if malformed:
        raise SystemExit(f"malformed repo names (want owner/repo): {', '.join(malformed)}")
    if args.restrict_to_file:
        # The scheduled workflow always passes this, so a dispatch input
        # can never widen the sweep beyond the estate allowlist while
        # holding the cross-repo token (W5 review F-8).
        allowed = set(read_repo_file(args.restrict_to_file))
        refused = [repo for repo in repos if repo not in allowed]
        if refused:
            raise SystemExit(f"repos outside the sweep allowlist: {', '.join(refused)}")
    return repos


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PR review escalation continuum sweep (W5).")
    parser.add_argument("--repo", action="append", help="owner/repo to sweep (repeatable)")
    parser.add_argument("--repos-json", help="JSON array of owner/repo strings (the workflow dispatch input)")
    parser.add_argument("--repos-file", help="file with one owner/repo per line")
    parser.add_argument(
        "--restrict-to-file",
        help="allowlist file: refuse any repo not listed in it (the scheduled workflow always passes this)",
    )
    parser.add_argument("--pr", type=int, default=None, help="restrict to one PR number per repo")
    parser.add_argument("--dry-run", action="store_true", help="classify and preview receipts; post nothing")
    parser.add_argument("--grace-seconds", type=int, default=DEFAULT_GRACE_SECONDS)
    args = parser.parse_args(argv)
    repos = load_repos(args)
    if not repos:
        print("no repos given (--repo or --repos-file)", file=sys.stderr)
        return 2
    failures = 0
    swept = 0
    escalated = 0
    for repo in repos:
        try:
            for record in sweep_repo(repo, args.pr, args.dry_run, args.grace_seconds):
                swept += 1
                if record.get("action") in ("receipt_posted", "dry_run_receipt"):
                    escalated += 1
                if "error" in record:
                    failures += 1
                print(json.dumps(record))
        except Exception as exc:  # one repo's failure never aborts the sweep (F-26)
            failures += 1
            print(json.dumps({"repo": repo, "error": f"{type(exc).__name__}: {exc}"}))
    # A closing summary makes a partial sweep visible as partial (F-36).
    print(
        json.dumps(
            {"summary": {"repos": len(repos), "prs_swept": swept, "escalations": escalated, "failures": failures}}
        )
    )
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
