# PR review escalation continuum (Runner Upgrades W5)

Design: `~/workspace/programmes/runners-upgrade-2026-12-28/UPLIFT.md` W5 +
Plane GITHUB-1. Owner ruling OD-1 Option A (tier ladder) and the
2026-12-25 PR-stall escalation ruling (a stalled PR escalates to a Super
Intelligence) are the governing decisions.

## What it does

`escalation.py` sweeps the open PRs of the repos in `sweep-repos.txt`
(via the `gh` CLI) and classifies each PR's review state from two API
surfaces: the PR's comments and the check runs for its current head.

* **Silent round** — a review run for the head completed (failed, in the
  specimen) but no verdict comment exists for that run. Specimen:
  agent-substrate PR #551.
* **Non-convergence** — the living verdict comment's review-continuum
  record shows ≥ 2 rounds and the incumbent score never reached 5/5.

On either condition it posts an **escalation receipt** on the PR (marker
`muse-review-escalation-receipt`) naming the next seat on the ladder,
with the round history attached, and applies the `review-escalated`
label. Receipts are idempotent: once per head for silence, once per
round count for non-convergence; a further escalation fires only when
more rounds land and the PR still has not converged.

Provenance is enforced both ways: check runs count only from the two
estate-controlled provenances (the muse-code-review App's gating check
and the caller workflow's github-actions job check, which carries the
run's real timing), and receipts are credited only from the sweep's
own posting identities and only when the marker opens the comment — a
forged or quoted marker cannot suppress an escalation. The scheduled
workflow also restricts its sweep to this file's allowlist
(`--restrict-to-file`), so a dispatch input can narrow the sweep but
never widen it. The `REVIEW_ESCALATION_TOKEN` PAT should be
fine-grained, scoped to the swept repos with **Issues: write,
Pull requests: read, Checks: read** — those are the APIs the sweep
calls (PR lists, comments, labels, check runs); it calls no Contents
API. A narrow token keeps the scheduled job's blast radius at
comment+label. The workflow verifies the token's login against
`ESCALATION_RECEIPT_AUTHORS` before sweeping, so a rotated secret
fails loudly instead of posting uncreditable receipts.

Ladder (OD-1 Option A): level 1 → Claude Sonnet-class reviewer seat;
level 2 → stronger OpenRouter `:free` tier seat; level 3 → Super
Intelligence seat. Seats claim escalated PRs from the Session Lane; the
receipt on the PR is the escalation record.

## Running it

```sh
# classify only, print JSON records (one per PR)
python3 tools/review-escalation/escalation.py \
  --repos-file tools/review-escalation/sweep-repos.txt --dry-run

# one PR, live (posts receipts)
python3 tools/review-escalation/escalation.py \
  --repo swcstudiospace/substrate --pr 600
```

The scheduled trigger is `.github/workflows/review-escalation.yml`
(every 30 minutes + manual dispatch). Receipts post with the
`REVIEW_ESCALATION_TOKEN` secret (a PAT that can comment and label on
the swept repos) and are credited on later sweeps only when they carry
the token owner's login (`ESCALATION_RECEIPT_AUTHORS`, default
`SomeRandmGuyy`) — so every workflow run without the secret fails
loudly rather than posting uncreditable receipts under the shared
`github-actions[bot]` identity, and the workflow token (scoped to
this repo alone) is never used as a fallback.

## Tests

```sh
python3 -m unittest discover -s tools/review-escalation/tests
```

Fixtures are real API captures (PRs #551, #600, #678, #684): fields
trimmed to what the engine reads, non-verdict comment bodies truncated,
verdict bodies kept whole (the parser reads them in full). PR #684 is
the W5 acceptance PR itself: a
deliberately flawed docs page whose two genuine review rounds never
converged — the engine's escalation receipt on it is the live proof.
