# Promotion standard: shadow to live

Status: **proposal, owner decision required.** Nothing here changes behaviour yet.

## Why the current rule is not enough

`detection-deploy.yml` `mode=promote-check` opens a promote PR for a shadow
binding whose rule has been unchanged on `main` for the soak window (14 days).
That measures elapsed time, not evidence. On 2026-12-20 the evaluator's inbox was
six sample events dated 2026-12-08, re-read hourly; a rule bound then would have
"soaked" 14 days on silence and been offered for promotion having seen nothing.

## Evidence a binding must show before the PR opens

| # | Evidence | Why |
|---|---|---|
| 1 | **Real signal volume.** At least N real events from the binding's own source inside the window (default N = 1000 for host logs; sparse sources such as admin events instead need the producer healthy for the full window). | A rule that has seen no traffic has not been tested by traffic. |
| 2 | **Producer health.** The dead-man `inbox` check was green for at least 95% of the window. | Silence from a dead producer must not count as silence from the world. |
| 3 | **Verdict review.** Every verdict in the window is labelled true or false positive by an owner. False-positive budget: critical/high at most 1 a week, medium at most 5 a week. | The label is the only ground truth the loop has. |
| 4 | **Canary.** A true-positive fixture event replayed through the same inbox path fired in the window. | Zero verdicts is only meaningful if the loop would have fired. |

The existing laws stay: promote PRs are **human-merge-only**, and the soak window
is a floor, not a substitute.

## Build order

1. `soak_report.py` (reads inbox + verdicts + dead-man status, prints per-binding
   evidence 1-2 and the verdict list for 3). Pure and testable like `deadman.py`.
2. A canary writer: replays one fixture per binding into the inbox on a schedule,
   with a distinguishing `event_id` prefix `canary:` so reports separate it from
   real traffic.
3. `promote-check` consumes the report from the VPS (the VPS is the only place the
   data exists, so the report is published as an artifact the workflow can fetch,
   not computed in the runner).

Steps 1-3 are not built. The first two need real signal (U7 producers installed)
before they have anything to report.
