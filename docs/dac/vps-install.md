# Installing the DaC producers and dead-man on the VPS

Nothing here is installed by merging a PR: the units live in
`tools/detection-pipeline/deploy/systemd/` and `/opt/org-github` only carries the
code. Installation is a deliberate host change.

## What each unit does

| Unit | Cadence | Effect |
|---|---|---|
| `detections-journal-producer` | 5 min | Appends in-scope journald events to the inbox. |
| `detections-actions-producer` | 10 min | Appends completed Actions runs (estate signal). Needs a read-only `GH_TOKEN`. |
| `detections-deadman` | 15 min | Prints OK/FAIL per check; exits 1 on any FAIL; writes `deadman.status.json`. |

## Order matters

1. `/opt/org-github` at a `main` that contains `producers/` (U2 re-pin).
2. Update the evaluator runner so packs are evaluated as well as Sigma rules
   (`ops/vps/detections-evaluator-run` in the detections repository). Without it the 8
   packs, including the SSH brute-force burst, are never run against the inbox.
3. Install the journald producer and watch two evaluator runs: the verdict count
   should rise only when a real event matches (`verdicts_deduped` explains the rest).
4. Install the dead-man. Its `inbox` check fails while no producer feeds the
   inbox; that failure is the point.
5. Install the Actions producer last, once the token file exists.

## Install

```bash
install -m 0644 tools/detection-pipeline/deploy/systemd/detections-*.{service,timer} /etc/systemd/system/
install -d -m 0750 /etc/detections-evaluator
# actions producer only: GH_TOKEN=<read-only token>, mode 0600
install -m 0600 /dev/null /etc/detections-evaluator/gh.env
systemctl daemon-reload
systemctl enable --now detections-journal-producer.timer detections-actions-producer.timer detections-deadman.timer
```

## Rollback

`systemctl disable --now <unit>.timer` per unit. The inbox stays valid; a producer
that stops simply stops appending, and the dead-man's `inbox` check turns FAIL
after 45 minutes, which is how you notice.

## Known limits

- The host cannot resolve its own public hostnames, so the dead-man probes
  `http://127.0.0.1:3000/api/health`. It proves Sandchest is serving; it does not
  prove the public path (DNS, TLS, proxy). That needs a prober outside the host.
- The dead-man reports; it does not page. No `OnFailure=` notifier exists on the
  host today. Choosing one is an owner decision.
- GitHub-admin events (the four `github_*` rules) have no producer yet. The
  organisation is on the free plan and `GET /orgs/swcstudiospace/audit-log`
  answers 404 (Enterprise Cloud only, checked 2026-12-20), so the feed has to be
  an organisation webhook into a receiver. That receiver is its own design.
