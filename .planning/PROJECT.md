# Project: swcstudiospace/.github — Code Actions Platform Expansion

> GSD location note: this build sandbox cannot create directories, so
> the milestone's GSD artifacts live flat under `.gsd/` with the
> `expansion-` prefix. Handoff step 1 (`.planning/HANDOFF.md`)
> normalises them into `.planning/` (`PROJECT.md`, `ROADMAP.md`,
> `STATE.md`, `trackers/`, `phases/`) before the first commit.

## What this is

The organisation's CI/CD home (org `.github` repo): workflow templates,
reusable workflows, composite actions, org health files, and the Muse
Code Actions platform. This milestone expands it in three directions
the owner commissioned on 2026-12-14:

1. **Three-bot code review** — Muse → Qwen → OpenRouter, in that
   order, as one review hierarchy (wiring exists; contract +
   activation remain).
2. **Detection-as-Code** — pipeline/harness hardening here; rule packs
   (general + Web3) specced here, executed in
   `swcstudiospace/detections`.
3. **Red Team CI/CD** — adversarial fixtures that attack our own CI/CD
   gates and prove they reject the attack. Report-only (L1) first.

## Laws (inherited, unchanged)

- Muse proposes, deterministic steps dispose. Mutations land as PRs.
- Merge gate: genuine 5/5 review score + all CI green, **no exception**
  for this programme. Actor is `muse-code-review[bot]`.
- All third-party actions SHA-pinned; policy guard fails on mutable tags.
- Dependabot: grouped minor/patch, majors individual, never auto-merged.
- Security gates fail closed on confirmed high severity.
- Detection PRs are human-merge-only (the one deliberate exception).
- Greptile skipped (standing policy). Adoption follows activity.

## Settled decisions (do not relitigate)

| # | Decision | Source |
| --- | --- | --- |
| q1 | Detection packs live in `swcstudiospace/detections`, cross-referenced from here | Ultrathink 1cac07fa |
| q2 | Sandchest self-hosted on VPS; model endpoint is a separate named step; nothing installed in that launch | Ultrathink 1cac07fa |
| q3 | Strangler migration; SHA-pinned actions; guard fails on mutable tags | Ultrathink 1cac07fa |
| q4 | Dependabot grouped minor/patch per ecosystem, majors individual, never auto-merged | Ultrathink 1cac07fa |
| H1 | Ship posture for the 2026-12-14 session: full local build + tracker payloads + PR handoff packet (session sandbox has no git/gh/Linear/Notion) | HITL 2026-12-14 |
| H2 | **Split fallback trigger**: merge-gate reviews advance the hierarchy on usage exhaustion only; advisory (non-gating) reviews fall through on any transport error | HITL 2026-12-14 |
| H3 | Red Team v1: adversarial fixtures only, L1 report-only for week one, then L2 blocking on stated criteria; never attacks real repos/secrets | HITL 2026-12-14 |
| H4 | First Red Team pack covers: pwn-request, injection, supply-chain, gate-abuse, detection-evasion | HITL 2026-12-14 |
| H5 | Detection-as-Code here = harness + caller templates + evasion loop + specs; packs executed in `detections` | HITL 2026-12-14 |

## Tech / shape

- Reusable workflows in `.github/workflows/` (`workflow_call`), thin
  callers in `workflow-templates/` pinned by
  `REPLACE-WITH-ORG-CI-RELEASE-SHA`.
- Composites in `actions/`; `provider-select` duplicated under
  `.github/actions/` with a byte-sync guard — edit both or neither.
- Repo self-gate: `.github/workflows/validate.yml` (pin guard,
  provider-select sync, workflow hardening + tests, Red Team L1).
- Red Team pack: `red-team.mjs` + `red-team.cases.json` at repo root
  (precedent: `org-settings-baseline.json`); zero-dependency node.
- Review driver lives in `swcstudiospace/ultrathink` at pinned
  `REVIEWER_REF` (ADR-0021). This repo never forks the reviewer.

## Tracker structure

Linear programme **P-SPE-15** (.github Upgrade Programme), extended —
never duplicated. Machine-readable creation payloads for Linear +
Notion: `.gsd/expansion-linear-issues.json`,
`.gsd/expansion-notion-pages.json`, rules in
`.planning/trackers-README.md`.
