# Graph mapping — GSD phases ↔ Ultrathink SPE-48827 graph (no duplicates)

Graph `ut-138515c6d5-13da9184`; Notion task `436bc1a0…9eb10`;
stateFile `/root/.omp/agent/ultrathink/sessions/01a274bd-642f-70fe-8c73-fc96c7d11b59.json`
(unreadable from build sandbox — host kickoff owns it).
**Create nothing.** ultrathink-kickoff/track own rows; the host
session links evidence, moves states, and closes sub-issues via the
gateway (`closeSubIssue`: Linear Done → Notion Done; parents stay
open until ship completes). Commits carry `Refs SPE-…`; PR body
carries `Fixes SPE-…` only for nodes the PR actually completes.

| Node | Issue | Our artifact(s) | Status guidance |
| --- | --- | --- | --- |
| n1 Discover | SPE-48827 (+48834–48841) | `.planning/DISCOVERY-INVENTORY.md` | Close 48834/35/36/37/38/40/41 on PR evidence; **48839 host-pending** (`gh api` protection reads, handoff Step 2) |
| n2 Decompose | SPE-48831 (+48842–48850) | Phase 02/03 plans; existing suite reused | Spec filenames (`ci-quality.yml` etc.) **superseded by repo evidence**: `ci-standard.yml`, `security-standard.yml`, `workflow-hygiene`≡hardening guard already exist — do not duplicate. Close with that note |
| n3 Tri-model | SPE-48830 (+48848–48858) | Phase 01: split contract + `docs/three-bot-activation.md` | U5 ordered-fallback: panel/aggregator sub-steps (48849 needs-chain, 48858 aggregate-scoring as panel) **superseded**; rubric/schema/failure-proof steps map to provider-select contract + activation §2 proof (host, in ultrathink repo) |
| n4 DaC + Red Team | SPE-48829 (+48855–48862) | Phases 03/04: pack schema + `red-team.*` | Case↔DAC crosswalk: inj-01=DAC-001, sup-01=DAC-002, inj-02=DAC-003, pwn-01=DAC-004, pwn-02=DAC-005, sup-02=DAC-006, timeout lint=DAC-007 (partial), gate-01/evade-01 = estate extensions. Kill criteria honoured: no trusted-base claim → detections stay in detections pipeline; no isolated live surface → passive only (U3) |
| n5 Decisions | SPE-48828 (+48863–48870) | `.planning/HITL-DECISION-REGISTER.md` | Close on register; O1–O5 remain as named open gates, issues stay open by design |
| n6 Compare | SPE-48832 (+48871–48877) | Register U4/U5 + PROJECT principles | Delivery choices match repo (SHA-pinned reusables, templates fallback); report-only-first overridden on timing only by U4 sequencing |
| n7 Synthesize | SPE-48833 (+48878–48884) | ROADMAP + HANDOFF waves | Spec Wave 6 HITL-gated items partially answered by U1/U4 (all-repos data, enforce-in-ship with sequencing); remaining stops: O1 record, O2 admin list, RoE for any future active sims |

Spec Verify adaptation (repo facts win): `actionlint`/`yamllint` and
python guards run host/CI (handoff Step 2); no `detections/` tree or
`.github/review/` tree is created in this repo — detections schema
lives in `docs/detection-as-code.md` for the detections repo, review
contract in `docs/three-bot-*.md` for the ultrathink driver. Pilot =
this repo (already runs Muse Review); “20 pilot PRs” evidence bar
is superseded for Red Team timing by U4, and remains the bar before
any *new* gate beyond this pack becomes required org-wide.

## Closeout 2026-12-16

- n1 (SPE-48827): SPE-48834, 48835, 48836, 48837, 48838, 48839, 48840 and 48841 set to Done in Linear. The eight Notion step rows set to Done with a Completed date. The parent stays open until the expansion ship completes.
- SPE-48839 (step 7) closed with the protection evidence in .planning/baseline/required-checks.md. The token has admin, so the 404 is an absence answer.
