# HITL decision register (Ultrathink n5 / SPE-48828)

Classes: **settled** (evidence/owner, do not relitigate) ·
**U-decision** (uplift clarification, owner 2026-12-14) ·
**open** (blocks only the named gate). `.planning` + merged git are
truth for completion (U2); Linear tracks, Notion mirrors.

| ID | Decision | Class | Gate it blocks | Default / record |
| --- | --- | --- | --- | --- |
| q1–q4 (2026-12-11) | Packs in detections; Sandchest separate; SHA-pin strangler; Dependabot grouped/never-auto-merge | settled | — | PROJECT.md settled table |
| H1 | Local build + host handoff (sandbox limits) | settled | ship | This packet |
| H2 | Split fallback trigger (gate exhaustion-only / advisory any-error) | settled | driver build | `docs/three-bot-activation.md` |
| H3 | Red Team passive fixtures, L1 first | settled, timing amended by U4 | L2 flip | See U4 sequencing below |
| H4/H5 | 5 attack classes; DaC harness-plus | settled | — | Built |
| U1 (q1) | **Production diffs to Qwen/OpenRouter authorised, all in-scope repos** | U-decision | `REVIEWER_REF` activation | Precondition record (activation §0): evidenced model defaults, secret-name presence verified host-side, budget ceiling + opt-out list filled by owner — no invented numbers. Nothing sends until driver proof + bump |
| U2 (q2) | `.planning` is truth | U-decision | tracker sync | Existing SPE-48827 graph linked, never duplicated |
| U3 (q3) | Passive fixtures only | U-decision | any active simulation | Weekly job runs inert assertions only. Active sims = future phase + written RoE |
| U4 (q4) | **Enforce immediately (this ship)** | U-decision (overrides pilot-first recommendation + H3's week) | required-check changes | Sequencing (risk control, recorded): within the ship PR — first green report-mode CI (8/8) → flip `validate` + template default to enforce (follow-up commit, same PR) → green enforce run → admin applies required-check list. No unproven gate blocks a merge sight-unseen; no 7-day wait. If enforce run is red for a real miss, fix guard — never weaken cases |
| U5 (Q5) | **Ordered fallback, not sequential panel** | U-decision | n3 panel build | Planner ALL_THREE_REVIEWERS_RUN assumption + n3 aggregator design **superseded**; SPE-48830 panel-only sub-steps close as superseded-by-U5 host-side |
| O1 | Budget ceiling + repo/path opt-outs (values) | open | U1 activation only | Owner fills activation §0 record; ship of this PR does not wait (driver inert) |
| O2 | Branch-protection authority + exact required-check set | open | U4 enforcement step | Handoff carries exact change list; admin applies, agent never assumes |
| O3 | Settings baseline adoption (§14.5) | open | drift-action teeth | Stays report-only; untouched by U4 |
| O4 | `detections` visibility for in-CI proof | open | catalogue #10 proof upgrade | Prior open item, unchanged |
| O5 | PR #49 (substrate-reported findings) collision check | open | push | Host step 0: `gh pr list` before branching |

Safe-assumption expiry: U1/U4 authorisations cover **this ship +
activation train**; any new provider, active red-team technique, or
gate weakening re-opens HITL. No gate may be weakened to reach green
or 5/5 (standing law) — U4 changes timing, never standards.

## Run 4 (2026-12-16) — ultrathink graph ut-09cb510bc3-290c2ec2 clarifications

Settled from repo evidence and prior owner answers (no new question asked):

- **q1 Scope:** this repo only (`swcstudiospace/.github`); milestones = Expansion (phases 1-6) and Toolkit (phases 7-10). Reaffirms U2.
- **q2 Breaking changes:** none. The `provider_order` input defaults to the previous order (`muse,qwen,openrouter`); `setup-core` is new. Any future breaking change needs its own approval.
- **q3 Plugin docs (default):** document what lives in this repo; link out the rest.
- **q4 Merge (default):** evidence-linked PR checklist; self-merge through the Code Actions gate at genuine 5/5 + green CI (the owner's standing directive).
