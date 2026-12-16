# Phase 06 — Verification + ship packet

Context: H1 — this sandbox cannot git/gh/Linear/Notion. Phase 6
proves everything provable here and packages the rest as exact
host-side steps. Merge law: genuine 5/5 + all CI green, no exception.

## Verification set (run here, over real artifacts)

1. `node --check red-team.mjs`
2. `node red-team.mjs --mode enforce` (all 8 attacks caught)
3. `node red-team.mjs --check-yaml .github/workflows/red-team.yml
   .github/workflows/validate.yml workflow-templates/red-team.yml
   workflow-templates/detection-pipeline.yml`
4. JSON validity: `red-team.cases.json`, tracker payloads, template
   `properties.json` files (runner validates cases; `node -e
   JSON.parse` for the rest).
5. Grep invariants: no mutable `uses:` in new workflows; no fixture
   file under `.github/workflows/`; probes listed for deletion.

Not runnable here (stated, not claimed): python policy guards,
actionlint, live workflow dispatch, the Muse Review gate itself.

## Ship packet (`.planning/HANDOFF.md`)

Step 0 delete probes → step 1 normalise `.planning/` + discussion
templates → step 2 branch `feat/code-actions-expansion-3bot-dac-redteam`
+ one commit per phase → step 3 create Linear/Notion rows from
payloads (find-or-create) → step 4 PR with templated body → step 5
gate loop to 5/5 + green → merge → step 6 tracker sync + L1 clock
start. Rollback: revert PR; hierarchy env off-switch; Red Team L1 is
non-blocking by construction.

## Acceptance

- Verification evidence recorded verbatim in the handoff.
- PR merges only through the gate; STATE updated host-side on merge.
