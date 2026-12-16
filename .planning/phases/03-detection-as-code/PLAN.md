# Phase 03 — Detection-as-Code harness+

Context: pipeline reusable + `tools/detection-pipeline/` harness are
locally proven (12-rule seed, six stages) and VPS evaluator-proven.
Rule packs live in `swcstudiospace/detections` (q1/H5). This phase
names the data shape packs must satisfy and closes the
evasion→fixture loop with Phase 4.

## Tasks

1. `docs/detection-as-code.md`: stage map (1–6) → where each runs;
   pack schema for **general** and **Web3** packs (Sigma rule
   frontmatter, fixtures both directions, baseline corpus, ATT&CK
   mapping, quality 2/3 law, pack-hash); Web3-specific fields
   (chain/event/contract selectors as data, never keys).
2. Detections-repo phase specs (execute there): D1 general pack,
   D2 Web3 pack, each with fixture-first acceptance and the
   human-merge-only law restated.
3. Evasion loop: Phase 4 `detection-evasion` case references the
   schema; every proven evasion lands in `detections` as a failing
   fixture first, then a rule fix.

## Acceptance

- A pack author can validate a rule against the named schema without
  reading harness source.
- No Muse step gates a rule (DESIGN §12.10) — restated, not weakened.
- Schema fields match what the pipeline stages actually read
  (cross-checked against the reusable's stage list).

Verify: schema table vs `.github/workflows/detection-pipeline.yml`
inputs/outputs. Proof: static (harness proof unchanged, cited).
