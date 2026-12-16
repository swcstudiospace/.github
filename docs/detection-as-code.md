# Detection-as-Code — harness, pack schema, and the evasion loop

Owner decisions q1 + H5: rule **packs live in
`swcstudiospace/detections`** (private); this repo owns the
**pipeline, harness, schema, and caller templates**. Detection PRs
are **human-merge-only** — the platform's one deliberate exception
to gate auto-merge. No Muse step ever gates a rule (DESIGN §12.10);
Muse may author/tune drafts, deterministic stages decide.

## The gauntlet (`.github/workflows/detection-pipeline.yml`, stages 1–6)

| Stage | Proves | Runs |
| --- | --- | --- |
| 1. Lint + schema | Rule parses and satisfies the pack schema below | CI (reusable) |
| 2. Sigma check + org conventions | Valid Sigma, org field/level conventions | CI |
| 3. Fixture replay, both directions | True-positive fixtures fire; benign fixtures do not | CI |
| 4. Baseline false-positive sweep | Rule stays quiet over the baseline corpus | CI |
| 5. Compile proof | Rule compiles for every bound backend (pySigma) | CI |
| 6. ATT&CK coverage artefact | Navigator layer regenerated; quality scale, never raw-% claims | CI (PR comment) |

The same harness (`tools/detection-pipeline/pipeline.py`) runs on the
VPS evaluator; the **pack hash** (SHA-256 over rules + bindings) is
the identity both sides report, so "what CI proved" and "what is
deployed" are provably the same bytes. Caller template:
`workflow-templates/detection-pipeline.yml`.

Current proof (honest): locally proven on the 12-rule seed corpus
(all six stages) + evaluator-proven on the VPS (pack hash, 3/3 true
positives); in-CI dispatch proof pending the `detections` visibility
call. See catalogue entry 10.

## Pack schema (the data shape packs must satisfy)

Stage 1 validates against this. A rule without every **required**
field does not merge.

| Field | Req | Meaning |
| --- | --- | --- |
| `title` | ✓ | Human name; technique-oriented, not vendor-oriented |
| `id` | ✓ | Stable UUID; never reused, survives renames |
| `status` | ✓ | `experimental → test → stable`; only `stable` promotes |
| `level` | ✓ | `low/medium/high/critical` — drives gate behaviour |
| `logsource` | ✓ | Sigma logsource (product/category/service) |
| `detection` | ✓ | Sigma selection + condition; normalised matching where the source allows case/whitespace tricks (evade-01) |
| `tags` | ✓ | ≥1 `attack.*` technique tag — feeds stage 6 |
| `fixtures.true_positive` | ✓ | ≥1 event that MUST fire (quality 3 requires it) |
| `fixtures.true_negative` | ✓ | ≥1 near-miss event that MUST NOT fire |
| `fixtures.evasion` | — | Known-bypass variants; each must be replayed in stage 3 and either fire or carry an accepted-risk note |
| `falsepositives` | ✓ | Known benign triggers, or `["Unknown"]` honestly |
| `references` | ✓ | ATT&CK / vendor / intel sources (intel intake files these) |

Quality law: **3 = tested** (both fixture directions green),
**2 = untested**. There is no quality claim without fixtures.

### General pack (detections phase D1)

Host/process/network Sigma over estate telemetry. Seed corpus of 12
rules already proves the harness end-to-end; D1 grows it ATT&CK-first
(coverage gaps from stage 6 drive authoring, via `detection-author`).

### Web3 pack (detections phase D2)

Same schema, chain telemetry as logsource. Additional fields, all
**data, never key material**: `chain` (network id), `event` selectors
(contract/event signatures under watch), `finality` (confirmations
before a fixture counts as fired). Custody-adjacent detections (large
transfers, signer-policy anomalies, approval hygiene) are
**alert-only**: no detection in this estate moves funds or touches
keys, ever. Fixtures use public/testnet-shaped events with
placeholder addresses.

## The evasion → fixture loop (with `docs/red-team.md`)

Every Red Team `detection-evasion` case that defeats a rule becomes,
in order: (1) a failing `fixtures.evasion` entry in `detections`,
(2) a rule fix or an explicit accepted-risk note on the rule,
(3) a stage-3 replay proof. An evasion with no fixture is a rumour;
an evasion with no disposition blocks the pack's next promotion.

## Promotion

`detection-deploy` promotes a merged pack through shadow-soak to the
evaluator; `detection-tune` drafts FP fixes (Muse clusters,
deterministic stages re-prove, human merges). Rollback is a pack-hash
pin to the previous proven hash.
