# actions/kb-upgrade — incremental KB upgrade on merge to main

KB programme Phase C (SPE-48000, under SPE-47997 / P-SPE-21). When a PR
merges to `main` in a participating repo, the `kb-upgrade` caller
workflow runs this action and the repo's KB index advances by exactly
one generation — only the merged range's changed files are re-indexed,
through the same per-file indexer the full builder uses (updater core:
swcstudiospace/ultrathink PR #508, pinned in
`config/tools/kb.json` → `literals.upgrade.updaterRef`).

## Pipeline

`config → changed-set → store-restore → embed-preflight → updater →
publish → post-publish verify`

- **Changed set** — `git diff --name-status -M base..head` is the
  ground truth; the GitHub compare API list is a cross-check. A
  mismatch is recorded (result JSON, history entry, job summary) and
  the git set wins. The updater core derives the same set itself.
- **Store** — one dedicated pre-release per repo (tag from config,
  default `kb-generations`). Bundles (`gen-<N>.db`) and manifests are
  **immutable assets**: publishing refuses to overwrite an existing
  asset whose hash differs (KB_ASSET_IMMUTABLE). The pointer
  (`generations.json`, the updater core's contract) is the **only
  mutable artefact**, replaced on each publish, plus the history log
  (`kb-history.json`). Actions cache is an accelerator only; after
  restore the local store is reconciled to the pointer.
- **Degradation** — no store / no pointer → full build (bootstrap) at
  HEAD. Wrong-base apply (missed run, rewritten history) → full build
  at HEAD. Never a skip; the reason is recorded in the history entry
  (`degradedToFullBuild`).
- **Retention** — the updater core prunes to current + N (config
  `retainedGenerations`); this action deletes the pruned generations'
  assets from the release.
- **Post-publish verify** — the published pointer and bundle are
  re-downloaded and the bundle's SHA-256 checked against the pointer.
  A mismatch **quarantines** the generation: the pointer asset reverts
  to the prior generation and the history records the quarantine.
- **Reconciliation cadence** — drift-triggered + backstop literals
  (probe-overlap threshold, max merges, max days, builder-version
  change) live in `literals.upgrade.reconciliation`; the drift engine
  that consumes them is Phase D's harness (ultrathink PR #509). The
  hash-level gate above runs on every publish regardless.

## The embed constraint (SPE-48135) — read this before debugging a red run

The KB build path's only model call is embeddings from a local TEI
container on the VPS (`ULTRATHINK_SUBSTRATE_EMBED_URL` →
VPS-loopback). A GitHub-hosted runner **cannot reach it**. Until
SPE-48135 lands a runner-reachable embedding path, production runs of
this workflow fail at the embed stage with the named error
**KB_EMBED_UNREACHABLE** — deliberately visible on all three failure
surfaces:

1. the workflow run is red, with `::error::KB-UPGRADE FAILED [embed]
   KB_EMBED_UNREACHABLE: …` in the log and the job summary;
2. a rolling tracking issue (label from config, default `kb-upgrade`)
   is opened/commented in the repo;
3. a failure entry (a skipped generation with its reason) is appended
   to `kb-history.json` on the store release.

Production configuration is **never** pointed at the test stub, and no
subscription-LLM endpoint may be substituted (FORENSIC-KB §4: the
build path contains no LLM call at all — inventing one would change
the system's cost and semantics, not fix it).

## TEST-ONLY embed stub

`embed_stub.py` serves deterministic pseudo-embeddings (SHA-256-derived,
384-dim, semantically meaningless) so the trigger/storage/pointer
mechanics can be proven end to end in the scratch adoption repo
(`swcstudiospace/kb-adoption-scratch`). It activates only via
`KB_UPGRADE_EMBED_STUB=1` and `kb_upgrade.py` refuses it for any repo
whose name does not contain `scratch` (KB_STUB_FORBIDDEN). Generations
published under the stub are labelled `"embedMode": "test-stub"` in
the history.

## Credentials

The caller workflow's own token only: `contents: write` (release
assets) + `issues: write` (failure issue) at job level, under the
template-law read-only top level. No VPS, Substrate, or cross-repo
credential exists in this design (plan n3).

## Tests

```
python3 -m unittest discover -s actions/kb-upgrade/tests -v
```

Covers config fail-closed behaviour, the git/API changed-set
cross-check (against a real temp git repo), publish planning
(immutability), history entries, the embed guards, and the stub's
determinism/shape over real HTTP.
