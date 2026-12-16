# Phase 01 — Three-bot review contract (split trigger + activation)

Context: wiring for Muse → Qwen → OpenRouter shipped 2026-12-10
(template installs all three CLIs; `actions/provider-select` selects
one provider pre-run). Two contracts conflict: `docs/three-bot-review.md`
(any transport failure falls through) vs `actions/provider-select/README.md`
(only usage exhaustion advances). HITL H2 (2026-12-14) resolves: **split**.

## Tasks

1. Insert the split-trigger policy into `docs/three-bot-review.md`:
   merge-gate lane = exhaustion-only via provider-select (auth/outage/
   malformed fail loudly, never silently downgrade the gate); advisory
   lane (triage, digest, non-gating review) = any-error fall-through,
   sticky per run. Original any-error decision recorded as superseded
   for the gate lane only.
2. Write `docs/three-bot-activation.md`: driver env contract (already
   passed by template), what the ultrathink driver must implement,
   per-leg proof (admin `force_provider` fixture PRs on scratch),
   `REVIEWER_REF` rollout (identical edit in every caller, ADR-0021),
   rollback (`ULTRATHINK_REVIEW_HIERARCHY=off`).
3. Catalogue entry 1 trigger wording updated to the split contract.

## Acceptance (Given/When/Then)

- Given a merge-gate review where Muse auth fails, When provider-select
  classifies it, Then the run fails loudly — no Qwen downgrade.
- Given Muse usage exhausted, When the gate runs, Then exactly one
  fallback (Qwen) serves the run, sticky; selection file records why.
- Given an advisory review where Muse times out, When it falls
  through, Then Qwen/OpenRouter may serve it (any-error, advisory only).

Verify: doc diff review; no guarded code touched. Proof: static.
