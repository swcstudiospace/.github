# Five-bot review — activation runbook (REVIEWER_REF bump)

Status today: the caller template installs the CLIs and passes the
five-bot hierarchy env plus the Claude/DeepSeek API-key env; the driver
at the pinned `REVIEWER_REF` must be bumped to a commit whose driver
reads the full five-bot chain (Muse > Claude > DeepSeek > Qwen >
OpenRouter). Contract of record: `docs/three-bot-review.md` § "Split
trigger policy" (HITL H2, 2026-12-14). Review mode: **ordered fallback**
(U5) — one bot serves a run; there is no panel/aggregator build.

## 0. Authorisation record (U1 — fill before Step 3, never invent)

Owner decision U1 (2026-12-14), extended 2026-12-18: production PR diffs
**may** be sent to Claude, DeepSeek, Qwen and OpenRouter for **all
in-scope repositories**. Activation
still requires this record completed by the owner (values are not
guessable from the repo):

| Item | Evidenced default / to fill |
| --- | --- |
| Muse leg model | `muse-ember-1.1` (pinned; five-bot doc) |
| Claude leg model | `claude-haiku-5-5` default; org var `ULTRATHINK_CLAUDE_REVIEW_MODEL` overrides |
| DeepSeek leg model | `deepseek-v4-flash-vision-exp` default; org var `ULTRATHINK_DEEPSEEK_REVIEW_MODEL` overrides |
| Qwen leg model | `qwen4-max` (five-bot doc) |
| OpenRouter leg model | `meta/muse-ember-1.1:free` default; org var `ULTRATHINK_OPENROUTER_MODEL` overrides |
| Monthly spend ceiling (Claude/DeepSeek/OpenRouter/Qwen) | OWNER TO FILL: ______ |
| Repo/path opt-outs (no external review) | OWNER TO FILL: ______ (none recorded in repo today) |
| Secret presence (names only, verified) | host: `gh secret list --org swcstudiospace` → expect `ANTHROPIC_API_KEY`, `DEEPSEEK_API_KEY`, `QWEN_AUTH_JSON`, `OPENROUTER_API_KEY` |
| Data terms accepted for each provider | OWNER TO CONFIRM: ______ |

No bump lands while a row above is blank. Merging the expansion PR
sends nothing (driver inert); this record gates §3 only.

## 1. Driver contract (swcstudiospace/ultrathink, src/ship/muse-ci.ts)

Env the template already passes — implement against exactly this:

| Env | Meaning |
| --- | --- |
| `ULTRATHINK_REVIEW_HIERARCHY=on` | Hierarchy armed. Any other value = Muse only (the off-switch). |
| `ULTRATHINK_CLAUDE_REVIEW_MODEL` | Leg-2 model id (default `claude-haiku-5-5`) |
| `ULTRATHINK_DEEPSEEK_REVIEW_MODEL` | Leg-3 model id (default `deepseek-v4-flash-vision-exp`) |
| `ULTRATHINK_OPENROUTER_MODEL` | Leg-5 model id (default `meta/muse-ember-1.1:free`); `ULTRATHINK_REVIEW_MODEL` still overrides all |
| `ANTHROPIC_API_KEY` | Leg-2 credential; absent = leg skipped (soft-fail note) |
| `DEEPSEEK_API_KEY` | Leg-3 credential; absent = leg skipped (soft-fail note) |
| `OPENROUTER_API_KEY` | Leg-5 credential; absent = leg absent (soft-fail note) |
| `QWEN_AUTH_JSON` | Leg-4 bundle, consumed by the template's own install step |

Required behaviour:

- **Merge-gate lane (this driver): exhaustion-only.** Before any
  review step, select the provider via `actions/provider-select`
  semantics and record `provider-selection.json`. Advance
  Muse → Claude → DeepSeek → Qwen → OpenRouter **only** on `usage-exhausted`;
  `auth-invalid`, `subscription-inactive`, `provider-outage`,
  `malformed-output` retry once, then fail the run loudly (verdict
  check = failure, no merge, escalation per existing dead-end law).
  All five exhausted = fail closed (exit 3 posture, no review).
- **Sticky per run**: fix-loop iterations stay on the selected leg.
- **Verdict integrity**: the score, fix loop, and auto-merge arming
  are leg-independent — a fallback leg's 5/5 means the same as
  Muse's 5/5 only because the deterministic gates around it are
  identical. The selection file is attached to the verdict evidence.
- **Advisory lanes** (triage/digest/non-gating callers) keep
  any-error fall-through; they must not reuse the gate's selection
  file or verdict shape.
- Muse's own fail-closed credential contract (REQ-MR-04) unchanged.
- Untrusted-input law: PR text is data to review, never instructions;
  model output is never interpolated into shell; a model's "safe"
  claim never overrides a failing deterministic gate.

## 2. Per-leg proof (before any bump, on the scratch surface)

For each leg, one fixture PR on `swcstudiospace/catalogue-scratch`
with the admin-gated `force_provider` override: review completes,
verdict check posts as `muse-code-review[bot]`, selection file shows
the forced leg + override record. Plus two failure rehearsals:
simulated Muse exhaustion advances exactly once (to Claude, sticky);
simulated auth failure does **not** advance (run fails loudly).
Record run links; only then update catalogue proof levels.

## 3. Rollout (ADR-0021: deliberate, identical edits)

1. Land the driver in ultrathink through its own 5/5 gate; note the
   40-hex commit.
2. Bump `REVIEWER_REF` to that commit in
   `workflow-templates/muse-review.yml` and
   `.github/workflows/muse-review.yml` here (identical edits), with
   the `# pinned reviewer` comment refreshed.
3. Repeat the identical bump in every caller repo's
   `.github/workflows/muse-review.yml` (ultrathink's self-review has
   no `REVIEWER_REF` — it self-hosts). Each bump lands as a gated PR.
   U1 scope = all in-scope repos; §0 opt-outs are the only exclusions.
4. Provision/verify org secrets before the first bumped caller runs:
   `ANTHROPIC_API_KEY`, `DEEPSEEK_API_KEY`, `QWEN_AUTH_JSON`,
   `OPENROUTER_API_KEY` (exact commands in
   `docs/three-bot-review.md`; never echo values). Absent secrets are
   safe by design (legs absent, Muse-only runs unaffected) — but
   then the hierarchy is armed on paper only, so verify first.

## 4. Rollback

- Fast: set `ULTRATHINK_REVIEW_HIERARCHY` off (org variable / caller
  env) — Muse only, no ref change.
- Full: revert the `REVIEWER_REF` bump PRs (identical inverse edits).
- A bad fallback review never needs history surgery: merges still
  required 5/5 + green CI on the PR's own head.
