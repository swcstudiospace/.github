# Current status — synced 2026-12-17 (takeover write-back)

> This section supersedes the stale packet below where they conflict. The packet below is retained as the historical ship record for the expansion phase.

## Landed record

- **Q9 provider-select dedupe — MERGED**: PR #53 merged as `dd136c8` at genuine driver-computed 5/5 + green CI. The in-repo `.github/actions/provider-select/` mirror and `tools/policy-checks/check_provider_select_sync.py` were removed; source of truth is the single provider-select implementation.
- **PR #52 — MERGED under owner exception**: merged as `237d629` (report-only zizmor/gitleaks on same-repo PRs, H-D), driver 4/5 — **no 5/5 claimed**; the owner exception was Ove's explicit ruling, recorded on the PR.
- **Current main**: `237d629` (PR #52 merge, on top of `dd136c8` PR #53).
- **Wave 6 Sandchest (SPE-47685) — INSTALLED + SSL LIVE 2026-12-17**: Sandchest installed on the VPS at `/opt/sandchest` (pinned commit `2489af0`), containers web+postgres healthy on `127.0.0.1:3000`. Cloudflare DNS for `sandchest.swcstudio.space` resolves (proxied, 172.67.209.85 / 104.21.58.224). Let's Encrypt cert issued 2026-12-17 (expires 2027-03-16, issuer Let's Encrypt YE2), pending SSL vhost installed, `nginx -t` exit 0, reload done. Public verification: `https://sandchest.swcstudio.space/api/health` → 200 `{"ok":true}`; `https://sandchest.swcstudio.space/setup` → 200, service in setup mode awaiting GitHub App creation.
- **Wave 6 remaining owner action (only one)**: Ove's GitHub App setup click — retrieve the one-time link on the VPS with `cd /opt/sandchest/docker && docker compose logs web | grep setup`. Wave 6 / SPE-47685 stays **In Progress** until that click.

## 2026-12-19 update (gsd-poteto orchestration)

- Main is 97eb105. PR #56 (quality pass), dependabot #45-#47 merged; #43/#44/#49 closed unmerged; detections #1, #5, #2 merged, then #6 fixed their caller permissions. Details: STATE.md Run 6, MILESTONE-AUDIT.md.
- Detections merges are no longer pending (owner authorised them 2026-12-19); Ove's remaining owner actions: Wave 6 GitHub App click, O1 values, O3, O4.

## Open items

- **Detections merges — DONE 2026-12-19**: detections #1, #5, #2 merged under the owner's authorisation (Z3); the earlier human-merge-only hold no longer applies.
- **Dependabot #45–#47 — merged, one bump unverified**: the major `actions/download-artifact` 7 → 8.0.2 bump (Z1) is used only by the opt-in `fix-pr` job of the reusable `.github/workflows/supply-chain-pin-audit.yml`, which no PR workflow runs. Open until a caller run with `fix-pr: true` completes green against main; if it fails, revert to the v7 pin through the normal gate.
- **Wave 7 closeout** remains after Wave 6 completes.
- PR #52/#53 state: both merged (see above); no open Code Actions PRs from those waves.

---
# Handoff packet — Code Actions Expansion (execute host-side)

> Status 2026-12-15: read `.planning/SHIP-STATUS.md` first. It supersedes the Step 0 O5 instruction (replaced by the ls-remote check there) and adds the staging exclusions. Shared-file toolkit hunks were reverted from the working tree.

Why a packet: posture **H1** (HITL 2026-12-14). The build sandbox had
no git/gh/python/Linear/Notion, a read-only shell, and a write tool
that cannot create directories or set modes (files land `0600 root`;
reading the Ultrathink state file returns `Permission denied`).
Ship path is therefore host-side and **Ultrathink-owned**:
`ultrathink-kickoff` → verify/build steps below →
**`ultrathink-ship`** (stateFile
`/root/.omp/agent/ultrathink/sessions/01a274bd-642f-70fe-8c73-fc96c7d11b59.json`;
CLI `/root/src/repos/claude-ultrathink/bin/ultrathink-ship`; if the
skill is unlisted, read
`/root/src/repos/claude-ultrathink/skills/ultrathink-ship/SKILL.md`).
**Do not merge any other way.** Merge law: genuine 5/5 + all CI
green, no exception, no admin bypass, never push to `main` directly.

Graph: `ut-138515c6d5-13da9184` · Linear SPE-48827…SPE-48884 ·
Notion task `436bc1a0c7ae81739da3c95db099eb10` · Decisions:
`.planning/HITL-DECISION-REGISTER.md` (H1–H5, U1–U5, O1–O5).
Key shipped bytes: `red-team.mjs` sha256 `f368962c3718b644…` (8567 B),
`red-team.cases.json` `6a969f35b5d1f862…` (7982 B).

## Step 0 — clean sandbox artefacts, fix modes, collision check

```sh
cd /root/src/repos/code-actions
rm docs/probe-delete-me.md .gsd/probe-delete-me.md
chmod 644 red-team.mjs red-team.cases.json CODE_OF_CONDUCT.md SUPPORT.md \
  docs/red-team.md docs/detection-as-code.md docs/three-bot-activation.md \
  docs/github-suite-gaps.md .gsd/expansion-*
gh pr list -R swcstudiospace/.github --state open   # O5: substrate reports PR #49 w/ findings - avoid file/branch collisions
git status --short
```

## Step 1 — normalise `.planning/` + discussion templates + doc amendments

```sh
mkdir -p .planning/trackers .planning/phases/01-three-bot-review-contract \
  .planning/phases/02-github-suite-gaps .planning/phases/03-detection-as-code \
  .planning/phases/04-red-team-cicd .planning/phases/05-enterprise-quality-gate \
  .planning/phases/06-verification-ship .github/DISCUSSION_TEMPLATE
mv .planning/PROJECT.md .planning/PROJECT.md
mv .planning/ROADMAP.md .planning/ROADMAP.md
mv .planning/STATE.md .planning/STATE.md
mv .planning/HANDOFF.md .planning/HANDOFF.md
mv .planning/DISCOVERY-INVENTORY.md .planning/DISCOVERY-INVENTORY.md
mv .planning/HITL-DECISION-REGISTER.md .planning/HITL-DECISION-REGISTER.md
mv .planning/graph-mapping.md .planning/trackers/graph-mapping.md
mv .gsd/expansion-linear-issues.json .planning/trackers/linear-issues.json
mv .gsd/expansion-notion-pages.json .planning/trackers/notion-pages.json
mv .planning/trackers-README.md .planning/trackers/README.md
mv .planning/phases/01-*/PLAN.md .planning/phases/01-three-bot-review-contract/PLAN.md
mv .planning/phases/02-*/PLAN.md .planning/phases/02-github-suite-gaps/PLAN.md
mv .planning/phases/03-*/PLAN.md .planning/phases/03-detection-as-code/PLAN.md
mv .planning/phases/04-*/PLAN.md .planning/phases/04-red-team-cicd/PLAN.md
mv .planning/phases/05-*/PLAN.md .planning/phases/05-enterprise-quality-gate/PLAN.md
mv .planning/phases/06-*/PLAN.md .planning/phases/06-verification-ship/PLAN.md
# then sed path refs .gsd/expansion-* -> .planning/* across .planning/
```

Create the two discussion templates verbatim from
`docs/github-suite-gaps.md`.

### Step 1b — apply the three packaged doc amendments

**(a) `docs/three-bot-review.md`** — insert before
`## Swapping the OpenRouter model`:

> ## Split trigger policy (HITL H2, 2026-12-14)
>
> The original decision above (any transport failure falls through)
> is **superseded for the merge-gate lane only** and reconciled with
> the `provider-select` exhaustion-only contract:
>
> | Lane | Advance rule | On auth/outage/malformed |
> | --- | --- | --- |
> | Merge gate (this driver) | Usage exhaustion only, via `provider-select` selection file | Retry once, then fail loudly — no silent downgrade of the gate |
> | Advisory (triage, digest, non-gating review) | Any transport error, sticky per run | Falls through Muse → Qwen → OpenRouter |
>
> All-exhausted at the gate fails closed: no review, no merge.
> Review mode is ordered fallback (U5), not a sequential panel.
> Activation: `docs/three-bot-activation.md`.

**(b) `docs/catalogue.md`** — entry 1: replace
`replace-on-failure, any-error trigger, sticky per run` with
`replace-on-failure, sticky per run; split trigger (H2 2026-12-14):
exhaustion-only at the merge gate via provider-select, any-error on
advisory lanes`. Insert before `## Review-bot composites`:

> ## Red Team
>
> | # | Action | Code | Trigger | Split | Status | Proof |
> | --- | --- | --- | --- | --- | --- | --- |
> | 36 | Red Team CI/CD | `.github/workflows/red-team.yml` + `red-team.mjs` / `red-team.cases.json` | weekly + workflow-path PRs + dispatch | D only | built (Expansion Phase 4) | detector-proven in sandbox (8/8); CI proof + U4 enforce flip in ship PR (see STATE) |

**(c) `README.md`** — insert before `## Repository layout`:

> ### Red Team CI/CD
>
> The estate red-teams its own pipeline: 8 inert adversarial fixtures
> (pwn-request, injection, supply-chain, gate-abuse,
> detection-evasion) must be caught by the guards they name —
> `red-team.mjs` + `red-team.cases.json`. Rollout is enforcement in
> the ship PR after first green proof (U4); criteria in
> `docs/red-team.md`. Detection-as-Code contract:
> `docs/detection-as-code.md`.

Plus layout rows for `` `red-team.mjs` / `red-team.cases.json` `` and
`` `.planning/` ``.

## Step 1c — ultrathink-kickoff (host only, creates nothing)

Invoke `ultrathink-kickoff` with the stateFile above **only** to
record clarifications as resolved (register U1–U5) and set the Task
to Implementing. It must not create rows — SPE-48827 graph exists.

## Step 2 — verify on real bytes + close discovery gaps (all green before committing)

```sh
node --check red-team.mjs
node red-team.mjs --mode enforce
node red-team.mjs --check-yaml .github/workflows/red-team.yml \
  .github/workflows/validate.yml workflow-templates/red-team.yml \
  workflow-templates/detection-pipeline.yml
python3 tools/policy-checks/check_action_pins.py .
python3 tools/policy-checks/check_provider_select_sync.py .
python3 tools/policy-checks/check_workflow_hardening.py .
python3 -m unittest discover -s tools/policy-checks/tests
node -e "for(const p of ['red-team.cases.json','.planning/trackers/linear-issues.json','.planning/trackers/notion-pages.json','workflow-templates/red-team.properties.json','workflow-templates/detection-pipeline.properties.json']) JSON.parse(require('fs').readFileSync(p,'utf8')); console.log('JSON OK')"
actionlint .github/workflows/red-team.yml .github/workflows/validate.yml
# n1.7 / SPE-48839 + O2 evidence (names only, never values):
gh secret list --org swcstudiospace
gh api repos/swcstudiospace/.github/branches/main/protection
gh api repos/swcstudiospace/.github/rules/branches/main
```

Record Step 2 output in `.planning/DISCOVERY-INVENTORY.md`
(UNVERIFIED → FOUND rows) before committing.

## Step 3 — branch + per-phase commits (`Refs` per graph mapping)

Branch `feat/code-actions-expansion-3bot-dac-redteam`; one commit per
phase, each ending with its Refs line, e.g. Phase 1
`Refs SPE-48830`, Phase 2 `Refs SPE-48831`, Phase 3+4
`Refs SPE-48829`, Phase 5 `Refs SPE-48831`, planning/docs
`Refs SPE-48827 SPE-48828 SPE-48832 SPE-48833`. File sets per phase
are in the phase PLANs. Push the branch; do **not** open the PR by
hand — Step 5 owns it.

## Step 4 — trackers: link + close, never create (U2)

Per `.planning/trackers/README.md` + `graph-mapping.md`: move worked
issues to In Progress; close satisfied sub-issues via gateway
`closeSubIssue` (Linear Done → Notion Done, parents open) with
evidence links; mark U5-superseded panel sub-steps superseded;
leave host-pending (SPE-48839 until Step 2 output attached, pilot/
rollout steps) open.

## Step 5 — ship via ultrathink-ship (the only merge path)

Invoke `ultrathink-ship` with the stateFile. It opens the PR into
`main` and runs the configured reviewer to **5/5, zero open
comments**; merges only if `ship.autoMerge` is on, retrying until
merged; deletes branch only if `ship.deleteBranch` is on.
PR body must carry: intent/scope per phase, links (graph, phase
PLANs, register), `Fixes SPE-…` lines **only** for nodes this PR
completes, Step 2 evidence + first CI run links, the statement
“hierarchy inert until REVIEWER_REF train; U1 §0 record gates it”,
and rollback note. Evidence card per 5/5 dimension: correctness
(guards+enforce green), tests (unittests + 8/8), security (passive
pack, pins, fork guards), review (ship reviewer 5/5), ops safety
(revert = rollback; hierarchy env off-switch).

### Step 5b — U4 enforce-in-ship sequence (inside the PR, in order)

1. First PR CI: `validate` green with Red Team **report 8/8**.
2. Dispatch `.github/workflows/red-team.yml` with `mode=enforce` on
   the PR head → green. Any real MISSED: fix the guard, loop here.
3. Flip commit (same PR): `validate.yml` Red Team job → `--mode enforce`
   and rename job to `Red Team` (final check name);
   `workflow-templates/red-team.yml` default `mode: "enforce"`.
   Re-ride review to 5/5 on the new head.
4. Required-check change list for admin (O2 — agent prepares, admin
   applies): keep every currently-required context from Step 2
   output verbatim; **add** `Red Team` (validate job final name).
   Until applied, STATE must say “enforcing job, not yet required”.
5. Org rollout wave (separate PRs, same gate, after this merge):
   `gh repo list swcstudiospace` → per active repo, adoption PR
   adding thin callers (CI/security standards already templated;
   red-team caller at `enforce`; detection caller only in
   detections). Track per-repo status + expiring exceptions in
   `.planning/STATE.md`. Adoption follows activity — dormant repos
   get a recorded exception, not a drive-by PR.

## Step 6 — post-merge

Verify `main` green on the merge commit; `ultrathink-sync` updates
Linear/Notion (Task + nodes), close completed parents; update
`.planning/STATE.md`/ROADMAP to merged reality; catalogue proof
upgrades only with run links. Then queue separately-gated trains:
(a) ultrathink driver + `REVIEWER_REF` bumps (needs activation §0
filled — O1), (b) detections D1/D2 packs, (c) rollout wave Step 5b.5.
Milestone audit + cleanup per gsd-poteto only after those trains'
states are recorded — do not mark the milestone complete on this PR
alone.

## Rollback

Revert the PR (single merge). Hierarchy inert regardless; health
files/templates additive; Red Team enforce flip reverts with the PR
(pre-merge) or a one-line `mode: report` follow-up (post-merge,
still through the gate). No data, secrets, or org settings touched
by this packet itself.

## File inventory (sandbox wrote)

New: `.gsd/expansion-*` (→ `.planning/`), `red-team.mjs`,
`red-team.cases.json`, `CODE_OF_CONDUCT.md`, `SUPPORT.md`,
`docs/{red-team,detection-as-code,three-bot-activation,github-suite-gaps}.md`,
`.github/workflows/red-team.yml`,
`workflow-templates/{red-team,detection-pipeline}.*`.
Modified: `.github/workflows/validate.yml` (additive job).
Step-0 deletions: two `probe-delete-me.md`. Step-1b packaged edits:
three-bot doc, catalogue, README.
