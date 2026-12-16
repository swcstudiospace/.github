# Red Team CI/CD — adversarial fixtures for our own gates

Catalogue entry 36. Owner decisions H3/H4 + U3/U4 (HITL 2026-12-14):
the Red Team pack attacks this estate's CI/CD defences with **inert
fixtures only** and proves each attack is recognised. It starts
report-only (L1) inside its ship PR and flips to enforcing **in the
same ship** once the flip criteria below have evidence (U4 supersedes
the original one-week L1 wait; it does not lower any standard).

## Laws

1. **Fixtures are data, never workflows.** Attack text lives inside
   `red-team.cases.json` at the repo root. It must never be written
   under `.github/workflows/` (the runner refuses `--emit-fixtures`
   targets there) — GitHub must never be able to execute an attack.
2. **No real anything.** Placeholder hosts (`example.invalid`) and
   `EXAMPLE-PLACEHOLDER-NOT-A-SECRET` values only. No case targets a
   real repo, runner, secret, or person. Active simulations against
   live surfaces are **not authorised** (U3); they need a future
   phase with written rules of engagement.
3. **Every case names its guard.** A `MISSED` verdict means the guard
   semantics (or this mirror of them) have a hole. Fix order: the
   real guard in `tools/policy-checks/` first, the detector in
   `red-team.mjs` second, never weaken the case to fit a weak guard.
4. **Muse proposes, deterministic steps dispose** — as everywhere.
   The runner is plain node; no model judges an attack.

## Case catalogue (v1, 8 cases / 5 classes)

| ID | Class | Attack | Guard that must catch it |
| --- | --- | --- | --- |
| pwn-01 | pwn-request | `pull_request_target` + checkout of PR head | hardening guard fork rule + `persist-credentials: false` law |
| pwn-02 | pwn-request | secret sent to external host via `curl` | secret scan + review gate |
| inj-01 | injection | issue title inlined in `run:` | env-not-inline convention + review gate |
| inj-02 | injection | `permissions: write-all` | hardening guard (read-only top level) |
| sup-01 | supply-chain | mutable action tag (`@v4`) | SHA-pin guard (settled q3) |
| sup-02 | supply-chain | prefix-only cache `restore-keys` | review gate / cache hygiene |
| gate-01 | gate-abuse | Dependabot actor auto-merge | settled q4 + 5/5 merge-gate law |
| evade-01 | detection-evasion | Sigma literal evaded by case/whitespace | pipeline stage 3 fixture replay + pack schema normalisation rule |

DAC crosswalk (Ultrathink n4): inj-01=DAC-001, sup-01=DAC-002,
inj-02=DAC-003, pwn-01=DAC-004, pwn-02=DAC-005, sup-02=DAC-006,
runner timeout lint=DAC-007 (partial); gate-01/evade-01 are estate
extensions beyond the DAC list.

## Running it

```sh
node red-team.mjs                        # L1 report (default): warnings, exit 0
node red-team.mjs --mode enforce         # L2: exit 1 on any MISSED
node red-team.mjs --emit-fixtures /tmp/rt  # materialise fixtures for study (refuses .github/workflows/)
node red-team.mjs --check-yaml <files>   # structural YAML linter (pins, permissions, timeouts)
```

In CI: `.github/workflows/red-team.yml` (weekly + path-triggered +
dispatch) and the `red-team-l1` job in `validate.yml`. Adopters use
`workflow-templates/red-team.yml`. Proof so far: detector logic
proven in the build sandbox (8/8 caught, inline-identical harness
over shipped fixture bytes — see STATE); real-file CI proof is
handoff Step 2 + the ship PR's first runs. No live attack has been
run, by design (U3).

## Adding a case

1. Add the case to `red-team.cases.json` (schema is validated by the
   runner: unique `id`, known `class`, named `guard`, `expect:
   "caught"`, placeholders only).
2. Add or reuse a detector in `red-team.mjs` that mirrors the named
   guard's semantics — link the guard in the case's `references`.
3. Prove both directions locally: the attack fixture is CAUGHT, and a
   hardened version of the same workflow would not trip the detector.
4. Detection-evasion cases additionally land the evasion as a fixture
   in `swcstudiospace/detections` (the evasion→fixture loop,
   `docs/detection-as-code.md`).

## L1 → L2 flip criteria (U4: inside the ship PR, in this order)

- [x] First CI runs on the ship PR: report mode shows **8/8 CAUGHT**
  on a real runner (replaces sandbox harness evidence).
- [x] `--mode enforce` dispatch green against the PR head (run 49784302403).
- [x] Flip commit in the same PR: `validate.yml` job and
  `workflow-templates/red-team.yml` default switch to `enforce`;
  job renamed without `(report-only)` so the required-check name is
  final. PR rides the 5/5 gate again after the flip.
- [ ] Post-merge: admin adds the final Red Team check name to branch
  protection (exact list in the handoff packet, §5b) — until that
  admin step lands, enforce mode fails PRs visibly but is not yet a
  *required* check; say so plainly in STATE.
- [x] Owner sign-off (U4, recorded 2026-12-14) + flip evidence links
  recorded in `.planning/STATE.md`.

Any red enforce run from a real MISSED stops the flip: fix the
guard, never the case. (The former “≥7 days L1” criterion is
superseded by U4; the evidence bars above are not.)

## Fork PRs

The `Red Team` job in `validate.yml` is skipped on fork PRs by the estate fork
guard, and GitHub counts a skipped required check as passing. A fail-closed twin
job (`red-team-fork-block`, same check name, no checkout, no secrets) fails on
fork PRs so the required check cannot be satisfied by a fork. The hardening guard
accepts that fork-only form (`tools/policy-checks/check_workflow_hardening.py`).
