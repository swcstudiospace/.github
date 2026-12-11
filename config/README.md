# Boot configuration platform — muse-review

Wave 3 of programme P-SPE-21 (Linear SPE-47514). This directory is the
single named owner of every hard-coded value on the muse-review boot
path, inventoried in the programme workspace's `FORENSIC-W3.md`
(`~/workspace/programmes/ultrathink-multi-provider/FORENSIC-W3.md`,
§9, 60 literals; §8, boot path). Before
this change those literals lived in `muse-review.yml` and in the
ultrathink driver source, with the OpenRouter default model owned in
**two** places at once (workflow fallback and driver types). Config
now declares the canonical value for all of them; which consumers have
actually migrated is tracked honestly in the migration table below —
this PR does **not** edit either `muse-review.yml` copy or the
driver, so most consumers migrate in sequenced follow-up work.

## Layout

```
config/
  boot.json                  root: schemaVersion, fragment links,
                             runner / action pins / toolchains,
                             secret & variable NAME maps
  schema/boot-config.schema.json
                             versioned JSON Schema (subset-validated)
  tools/ultrathink.json      reviewer pin, hierarchy, gate, payload
  tools/swarm.json           uplift prefix: command, instructions,
                             surface dirs, truthy set, classifier note
  tools/substrate.json       session registration literals
  tools/trex.json            TREX stage literals
  tools/kb.json              KB pack literals
  tools/core.json            /gsd-poteto (Core) literals
  tools/security.json        security stage + panel literals
  legs/muse.json             per-leg: cli, auth, model, payload, tools[]
  legs/qwen.json
  legs/openrouter.json
```

The resolver is `actions/boot-config/` (Python, stdlib only, following
the `actions/provider-select/` precedent): `resolve.py` + the focused
schema-subset validator `validate.py`.

## How a leg's boot resolves

```
python3 actions/boot-config/resolve.py --leg qwen
```

1. Load `boot.json`; check `schemaVersion` is supported (major 1,
   minimum 1.0.0) — anything else is stale and fails closed.
2. Validate the root against `config/schema/boot-config.schema.json`.
3. Load every fragment linked from the root; validate each leg/tool
   fragment against the schema's `legFragment` / `toolFragment`
   definitions; check each fragment's self-declared name matches its
   link key.
4. Scan the whole merged tree for secret-shaped values (see
   "Secrets" below).
5. Check every required key on the boot path is present — **zero
   defaults**: a missing key fails closed naming the dotted key.
6. Resolve the named leg: sort its `tools[]` by `bootOrder`, verify
   every tool exists in the fragment map, and print the resolved
   config as JSON. That JSON is what gets echoed into run artefacts.

Any failure — missing key, unknown tool, unknown leg, schema
violation, secret-shaped value, stale `schemaVersion` — exits
non-zero naming the offending key **before** anything is printed.
`--validate-only` runs steps 1–5 for the whole tree.

Each per-leg tool entry carries, as explicit data:

| Field | Values | Meaning |
|---|---|---|
| `enabled` | bool | the tool participates in this leg's boot |
| `bootOrder` | int | position in the resolved boot sequence |
| `transport` | `live` \| `snapshot` \| `off` | how the tool is actually reached **today** (see honest status) |
| `failureBehaviour` | `abort` \| `degrade-loud` | abort the boot, or degrade with a loud recorded reason |
| `promptVariant` | string | name of the prompt variant this tool contributes |

## How to change a value

Edit the one JSON fragment that owns the key (find it in the
migration table), open a PR, and let `boot-config-tests.yml` run:
it executes the resolver suite, validates the real tree, and runs the
literal grep proof. Never copy a value into workflow or driver code
"temporarily" — that is how the OpenRouter default model ended up
owned twice. Bumping `legs.qwen.cli.version` (the Qwen pin) is U3's
sequenced change; the key lives here so that change is a one-line
config edit when it lands.

## Fallback modes

Leg fallback is strict and sequential — muse → qwen → openrouter,
never parallel (selection itself is `actions/provider-select/`'s
job; this config only describes each leg's boot). Within a leg,
fallback is per-tool and data-driven: a tool whose `transport` is
`snapshot` contributes recorded/snapshot behaviour only, a tool that
is `off` contributes nothing, and `failureBehaviour` decides whether
a failure aborts the boot (`abort` — only ultrathink itself) or
degrades loudly (`degrade-loud` — the stage records a named reason
and the review continues; nothing degrades silently).

## Schema versioning policy

Additive-only within a major version: new keys may be added as
optional; removing, renaming or re-typing a key requires a major
bump of `schemaVersion`. The resolver supports exactly one major
version and fails closed on any other, or on a version below the
minimum — a stale config can never boot with guessed semantics. The
policy is also recorded in the schema's `$comment`.

## Secrets

Secret **values** are structurally impossible in this tree. Any field
that references a credential (`credentialRef`, `*Env`, `secretEnv`,
…) may contain only a NAME matching `^[A-Z][A-Z0-9_]*$`; the
root `secrets` / `vars` maps likewise hold `{name, kind}` pairs only.
Both the schema (pattern) and the resolver (scan, including
secret-shaped markers such as key prefixes and PEM headers anywhere
in the tree) enforce this, and the negative-fixture suite proves a
planted secret-shaped value aborts naming the key.

## Honest status (from FORENSIC-W3 — encoded as data, not aspiration)

- **substrate — `transport: snapshot`** (all legs). The only CI path
  is fail-open session-event registration. Probe run **48714289293**
  on a clean GitHub-hosted runner proved: public internet works, but
  there is no Tailscale binary or route, and the `SUBSTRATE_URL`
  secret was not visible to a workflow in this repo. Whether the real
  `/events` endpoint answers from a runner is **unproven**.
- **core — `transport: off`** (all legs). Real `/gsd-poteto` (Core)
  dispatch needs Tailscale SSH to the VPS plus an SSH secret; neither
  exists on a runner today. In CI the prefix is inert prompt text.
- **kb — `transport: off`** (all legs). The KB pack is a local SQLite
  index absent in CI checkouts (`index_missing`), and it feeds only
  the panel Ember lens when `MUSE_KB_FEED=on`, which the review
  workflow does not set. No leg receives KB context in CI today.
- **trex — `transport: snapshot`**. TREX is shadow/advisory, a
  reproduction executor, not a finding detector; echo-host probe
  showed 0/3 clean-case false positives, but the echo host is never
  a live substitute and no live Realm transport exists on a runner.
- **swarm** — `off` for muse/qwen (no classifier exists for those
  hosts), `snapshot` for openrouter (classifier code proven in the
  Swarm repo; it injects soft steering text only — there is no
  literal trigger phrase, and no spawn happens in the hook).
- **ultrathink — `live`**: checkout at `reviewer.ref` + deterministic
  prompt prefix. There is no MCP/auto-connect mechanism; that is the
  whole mechanism (FORENSIC-W3 §2).

## Literal migration table — the 60 forensic literals

States: `owned-by-config-now` = config is the canonical owner as of
this PR and no new code may hard-code the value;
`migrates-with-U3` = the consumer is `muse-review.yml`, whose edits
sequence after the blocked U3 lands; `migrates-with-driver-work` =
the consumer is ultrathink driver source, migrated by sequenced
driver work. The config key is the dotted path in the merged tree.

| # | Literal (FORENSIC-W3 §9) | Config key | State |
|---|---|---|---|
| 1 | REVIEWER_REF pin | `tools.ultrathink.literals.reviewer.ref` | migrates-with-U3 |
| 2 | `ubuntu-24.04` | `runner.image` | migrates-with-U3 |
| 3 | job timeout 120 | `runner.timeoutMinutes` | migrates-with-U3 |
| 4 | actions/checkout SHA | `actions.checkoutSha` | migrates-with-U3 |
| 5 | setup-bun SHA | `actions.setupBunSha` | migrates-with-U3 |
| 6 | bun 1.4.0 | `toolchains.bunVersion` | migrates-with-U3 |
| 7 | setup-python SHA | `actions.setupPythonSha` | migrates-with-U3 |
| 8 | python 3.10 | `toolchains.pythonVersion` | migrates-with-U3 |
| 9 | setup-node SHA | `actions.setupNodeSha` | migrates-with-U3 |
| 10 | node 22.x | `toolchains.nodeVersion` | migrates-with-U3 |
| 11 | Muse CLI version | `legs.muse.cli.version` | migrates-with-U3 |
| 12 | Muse CLI sha256 pin (value in workflow) | `legs.muse.cli.sha256` | migrates-with-U3 |
| 13 | Muse download manifest URL | `legs.muse.cli.downloadManifestUrl` | migrates-with-U3 |
| 14 | Qwen CLI 0.28.6 (bump is U3's) | `legs.qwen.cli.version` | migrates-with-U3 |
| 15 | `@qwen-code/qwen-code` | `legs.qwen.cli.npmPackage` | migrates-with-U3 |
| 16 | Omp install URL | `legs.openrouter.cli.installUrl` | migrates-with-U3 |
| 17 | Omp ref v19.4.11 | `legs.openrouter.cli.ref` | migrates-with-U3 |
| 18 | Muse auth path + mode 0600 | `legs.muse.auth.filePath` / `.fileMode` | migrates-with-U3 |
| 19 | Qwen auth paths + modes | `legs.qwen.auth.settingsPath` / `.credentialsPath` / `.fileMode` / `.dirMode` | migrates-with-U3 |
| 20 | `.muse-reviewer` | `tools.ultrathink.literals.reviewer.checkoutPath` | migrates-with-U3 |
| 21 | reviewer exclude list | `tools.ultrathink.literals.reviewer.excludeArtifacts` | migrates-with-U3 |
| 22 | hierarchy on | `tools.ultrathink.literals.hierarchy.enabled` | migrates-with-U3 |
| 23 | OpenRouter default model (workflow fallback) | `legs.openrouter.defaultModel` | **owned-by-config-now** — canonical here; workflow consumer migrates-with-U3 |
| 24 | CI uplift on | `tools.ultrathink.literals.uplift.enabled` | migrates-with-U3 |
| 25 | secret/var name wiring | `secrets.*` / `vars.*` (boot.json name maps) | migrates-with-U3 |
| 26 | `muse-ember-1.1` | `legs.muse.model` | migrates-with-driver-work |
| 27 | Muse effort `max` | `legs.muse.reasoningEffort` | migrates-with-driver-work |
| 28 | max model steps 3 | `legs.muse.maxModelSteps` | migrates-with-driver-work |
| 29 | Muse timeout 600000 ms | `legs.muse.timeoutMs` | migrates-with-driver-work |
| 30 | max diff 512 KiB | `tools.ultrathink.literals.review.maxDiffBytes` | migrates-with-driver-work |
| 31 | max score 5 | `tools.ultrathink.literals.gate.maxScore` | migrates-with-driver-work |
| 32 | min score 5 | `tools.ultrathink.literals.gate.minScore` | migrates-with-driver-work |
| 33 | merge timeout 3600000 ms | `tools.ultrathink.literals.gate.mergeTimeoutMs` | migrates-with-driver-work |
| 34 | `qwen4-max` | `legs.qwen.model` | migrates-with-driver-work |
| 35 | Qwen effort `max` | `legs.qwen.reasoningEffort` | migrates-with-driver-work |
| 36 | Qwen timeout 300000 ms | `legs.qwen.timeoutMs` | migrates-with-driver-work |
| 37 | Qwen stdin instruction | `legs.qwen.payload.stdinInstruction` | migrates-with-driver-work |
| 38 | Qwen argv shape | `legs.qwen.argvTemplate` | migrates-with-driver-work |
| 39 | OpenRouter default model (driver types twin of #23) | `legs.openrouter.defaultModel` | **owned-by-config-now** — same single key as #23; driver consumer migrates-with-driver-work |
| 40 | Omp thinking `max` | `legs.openrouter.thinking` | migrates-with-driver-work |
| 41 | Omp timeout 300000 ms | `legs.openrouter.timeoutMs` | migrates-with-driver-work |
| 42 | Omp file instruction | `legs.openrouter.payload.fileInstruction` | migrates-with-driver-work |
| 43 | `openrouter/` model prefix | `legs.openrouter.modelPrefix` | migrates-with-driver-work |
| 44 | `/gsd-poteto` | `tools.swarm.literals.uplift.swarmCommand` (also `tools.core.literals.command`) | migrates-with-driver-work |
| 45 | uplift max listed files 50 | `tools.swarm.literals.uplift.maxListedFiles` | migrates-with-driver-work |
| 46 | the three ci_uplift instructions | `tools.swarm.literals.uplift.instructions` | migrates-with-driver-work |
| 47 | swarm surface dirs | `tools.swarm.literals.uplift.swarmSurfaceDirs` | migrates-with-driver-work |
| 48 | uplift truthy set | `tools.swarm.literals.uplift.envTruthyValues` | migrates-with-driver-work |
| 49 | substrate timeout 5000 ms | `tools.substrate.literals.timeoutMs` | migrates-with-driver-work |
| 50 | substrate session prefix / host tag / event kinds | `tools.substrate.literals.sessionIdPrefix` / `.hostTag` / `.eventKinds` | migrates-with-driver-work |
| 51 | stage/feed env names + default-on posture | `tools.security.literals.stages.*`, `tools.trex.literals.*`, `tools.kb.literals.feedEnvName`, `tools.security.literals.panel.*` | migrates-with-driver-work |
| 52 | `REALM_SOCKET` | `tools.trex.literals.realmSocketEnv` | migrates-with-driver-work |
| 53 | `.muse/repro-plan.json` | `tools.trex.literals.planPath` | migrates-with-driver-work |
| 54 | KB pack caps (8/4/10000/2000/20/40) | `tools.kb.literals.maxChunks` / `.overfetch` / `.budgetMs` / `.queryChars` / `.maxFiles` / `.maxAddedLines` | migrates-with-driver-work |
| 55 | KB dir / index file / dir env | `tools.kb.literals.defaultDir` / `.indexFileName` / `.dirEnv` | migrates-with-driver-work |
| 56 | KB embed env names | `tools.kb.literals.embedUrlEnv` / `.embedModelEnv` | migrates-with-driver-work |
| 57 | panel secret min length 16 | `tools.security.literals.panel.secretMinLength` | migrates-with-driver-work |
| 58 | TREX detail 200 / excerpt 2000 chars | `tools.trex.literals.detailMaxChars` / `.evidenceExcerptChars` | migrates-with-driver-work |
| 59 | TREX max steps 32 | `tools.trex.literals.maxSteps` | migrates-with-driver-work |
| 60 | scratch prefixes + `prompt.txt` | `tools.ultrathink.literals.payload.scratchPrefixes` / `.fileName` (+ per-leg `payload.scratchPrefix`) | migrates-with-driver-work |

Notable absences the config deliberately does **not** invent
(FORENSIC-W3 §9): there is no round-cap literal (the loop is
convergence-bounded), no trigger-phrase literal, and no
Tailscale/VPS address literal for Substrate or Core.

## Grep proof

```
python3 actions/boot-config/check_literals.py
```

fails if any `owned-by-config-now` literal (the model IDs, the
reviewer pin, the runner image, scratch prefixes, boot timeouts, the
Core command, the TREX plan path, the KB dir) still appears hard-coded
in the boot-config action's own code. Scope note: the script scans
`actions/boot-config/*.py` except itself and `tests/`; `config/*.json`
is the owner and this README names literals only to map them.
Workflow/driver literals are covered by their migration states above,
not by this grep — claiming otherwise would be claiming a migration
that has not happened.

## Tests

```
python3 -m unittest discover -s actions/boot-config/tests -v
python3 actions/boot-config/resolve.py --validate-only
python3 actions/boot-config/check_literals.py
```

Negative fixtures live in `actions/boot-config/tests/fixtures/`
(each is the real config tree with exactly one defect): malformed
JSON, missing leg, missing required key, unknown tool, secret-shaped
value, wrong schemaVersion. Each must abort non-zero, print nothing
resolved, and name the offending key.
