# Five-bot review hierarchy (Muse > Claude > DeepSeek > Qwen > OpenRouter)

Owner direction (extends the 2026-12-10 three-bot decision; 2026-12-18):
the ultrathink review driver runs five review bots that replace each
other in a fixed hierarchy. Muse stays primary; when it cannot serve a
review, Claude (Anthropic API) takes over; then DeepSeek (DeepSeek API),
then Qwen, then OpenRouter (via the omp CLI). Claude and DeepSeek are
API-key providers (no CLI install); the org caller template
(`workflow-templates/muse-review.yml`) installs the Muse, Qwen and Omp
CLIs and passes the hierarchy env and API keys. The driver itself lives
in `swcstudiospace/ultrathink` (`src/ship/muse-ci.ts` and its reviewer
modules) at the pinned `REVIEWER_REF`.

## The hierarchy

| Order | Bot | Transport / CLI | Model | Credential | Max reasoning |
| --- | --- | --- | --- | --- | --- |
| 1 (primary) | Muse | `muse exec` | `muse-ember-1.0` (pinned) | `MUSE_AUTH_JSON` + `MUSE_OAUTH_TOKEN` | `--reasoning-effort max` |
| 2 (fallback) | Claude | Anthropic Messages API (`api.anthropic.com`) | `claude-haiku-5-5` (`ULTRATHINK_CLAUDE_REVIEW_MODEL`) | `ANTHROPIC_API_KEY` | single completion, `max_tokens` 4096 |
| 3 (fallback) | DeepSeek | DeepSeek API (`api.deepseek.com`; text diff only) | `deepseek-v4-flash-vision-exp` (`ULTRATHINK_DEEPSEEK_REVIEW_MODEL`) | `DEEPSEEK_API_KEY` | single completion, `max_tokens` 4096 |
| 4 (fallback) | Qwen | `qwen` | `qwen4-max` | `QWEN_AUTH_JSON` | settings `model.reasoningEffort: "max"` (the CLI has no reasoning argv flag) |
| 5 (fallback) | OpenRouter | `omp -p` | `meta/muse-ember-1.1:free` (default, swappable) | `OPENROUTER_API_KEY` | `--thinking max` |

- **Trigger: any transport failure** (owner chose `any_error`, not just
  quota exhaustion): auth failure, quota/usage rejection, timeout,
  crash, malformed output — any failure of the current bot falls
  through to the next.
- **Replace-on-failure, sticky per run**: once a run falls to a lower
  bot, it stays there for the rest of that run (including fix-loop
  iterations); it does not bounce back to Muse mid-run.
- **Fail-open at the provider layer**: the fallback credentials are
  soft-fail. An absent `ANTHROPIC_API_KEY`, `DEEPSEEK_API_KEY`,
  `QWEN_AUTH_JSON` or `OPENROUTER_API_KEY` skips that leg (named in the
  final error when every leg fails), never a job error, so Muse-only
  runs keep working exactly as before. Muse itself keeps its existing
  fail-closed contract (REQ-MR-04): with no Muse credential the driver
  still exits before any review. If every bot in the chain fails, the
  run fails — fail-open means fallback absence never breaks a run Muse
  could have served, not that a review is skipped.

## Split trigger policy (HITL H2, 2026-12-14)

The original decision above (any transport failure falls through)
is **superseded for the merge-gate lane only** and reconciled with
the `provider-select` exhaustion-only contract:

| Lane | Advance rule | On auth/outage/malformed |
| --- | --- | --- |
| Merge gate (this driver) | Usage exhaustion only, via `provider-select` selection file | Retry once, then fail loudly — no silent downgrade of the gate |
| Advisory (triage, digest, non-gating review) | Any transport error, sticky per run | Falls through Muse → Claude → DeepSeek → Qwen → OpenRouter |

All-exhausted at the gate fails closed: no review, no merge.
Review mode is ordered fallback (U5), not a sequential panel.
Activation: `docs/three-bot-activation.md`.

## Swapping the OpenRouter model

Three ways, highest precedence first:

1. **Env override**: `ULTRATHINK_REVIEW_MODEL` still overrides
   everything (existing driver contract).
2. **From chat**: `ultrathink review model <id>` (slash command) sets
   the model for subsequent runs.
3. **Config**: `ship.openrouterModel` in the ultrathink ship config;
   default `meta/muse-ember-1.1:free`.

In CI the template feeds the model through the org/repo variable
`ULTRATHINK_OPENROUTER_MODEL`, passed to the driver step as the env of
the same name and defaulting to `meta/muse-ember-1.1:free` when the
variable is unset. To change the CI model without a commit:

```sh
gh variable set ULTRATHINK_OPENROUTER_MODEL --org swcstudiospace --visibility all --body "<openrouter model id>"
```

### Claude and DeepSeek models

The Claude and DeepSeek legs default to `claude-haiku-5-5` and
`deepseek-v4-flash-vision-exp`; override without a commit:

```sh
gh variable set ULTRATHINK_CLAUDE_REVIEW_MODEL --org swcstudiospace --visibility all --body "claude-haiku-5-5"
gh variable set ULTRATHINK_DEEPSEEK_REVIEW_MODEL --org swcstudiospace --visibility all --body "deepseek-v4-flash-vision-exp"
```

An invalid model id fails the leg naming the variable; the driver never
substitutes another model.

## Secrets and variables — exact provisioning commands

All review secrets are org-level with `--visibility all`, matching the
existing `MUSE_*` secrets. **Never echo a secret value**; the commands
below read from files or stdin, and the `jq` bundling one-liner writes
straight to a mode-0600 file without printing token values.

### ANTHROPIC_API_KEY (fallback bot #2 — Claude API)

```sh
# Paste the key at the hidden prompt (no shell history, no echo):
gh secret set ANTHROPIC_API_KEY --org swcstudiospace --visibility all
# Or from a file that holds only the key:
gh secret set ANTHROPIC_API_KEY --org swcstudiospace --visibility all < /path/to/anthropic-api.key
```

### DEEPSEEK_API_KEY (fallback bot #3 — DeepSeek API)

```sh
# Paste the key at the hidden prompt (no shell history, no echo):
gh secret set DEEPSEEK_API_KEY --org swcstudiospace --visibility all
# Or from a file that holds only the key:
gh secret set DEEPSEEK_API_KEY --org swcstudiospace --visibility all < /path/to/deepseek-api.key
```

### OPENROUTER_API_KEY (fallback bot #5; also usable by qwen's OpenAI route)

```sh
# Paste the key at the hidden prompt (no shell history, no echo):
gh secret set OPENROUTER_API_KEY --org swcstudiospace --visibility all
# Or from a file that holds only the key:
gh secret set OPENROUTER_API_KEY --org swcstudiospace --visibility all < /path/to/openrouter.key
```

### QWEN_AUTH_JSON (fallback bot #4)

A JSON bundle of the subscription host's two `~/.qwen` files:
`{"settings": <settings.json object>, "credentials":
<subscription_credentials.json object>}`. Build it on the enrolled host
without printing any token value:

```sh
umask 077
jq -n --slurpfile s "$HOME/.qwen/settings.json" \
      --slurpfile c "$HOME/.qwen/subscription_credentials.json" \
      '{settings: $s[0], credentials: $c[0]}' > /tmp/qwen-auth-bundle.json
gh secret set QWEN_AUTH_JSON --org swcstudiospace --visibility all < /tmp/qwen-auth-bundle.json
rm -P /tmp/qwen-auth-bundle.json 2>/dev/null || rm -f /tmp/qwen-auth-bundle.json
```

The `qwen-auth` composite (and the template's inline step) writes the
two objects back to `$HOME/.qwen/settings.json` and
`$HOME/.qwen/subscription_credentials.json` at mode 0600 on the runner.
There is deliberately **no preflight**: the subscription access token
is short-lived (~900 s) and refreshes via auth.qwen.ai, so a usage probe
in CI could race the host's token rotation — concurrent CI + host use
can invalidate each other's refresh token. A qwen transport failure in
the driver simply falls through to OpenRouter. Re-enrol (re-run the
commands above) after a host re-login if CI reviews start falling
through persistently.

### SUBSTRATE_URL / SUBSTRATE_TOKEN (work-order emission from CI)

```sh
gh secret set SUBSTRATE_URL --org swcstudiospace --visibility all --body "https://<substrate host>"
gh secret set SUBSTRATE_TOKEN --org swcstudiospace --visibility all   # paste bearer at hidden prompt
```

### MUSE_PANEL_SECRET (review panel shared secret)

```sh
gh secret set MUSE_PANEL_SECRET --org swcstudiospace --visibility all   # paste at hidden prompt
```

### ULTRATHINK_OPENROUTER_MODEL (variable, not a secret)

Optional; unset means the default `meta/muse-ember-1.1:free`.

```sh
gh variable set ULTRATHINK_OPENROUTER_MODEL --org swcstudiospace --visibility all --body "meta/muse-ember-1.1:free"
```

## Env the template passes to the driver

| Env | Value | Purpose |
| --- | --- | --- |
| `ULTRATHINK_REVIEW_HIERARCHY` | `"on"` | Enables the five-bot chain |
| `ULTRATHINK_CLAUDE_REVIEW_MODEL` | `vars.ULTRATHINK_CLAUDE_REVIEW_MODEL` or `claude-haiku-5-5` | Claude leg model |
| `ULTRATHINK_DEEPSEEK_REVIEW_MODEL` | `vars.ULTRATHINK_DEEPSEEK_REVIEW_MODEL` or `deepseek-v4-flash-vision-exp` | DeepSeek leg model |
| `ANTHROPIC_API_KEY` | secret | Claude leg auth (Anthropic API) |
| `DEEPSEEK_API_KEY` | secret | DeepSeek leg auth (DeepSeek API) |
| `ULTRATHINK_OPENROUTER_MODEL` | `vars.ULTRATHINK_OPENROUTER_MODEL` or `meta/muse-ember-1.1:free` | Bot #5 model |
| `OPENROUTER_API_KEY` | secret | Bot #5 auth (omp reads it from env; no login/store needed) |
| `SUBSTRATE_URL` / `SUBSTRATE_TOKEN` | secrets | Substrate work-order emission |
| `ULTRATHINK_CI_UPLIFT` | `"on"` | CI uplift pass |
| `MUSE_PANEL_SECRET` | secret | Review panel |
| `QWEN_AUTH_JSON` | secret | Consumed by its own install step, not the driver step |

Permissions are unchanged: top-level read-only, job-level
`contents/checks/pull-requests: write` for the driver's fix pushes,
verdict check run and merge arming (ultrathink workflow policy
W-R2/W-R4). No new grants are needed for the fallback bots.

## REVIEWER_REF bump procedure

The template pins the reviewer source at `REVIEWER_REF` (job env) — a
40-hex commit of `swcstudiospace/ultrathink`, never a branch (ADR-0021).
The hierarchy env above is **inert** until that pin moves to a commit
whose driver reads it. The pending bump is owned by the orchestrator
and happens only after the driver PR merges:

1. Merge the ultrathink driver PR (five-bot hierarchy + five-tool
   wiring) and take the merged commit SHA on `main`.
2. Edit `REVIEWER_REF` in `workflow-templates/muse-review.yml` to that
   SHA and remove the `PENDING BUMP` comment.
3. Make the **identical** edit in every caller repo's
   `.github/workflows/muse-review.yml` (ADR-0021: bumps are deliberate,
   identical edits in every caller; the ultrathink repo's own self-review
   caller has no `REVIEWER_REF` and picks the driver up from its own
   checkout).
4. Land the bumps as PRs; the next review run on each repo exercises the
   hierarchy. Record the new proof level in `docs/catalogue.md` entry 1
   only after a real run.

## New composites

- `actions/install-qwen-cli` — npm install of
  `@qwen-code/qwen-code@<version>` (org pin `0.28.6`), proven with
  `qwen --version`; artifacts live in the runner's global npm prefix,
  never the workspace.
- `actions/install-omp-cli` — `curl -fsSL https://omp.sh/install | bash`
  to `~/.local/bin` + `GITHUB_PATH`; the installer has **no version
  pin**, so the optional `version` input is an expected-version check
  that fails closed on mismatch (empty accepts the served build).
- `actions/qwen-auth` — soft-fail materialization of the
  `QWEN_AUTH_JSON` bundle (see above); malformed bundles fail closed,
  an empty secret is a no-op note.

The review template inlines the same logic (its convention — the Muse
install is inline too); org workflows that check out `./.org-ci` use the
composites, exactly as they use `install-muse-cli`/`muse-auth` today.
Claude and DeepSeek are API-key providers (`ANTHROPIC_API_KEY`,
`DEEPSEEK_API_KEY`) called directly by the driver over HTTPS, so they
need no CLI install composite.

## Template hardening (2026-12-10)

The org Muse Review template (`workflow-templates/muse-review.yml` and
the org's own caller in `.github/workflows/muse-review.yml`) was hardened
to match the proven gsd-pstack caller:

- Same-repo fork guard: the job is skipped for pull requests whose head
  repository is not the base repository.
- `persist-credentials: false` on the PR-head checkout: the workflow
  token is never persisted into PR-controlled code (the driver pushes
  via its own `muse-code-review[bot]` token).
- `MUSE_SHA256` pin: the Muse manifest entry must match the pinned
  artifact digest before anything is downloaded.
- Pinned omp `--ref` (`v19.4.11`): the installer verifies the binary
  sha256 against the release signed manifest.
- Installs run before credential materialization (Muse auth, Qwen auth).
- Declared dispatch inputs: `head_sha` and `head_author` are declared
  workflow_dispatch inputs, resolved from the PR when empty.
