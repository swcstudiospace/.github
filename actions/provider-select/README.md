# provider-select — exhaustion-only provider hierarchy

Composite action implementing the Wave 2 provider-select contract for the
five-bot hierarchy **Muse > Claude > DeepSeek > Qwen > OpenRouter** (`docs/three-bot-review.md`).
It selects **exactly one** provider for a job and writes the selection to a
job-scoped selection file **before any provider/review step runs**, so
parallel provider runs are structurally impossible and every later step
conditions on one recorded decision.

This supersedes the shipped driver's *any-transport-failure* fall-through
for the actions that adopt provider-select: under this contract, **only
usage exhaustion advances the hierarchy**.

## Failure taxonomy

| Class | Behaviour |
| --- | --- |
| `usage-exhausted` | Advance to the next provider (Muse → Claude → DeepSeek → Qwen → OpenRouter). All five exhausted → **fail closed** (exit 3, no provider selected, no review, no merge). |
| `auth-invalid` | Retry once with backoff, then **fail loudly** (exit 2). Never downgrade. |
| `subscription-inactive` | Retry once with backoff, then **fail loudly**. Never downgrade. |
| `provider-outage` | Retry once with backoff, then **fail loudly**. Never downgrade. |
| `malformed-output` | Retry once with backoff, then **fail loudly**. Never downgrade. |

Unknown/unmatched failures classify **conservatively**: unmatched provider
output → `malformed-output`; an empty result with a non-zero exit →
`provider-outage`. An unknown failure is **never** `usage-exhausted`.

## Per-provider exhaustion signals

| Provider | Signal | Limitation |
| --- | --- | --- |
| Muse | Patterns in `muse usage` preflight output (`classify.py`: usage/quota/weekly-limit wording, e.g. "weekly usage limit reached", "usage exhausted", "insufficient credits"). The action runs `muse usage` itself, or classifies a caller-captured file (`muse_usage_output_file`). | Pattern-based: wording the CLI has never emitted cannot be listed in advance, so unmatched failures fall to the conservative classes above rather than advancing. |
| Claude (Anthropic API) | HTTP **401/403** auth-invalid, **402/429** usage-exhausted, 5xx provider-outage, and quota wording in the first real invocation (`claude_http_status` / `claude_probe_output_file`). | No reliable preflight exists; without a supplied probe/status, reaching Claude selects it tentatively (`matched_pattern: no-probe-supplied`) and the first invocation must be classified with `classify.py`. |
| DeepSeek (DeepSeek API) | Same HTTP and wording classification as Claude (`deepseek_http_status` / `deepseek_probe_output_file`). | No reliable preflight exists; without a supplied probe/status, reaching DeepSeek selects it tentatively (`matched_pattern: no-probe-supplied`). |
| Qwen | **No reliable preflight signal exists** — by design (see `actions/qwen-auth`): the subscription token is short-lived (~900 s) and a probe could race the host's token rotation. When the earlier legs are exhausted, Qwen is selected *tentatively* (recorded in the selection file with `matched_pattern: no-preflight-by-design`) and **Qwen's first real invocation must be classified** with `classify.py` (plan n6 default): if that classification is `usage-exhausted`, the caller advances to OpenRouter; any other failure class follows the retry-once-then-fail-loudly rule. | Exhaustion is only knowable after a real Qwen invocation has failed; there is no preflight proof Qwen can serve. |
| OpenRouter (via Omp) | HTTP **402** / **429** responses and quota/credits wording in Omp output (`openrouter_http_status` / `openrouter_probe_output_file`). | Without a supplied probe/status, reaching OpenRouter selects it tentatively; its invocation output must likewise be classified with `classify.py`. |

`classify.py` is usable standalone by any step that runs a provider:

```sh
python3 ./.org-ci/actions/provider-select/classify.py \
  --provider qwen --exit-code 1 --output-file qwen-first-invocation.log
# -> {"provider": "qwen", "classification": "...", "action": "advance|retry-once-then-fail|select", ...}
```

## Selection file

Default `provider-selection.json` in the job workspace (input
`selection_file`), schema `provider-selection/v1`:

```json
{
  "provider": "qwen", "model": "qwen4-max",
  "reason": "previous-provider-usage-exhausted",
  "evidence": [{"provider": "muse", "classification": "usage-exhausted", "matched_pattern": "...", "evidence_excerpt": "...", "attempt": 1}],
  "override": {"used": false},
  "run_id": "...", "run_attempt": "...", "repository": "...", "actor": "...",
  "schema": "provider-selection/v1"
}
```

Evidence excerpts are truncated to 200 chars; no secret is read or recorded.
Callers that want the file retained upload it themselves, e.g.
`actions/upload-artifact` with `name: provider-selection-${{ github.run_id }}`
— the composite deliberately uploads nothing (house composites are
runner-local; see `actions/muse-auth`).

## How provider steps condition on the selection (muse-review.yml)

Provider-select runs as the first provider-related step; **every**
provider step then conditions on its outputs. The exact snippet (wiring it
into `.github/workflows/muse-review.yml` is owned by Wave 2 unit U3 — this
unit ships the action plus this contract and does not edit that workflow):

```yaml
      - name: Select review provider
        id: provider
        uses: ./.org-ci/actions/provider-select
        with:
          claude_model: ${{ vars.ULTRATHINK_CLAUDE_REVIEW_MODEL || 'claude-haiku-5-5' }}
          deepseek_model: ${{ vars.ULTRATHINK_DEEPSEEK_REVIEW_MODEL || 'deepseek-v4-flash-vision-exp' }}
          openrouter_model: ${{ vars.ULTRATHINK_OPENROUTER_MODEL || 'meta/muse-ember-1.1:free' }}
          # force_provider: claude   # testing only; repo-admin gated, recorded

      - name: Run Muse review
        if: steps.provider.outputs.provider == 'muse'
        # ... existing Muse step, unchanged ...

      - name: Run Qwen review
        if: steps.provider.outputs.provider == 'qwen'
        # ... Qwen step ...

      - name: Run OpenRouter review
        if: steps.provider.outputs.provider == 'openrouter'
        # ... Omp/OpenRouter step ...
```

Because selection fails the job (non-zero) for every non-exhaustion
failure and for all-providers-exhausted, no conditioned step runs at all
in those cases — fail-closed by construction.

## Manual override (`force_provider`, admin-gated, recorded)

For testing, `force_provider: muse|claude|deepseek|qwen|openrouter` skips probing and
selects that provider — **only** when the triggering actor is a repository
admin. The gate follows the repo's `gh api` pattern: the action checks
`gh api repos/<repo>/collaborators/<actor>/permission` and requires
`admin`. A caller-supplied `actor_permission` value is never trusted:
the input is deprecated and ignored (kept only so existing callers do
not break silently at the composite boundary; supplying it prints a
deprecation warning) and `actor` is likewise deprecated/ignored --
the check always runs in the action against `github.actor`. Migration:
remove both inputs and ensure the job token can read collaborator
permissions; callers that relied on delegating the check without `gh`
access will now fail closed.
A refused override fails the job. A honoured override records itself
three ways: a `::notice::` log line naming the provider and actor, a
job-summary entry, and `"override": {"used": true, "forced_provider": …,
"actor": …}` in the selection file (also the `override_used` output).

## Inputs / outputs

See `action.yml` — every input and output carries a description there.
Inputs: `force_provider`, `actor`, `actor_permission` (deprecated,
ignored — remove it), `provider_order`, `backoff_seconds`,
`selection_file`, `muse_model`, `qwen_model`, `openrouter_model`,
`muse_usage_output_file`, `qwen_probe_output_file`,
`openrouter_probe_output_file`, `openrouter_http_status`, and one
`<provider>_probe_exit_code` per provider.

Pass the captured call's exit code with every probe output file. Without it the
code is taken as 0, and text that matches no failure pattern classifies `ok`. A
non-zero code only makes the result stricter: launch errors classify
`provider-outage` and unmatched text `malformed-output`. No exit code makes a
launch error count as exhaustion: quota wording beside one (for example "failed
to spawn") is `provider-outage` even with code 0. A missing or unreadable output
file, or an exit code or HTTP status that is not an integer, is a failed call.

### Trust boundary

The `with:` inputs are the calling workflow's own statements about calls it
made, and the action believes them: a caller that writes the capture file can
already make it say anything. Never fill a probe input from untrusted event data
(an issue or pull request title, a dispatch input from someone you do not trust).
What the action defends against is everything that is not a `with:` input: every probe
and selection setting it reads is set in the step's own `env:`, which wins over job-level
`env:` and over `$GITHUB_ENV` written by an earlier step. And no input can claim
success: an exit code of 0 and a 2xx status each classify exactly as if they had
not been given, so a captured failure still classifies by its text.

Outputs: `provider`, `model`, `reason`, `provider_order`, `selection_file`, `override_used`.

## Provider order

`provider_order` (default `muse,claude,deepseek,qwen,openrouter`) sets the hierarchy: an ordered,
non-empty, duplicate-free subset of `muse`, `qwen` and `openrouter`. Unset uses
the default; an explicitly empty value or empty comma segments
(`muse,,qwen`, trailing commas) are invalid and fail with exit 2 before any
probe runs, never silently normalized to the default (segments are
trimmed and lowercased first, so `MUSE, QWEN` resolves to `muse,qwen`
and a value normalizing to the default order needs no admin gate --
the resulting order is identical). Any order other than the default
`muse,claude,deepseek,qwen,openrouter` — any reorder or trim, including muse-first
trims/reorders such as `muse,openrouter` or `muse,openrouter,qwen`, and any
non-muse-first order — deviates from the default hierarchy and requires a
repo admin, like `force_provider` — otherwise reordering would be an
ungated equivalent of forcing a weaker provider. A forced provider must
appear in the configured order. Adding a provider needs a probe, a classifier pattern
set and a `DEFAULT_MODELS` entry in `select_provider.py`; the input alone does not
add one.

## Tests

```sh
python3 -m unittest discover -s actions/provider-select/tests -v
```

Fixture-based (`fixtures/*.txt`): every class per provider, the
conservative unknown rule, hierarchy advance Muse→Claude→DeepSeek→Qwen→OpenRouter,
all-exhausted fail-closed, retry-exactly-once on `auth-invalid`, and the
admin gate on `force_provider`.
