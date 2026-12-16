# Composite actions

Building blocks that workflows and templates in this repo call. Each action's
`action.yml` is the source of truth for its inputs; this page is the index, with
the pin or version each one carries and the proof level its claims earned.

Proof levels follow the catalogue: **static-proven** = YAML and shape checks only;
**unit-proven** = a test in CI exercises it; **dispatch-proven** = run end to end.

| Action | Purpose | Pin or version | Proof |
| --- | --- | --- | --- |
| `install-muse-cli` | Installs the org-pinned `muse` CLI from the lookaside manifest; the artifact sha256 must match the pinned digest. | `version` + `sha256`, bumped together | static-proven |
| `install-omp-cli` | Installs the `omp` CLI at a pinned `--ref`; fails closed unless `omp --version` reports the expected `version`. The installer script is fetched from omp.sh at run time: open risk in the runbook. | `ref` v19.4.11 + `version` 19.4.11, bumped together | static-proven |
| `install-qwen-cli` | Global npm install of `@qwen-code/qwen-code` at a pinned version. | npm `0.28.6` | static-proven |
| `muse-auth` | Writes the enrolled Muse credentials from `MUSE_AUTH_JSON` to `~/.config/muse/auth.json` (mode 0600), proves them with `muse usage`, and fails closed if the secret is empty or does not authenticate. | none | static-proven |
| `qwen-auth` | Writes Qwen credentials from `QWEN_AUTH_JSON`. Empty secret is a no-op so Muse-only runs never break; a malformed bundle fails closed. | none | static-proven |
| `setup-node-pinned` | `actions/setup-node` at the org's pinned SHA; one bump point. | SHA `949feb24…` | static-proven |
| `setup-bun-pinned` | `oven-sh/setup-bun` at the org's pinned SHA; one bump point. | SHA `0c5077e5…` | static-proven |
| `provider-select` | Exhaustion-only provider hierarchy. Selects exactly one provider before any review step. `provider_order` sets the tier order. | none | unit-proven in `provider-select-tests.yml`; the `provider_order` tests are static until that workflow runs on the PR |
| `setup-core` | Checks out Core (GSD-Core + pstack) at a pinned 40-hex SHA and proves its python entry points run. | caller supplies `ref` | static-proven; first host run is in the ship packet |

## Rules every action follows

- Pins are full commit SHAs, with a `# vX.Y.Z` annotation where one exists. Floating refs fail the pin guard.
- Secrets are passed through `env:`, never interpolated into `run:`, and never echoed.
- Failures are loud and specific. An action that cannot prove its precondition exits non-zero; it never falls back to a weaker path.
- `actions/` is consumed by callers through `.org-ci`. Changing an action's inputs is a caller-visible change: update the caller template in `workflow-templates/` in the same PR.

## Pin bumps

See [`docs/pin-bump-runbook.md`](../docs/pin-bump-runbook.md).

## Source of truth for provider-select

`actions/provider-select` is the consumer-facing composite. `.github/actions/provider-select` is the in-repo copy that this repository's own workflows call. Keep the two trees identical: edit `actions/provider-select` and copy the change to `.github/actions/provider-select`. The policy check `tools/policy-checks/check_provider_select_sync.py` runs in the Policy checks job and fails on any drift. Removing the duplicate is a later wave. Interface changes are listed in `actions/provider-select/MIGRATION.md`.
