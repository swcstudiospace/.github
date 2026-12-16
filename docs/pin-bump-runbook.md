# Pin bump runbook

Every third-party `uses:` in `.github/`, `actions/` and `workflow-templates/` is pinned to a full commit SHA (grep, 2026-12-15). The enforcing check is `tools/policy-checks/check_action_pins.py`; run it on any change that adds or bumps a pin (Procedure step 4) — do not merge on an annotated-pin table alone. Caller templates in `workflow-templates/` name the org's reusable workflows with the placeholder `@REPLACE-WITH-ORG-CI-RELEASE-SHA`. Adopters substitute the org CI release SHA.

This change added one new pin — `actions/checkout` in `actions/setup-core` (full SHA, `# v7.0.1` annotation, row below) — and bumped no existing pin. Known annotation gaps remain on existing pins (`setup-python` ×3, `setup-dotnet`, `upload-artifact`); annotate them on their next bump.

## Current pins

Checked 2026-12-15. Usage counts come from grep over `.github/workflows/`. Each annotated tag was resolved against upstream with `git ls-remote --tags`, and every annotation matches its SHA.

| Pin | SHA | Annotation | Used in | Notes |
| --- | --- | --- | --- | --- |
| `actions/checkout` | `3d3c42e5aac5ba805825da76410c181273ba90b1` | `# v7.0.1` | 37 workflow files, `setup-core` | Tag `v7.0.1` resolves to this SHA. |
| `actions/setup-python` | `6d4fd22b20465ccc0f7354476588e8df7c9ca0e0` | `# v7.1.0` on two uses; none on three | `ci-standard`, `detection-pipeline`, `muse-review`, `security-standard`, `validate` | Tag `v7.1.0` resolves to this SHA. Annotate all five on the next bump. |
| `actions/setup-node` | `949feb2413d6458794dcd2491c4babbbce0c15c1` | `# v7.1.0` | `muse-review`, `actions/setup-node-pinned` | Tag `v7.1.0` resolves to this SHA. |
| `oven-sh/setup-bun` | `0c5077e51419868618aeaa5fe8019c62421857d6` | `# v2` | `muse-review`, `actions/setup-bun-pinned` | Tags `v2` and `v2.2.0` resolve to this SHA. |
| `actions/setup-dotnet` | `a98b56852c35b8e3190ac28c8c2271da59106c68` | none | `ci-standard`, `security-standard` | Tag `v6.0.0` resolves to this SHA. Annotate on the next bump. |
| `actions/upload-artifact` | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` | none | 29 workflow files | Tags `v7` and `v7.0.2` resolve to this SHA. |
| Muse CLI | version `1.4.18-R8587.1`, sha256 `57732db89e25a58196c923b3790aa3e2a85b8d1ad5094492384792260e65b538` | `install-muse-cli` defaults | `actions/install-muse-cli` | Version and digest bump together. |
| Qwen Code CLI | `0.28.6` (npm `@qwen-code/qwen-code`) | `install-qwen-cli` default | `actions/install-qwen-cli` | npm version pin, not a digest. |
| Omp CLI | `ref` `v19.4.11`, `version` `19.4.11` | `install-omp-cli` defaults | `actions/install-omp-cli` | Bump together. Open risk 1. |

## Procedure

1. **Resolve upstream.** `git ls-remote --tags https://github.com/<owner>/<repo>` lists each tag with its commit. Annotated tags also show a peeled `^{}` line; use that commit. The REST API was unreachable from the build sandbox, while the git transport worked. Never copy a SHA from a blog or an LLM answer.
2. **One action per commit.** Bump every use of one action in one commit so the diff reviews cleanly. Keep the `# vX.Y.Z` annotation in step with the SHA.
3. **CLIs: version and digest together.** For `install-muse-cli`, take the sha256 from the lookaside manifest for the new version and set `version` and `sha256` in one commit. For `install-omp-cli`, set `ref` and `version` together. The composite fails closed unless `omp --version` reports the expected version.
4. **Local gates.** `python3 tools/policy-checks/check_action_pins.py .`; `python3 tools/policy-checks/check_workflow_hardening.py .`; `python3 tools/policy-checks/check_provider_select_sync.py .` when provider-select changes; `actionlint` on touched workflows.
5. **Ride the gate.** Open the PR. It merges only at a genuine 5/5 with all CI green. A pin bump and a guard change never share a commit.

## Open risks (not fixed by this change)

1. **`install-omp-cli` runs a remote installer.** It runs `curl -fsSL https://omp.sh/install | sh`, and the installer script is not pinned by digest. The installer checks the binary against the release's signed manifest, and the composite then checks the reported version. The same `curl … | sh` line also runs inline in `.github/workflows/muse-review.yml` and `workflow-templates/muse-review.yml`, so the composite is not the only path. `docs/three-bot-review.md` says `| bash`, while the code says `| sh -s --`; that drift is not fixed in this change (`docs/three-bot-review.md` is not changed here). Owner decision needed. Recommended: download `omp-linux-x64` from the pinned release and fail unless its sha256 equals a digest committed in the repo. The digest comes from the release's `SHA256SUMS.txt`, after the host verifies that file's `SHA256SUMS.txt.p7s` signature. Apply the change to all three sites in one PR. Evidence: the release page for `v19.4.11` lists `SHA256SUMS.txt`, its `.p7s` signature, and `omp-linux-x64`, `-arm64` and `-musl` variants. The repo (`can1357/oh-my-pi`) is inferred, so the host must confirm it against `omp.sh`. The sandbox cannot fetch release assets, so no digest was computed here.
2. **Unsubstituted template placeholders.** A caller that keeps `@REPLACE-WITH-ORG-CI-RELEASE-SHA` names a ref that does not exist. `[INFERENCE]`: GitHub rejects that when the workflow starts, so the failure is loud. Adoption must substitute the SHA.
3. **Catalogue wording on Omp.** `docs/catalogue.md` says the installer has no version pin. `ref` is pinned (`v19.4.11`), and the version check fails closed. The wording needs correcting in the next catalogue pass.

## Refusals

- No floating refs (`@main`, `@v7`) in any `uses:`. The SHA-pin guard fails the build.
- No bump is accepted on a digest that was not checked against the upstream manifest in the same change.
- A bump that changes a CLI's behaviour (new flags, new output wording) also updates the classifier fixtures in `actions/provider-select/fixtures/` when the wording changes.
