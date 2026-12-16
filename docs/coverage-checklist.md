# Coverage checklist: components and their docs

Each row is one component of the toolkit or of this repository. A row is "documented" when it has a text page and a diagram, both linked from here. Components that live in another repository have a summary here and a link out, per the default in `.planning/HITL-LOG.md`.

| Component | Lives in | Text | Diagram | Status |
| --- | --- | --- | --- | --- |
| Core (gsd-pstack): composition and `/gsd-poteto` | external Core repository | [core-gsd-pstack.md](core-gsd-pstack.md) | `core-gsd-pstack.svg` | documented (summary) |
| GSD-Core: the outer loop | external Core repository | [component-gsd-core.md](component-gsd-core.md) | `gsd-core-components.svg` | documented (summary) |
| pstack: execution inside each plan | external Cursor plugin | [component-pstack.md](component-pstack.md) | `pstack-components.svg` | documented (summary) |
| Python layer: `runner.py`, `tools.json`, dispatch | external Core repository | [component-python-layer.md](component-python-layer.md) | `dispatch-flow.svg` | documented (summary) |
| Ultrathink: planning layer | external repository | [component-ultrathink.md](component-ultrathink.md) | `component-ultrathink.svg` | documented (summary) |
| Substrate: memory fabric | external repository | [component-substrate.md](component-substrate.md) | `component-substrate.svg` | documented (summary) |
| Swarm: task graphs and subagents | external repository | [component-swarm.md](component-swarm.md) | `component-swarm.svg` | documented (summary) |
| Realm: persistent sandboxes | external repository | [component-realm.md](component-realm.md) | `component-realm.svg` | documented (summary) |
| Review gate: PR to main | this repository | [architecture.md](architecture.md) | `review-gate.svg` | documented |
| Provider hierarchy (`provider-select`) | this repository | [architecture.md](architecture.md); `actions/provider-select/README.md` | `provider-hierarchy.svg` | documented |
| GSPL loop | this repository (profile) | [architecture.md](architecture.md) | `gspl-loop.svg` | documented |
| Agents and bots (Omp, Muse, other) | this repository (examples) | [architecture.md](architecture.md) | `architecture.svg` | documented |
| Models exposed through the Toolkit layer | this repository (action defaults) | [architecture.md](architecture.md) | `architecture.svg` | documented |
| Composite actions (9 under `actions/`, plus one in-repo mirror) | this repository | `actions/README.md` (index) | none | text only: gap, no diagram |
| Workflows (39) and workflow templates (5) | this repository | [catalogue](catalogue.md) | none | text only: gap, no diagram |
| Detections | external repository | link only | none | link only (per default) |

## Open gaps

- The composite actions and the workflows have text but no per-component diagram. They are not documented as "fully covered".
- The external components are summaries. Their counts and statuses come from the profile record dated 2026-12-08 and were not re-verified here.

## Exhaustive inventory coverage

Generated from the files on this head. A row says named when the file stem appears in the catalogue, the actions index or the README: a name match, not a description. A row says MISSING when it does not. Diagrams are none for every row; no per-component diagram exists for these.

| Kind | Component | Text | Diagram |
| --- | --- | --- | --- |
| workflow | adr-drafter | named | none |
| workflow | advisory-impact-analysis | named | none |
| workflow | ci-first-responder | named | none |
| workflow | ci-standard | named | none |
| workflow | container-iac-scan-triage | named | none |
| workflow | cost-usage-anomaly | named | none |
| workflow | coverage-delta-review | named | none |
| workflow | detection-author | named | none |
| workflow | detection-deploy | named | none |
| workflow | detection-pipeline | named | none |
| workflow | detection-tune | named | none |
| workflow | engineering-digest | named | none |
| workflow | flaky-test-quarantine | named | none |
| workflow | intel-intake | named | none |
| workflow | licence-compliance | named | none |
| workflow | muse-bug-fix | named | none |
| workflow | muse-dependabot-fix | named | none |
| workflow | muse-docs-changelog | named | none |
| workflow | muse-feature-request | named | none |
| workflow | muse-review-reusable | MISSING | none |
| workflow | muse-review | named | none |
| workflow | muse-triage | named | none |
| workflow | performance-regression-watch | named | none |
| workflow | policy-as-code-check | named | none |
| workflow | postmortem-drafter | named | none |
| workflow | provenance-verify | named | none |
| workflow | provider-select-tests | named | none |
| workflow | red-team | named | none |
| workflow | release-gatekeeper | named | none |
| workflow | release-notes-composer | named | none |
| workflow | runner-queue-health | named | none |
| workflow | sast-finding-triage | named | none |
| workflow | secret-leak-response | named | none |
| workflow | security-standard | named | none |
| workflow | settings-drift | named | none |
| workflow | supply-chain-pin-audit | named | none |
| workflow | test-gap-hunter | named | none |
| workflow | validate | named | none |
| workflow | version-law-enforcement | named | none |
| composite | install-muse-cli | named | none |
| composite | install-omp-cli | named | none |
| composite | install-qwen-cli | named | none |
| composite | muse-auth | named | none |
| composite | provider-select | named | none |
| composite | qwen-auth | named | none |
| composite | setup-bun-pinned | named | none |
| composite | setup-core | named | none |
| composite | setup-node-pinned | named | none |
| template | ci-standard | named | none |
| template | detection-pipeline | named | none |
| template | muse-review | named | none |
| template | muse-triage | named | none |
| template | red-team | named | none |
