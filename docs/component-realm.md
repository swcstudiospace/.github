# Realm — persistent sandboxes

**Role.** Gives every project a persistent sandbox. Runtimes and worktrees are
reconciled against finite states, and the workspace root is fail-closed.

![Realm](../profile/diagrams/component-realm.svg)

*Figure: Realm · persistent sandboxes.*

<details>
<summary>Text description of this diagram</summary>

Per-project sandboxes: runtimes and worktrees reconciled to finite states, with secure attach

- INTERNALS
- Sandbox requests · Event log · Persistent sandbox
- per project and per graph · reconciled states · per-graph JSONL · runtimes and worktrees per project
- source of truth
- Checkpoints
- Operator attach · Event log
- snapshot · restore · rcap2 UCAN + SIWS
- rcap2 UCAN + SIWS · source of truth for the graph
- Root guard · Anchor publish
- Checkpoint requests · Anchor publish
- fail-closed roots · admitted, not run
- snapshot and restore · deliberately not yet run
- Status (profile record)
- LIVE: 36 connector tools (MCP + ACP); blocked list empty.
- Anchor publish admitted but unexercised; the FSM programme has not started.
- Source: profile record as of 2026-12-08. Counts and status are the profile's own record, not re-verified here.

</details>

## Parts

| Part | What it does |
| --- | --- |
| **Runtimes and worktrees** | Reconciled against finite states. |
| **Event log** | One JSONL log per graph. It is the source of truth. |
| **Checkpoints** | Snapshot and restore of a sandbox. |
| **Secure attach** | rcap2 UCAN + SIWS. |
| **Root guard** | A workspace root that is not root-owned is refused. The refusal is by design. |
| **Anchor publish** | Admitted, deliberately not yet exercised. |

## Interfaces

- **In:** sandbox requests per project and graph; operator attach; checkpoint requests.
- **Out:** a persistent sandbox per project; the event log; anchor publishes (not yet run).

## Status

Profile record, 2026-12-08: **LIVE**, 36 connector tools (MCP and ACP); blocked
list empty. Anchor publish is admitted but unexercised, and the FSM programme has
not started. It starts on the operator's word.
