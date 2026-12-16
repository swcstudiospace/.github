# Realm — persistent sandboxes

**Role.** Gives every project a persistent sandbox. Runtimes and worktrees are
reconciled against finite states, and the workspace root is fail-closed.

![Realm](../profile/diagrams/component-realm.svg)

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
