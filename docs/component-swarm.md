# Swarm — graph engineering and subagents

**Role.** Decomposes work into tracked task graphs and runs them in parallel waves.
Assignments and gate verdicts are signed, so a claim is checked, not asserted.
Swarm steers the host's subagents. It never spawns them behind the host's back.

![Swarm](../profile/diagrams/component-swarm.svg)

## Parts

| Part | What it does |
| --- | --- |
| **Workpool** | Turns a brief into a subtask DAG. |
| **Scheduler waves** | Runs independent subtasks in parallel waves. |
| **Assignments** | Ed25519-signed. Only the orchestrator may assign. |
| **Verdicts** | Signed gate verdicts; proofs are checked, not asserted. |
| **Python oracle** | Effects stay in Python, the oracle for the Rust crates. |
| **Rust via PyO3** | Rust crates served through a PyO3 native module. |

## Interfaces

- **In:** a brief; the orchestrator's assignment; gate evidence.
- **Out:** steering instructions to the host's subagents; signed verdicts; task-graph state (waves, assignments, gates).

## Status

Profile record, 2026-12-08: **LIVE**, 12 connector tools at parity, including
signed assignments and gate verdicts. The workpool upgrade is in flight: #120
(the workpool layer) and #123 (the caller sync carrying four repo-law policy
deltas) have merged.
