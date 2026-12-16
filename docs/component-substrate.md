# Substrate — the memory fabric

**Role.** The shared memory and coordination layer that every agent and bot reads
and writes. It keeps the record that steers the next task.

![Substrate](../profile/diagrams/component-substrate.svg)

*Figure: Substrate · the memory fabric.*

<details>
<summary>Text description of this diagram</summary>

Shared memory and coordination: Postgres index, hash-chained ledger, memory graph, knowledge base

- INTERNALS
- Sessions and events · Work orders · Recall for next task
- agents write; HTIL bus reads · Postgres · sessions · event-driven queue · memory steers the next loop
- HTIL bus · first claim wins
- Project planning state · Queued work orders
- hash-chained log · derived memory
- .planning ingested as graph · to the session lane
- GreptimeDB backend · Hindsight
- Anchors
- Ledger writes · Anchor roots
- LightRAG corpora · Solana devnet
- from Ultrathink, Swarm, Realm · roots and counts only
- project-curated · roots + counts
- Status (profile record)
- LIVE: 89 MCP tools at operator parity, including the queue's five.
- Two-claimant queue proof passed on the production deployment.
- Source: profile record as of 2026-12-08. Counts and status are the profile's own record, not re-verified here.

</details>

## Parts

| Part | What it does |
| --- | --- |
| **Coordination index** | Postgres: sessions and the shared HTIL bus. |
| **Work-order queue** | Event-driven, first-claim-wins. Escalations from the Spark lane are drained by sessions in the session lane. |
| **Ledger** | Append-only and hash-chained, on GreptimeDB. Each step leaves its record here. |
| **Memory graph** | Derived memory graph (Hindsight). |
| **Knowledge base** | LightRAG over the projects' curated corpora. |
| **Anchors** | Solana devnet. Carries roots and counts only, never payloads. |

It also ingests the projects' planning state, so file relationships mirror project state.

## Interfaces

- **In:** session events from agents; `.planning/` state; ledger writes from Ultrathink, Swarm and Realm.
- **Out:** recall for the next task; queued work orders; anchor roots.

## Status

Profile record, 2026-12-08: **LIVE in production**, 89 MCP tools at operator
parity, including the queue's five. The two-claimant queue proof passed on the
production deployment. The KB programme is mid-flight: corpora for the projects
without one were still being built at that date.
