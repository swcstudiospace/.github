# Ultrathink — the planning layer

**Role.** Turns a raw prompt into a dense XML-tagged specification and a Graph of
Thought before any code exists. It also owns the **Loop Contract**: the reference
semantics the other FSM programmes conform to.

![Ultrathink](../profile/diagrams/component-ultrathink.svg)

## Parts

| Part | What it does |
| --- | --- |
| **Uplift** | Rewrites the prompt into a spec: constraints, acceptance criteria, checks. |
| **Graph of Thought** | Nodes run understand → decompose → critique → ship. Each node can branch. |
| **Client loop** | The server poses each stage; the host agent answers; the server assembles the plan from the answers. |
| **Decisions** | Records each decision with its fallback and the reasons. |
| **Tracking gateway** | Materialises the plan as Linear issues with sub-issues, mirrored in Notion. |
| **ADLC FSM** | The Loop Contract: the reference state machine for the stack's programmes. |

## Interfaces

- **In:** the operator's prompt (kept verbatim) and host-agent answers to each stage. Recall from Substrate is not in the profile record: [INFERENCE].
- **Out:** the XML spec and graph; Linear and Notion rows; the Loop Contract the other FSMs follow.
- **Control:** the server poses each stage and the host agent answers it; the plan is assembled from those answers.

## Status

Profile record, 2026-12-08: **LIVE**, 9 connector tools at parity with the Omp
surface. Honest limit on the same record: the Release-Train anchor leg has run
dry-run only; the first live Solana devnet submit awaits operator authorisation.
