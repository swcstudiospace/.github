# Ultrathink — the planning layer

**Role.** Turns a raw prompt into a dense XML-tagged specification and a Graph of
Thought before any code exists. It also owns the **Loop Contract**: the reference
semantics the other FSM programmes conform to.

![Ultrathink](../profile/diagrams/component-ultrathink.svg)

*Figure: Ultrathink · the planning layer.*

<details>
<summary>Text description of this diagram</summary>

Rewrites a raw prompt into an XML-tagged spec and a Graph of Thought before any code exists

- INTERNALS
- Operator prompt · Uplift · XML spec + graph
- raw request, kept verbatim · prompt → XML spec · nodes → branches → · constraints, acceptance, nodes
- constraints · checks · critique → synthesis
- Client loop · Decisions
- Host agent · Issues and mirror
- host answers stages · recorded fallbacks
- answers each planning stage · issues, sub-issues, Notion
- server assembles · provider + reasons
- Tracking · ADLC FSM
- Operator decisions · Loop Contract
- Linear sub-issues · Loop Contract
- HITL answers, one at a time · reference semantics for FSMs
- mirrored in Notion · reference semantics
- Status (profile record)
- LIVE: 9 connector tools at parity with the Omp surface.
- Release-train anchor leg is dry-run only; first live submit awaits authorisation.
- Source: profile record as of 2026-12-08. Counts and status are the profile's own record, not re-verified here.

</details>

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
