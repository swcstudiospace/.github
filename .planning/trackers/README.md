# Tracker payloads — SUPERSEDED as creation specs (2026-12-14 uplift)

The Ultrathink planner already created the tracker rows for this
programme: graph `ut-138515c6d5-13da9184`, Linear **SPE-48827 …
SPE-48884** (7 nodes, 51 sub-issues) + Notion mirrors. Per the uplift
(`Do not create additional Linear issues yourself`) and decision
**U2** (.planning is truth, Linear tracks, Notion mirrors):

1. **Create nothing.** `expansion-linear-issues.json` /
   `expansion-notion-pages.json` remain only as drafting source for
   descriptions; the authoritative mapping to existing rows is
   `.planning/graph-mapping.md`.
2. Host session flow: `ultrathink-kickoff` (resolve clarifications —
   done, register U1–U5 — set Task Implementing, create no rows) →
   build/verify → close satisfied sub-issues via the gateway
   `closeSubIssue` (Linear Done, then Notion Done; parents stay open)
   → `ultrathink-ship` opens the PR; `ultrathink-sync` writes links back.
3. Programme home P-SPE-15 remains the umbrella in Linear; link the
   SPE-48827 graph issues to it if the gateway supports relations —
   never a parallel project.
4. Status law: no item shows complete before its PR merges at 5/5 +
   green CI with SUMMARY/STATE updated to match.
