# Tracker map: milestones, GSD phases, Linear, Notion, PRs

Provenance tags: FETCHED = read through the tracker tool in this run. PLANNER = identifiers from the ultrathink graph payload, not re-read this run. REPO = repository file.

## Expansion milestone (graph ut-138515c6d5-13da9184)

| Node | Linear | Notion | GSD phases | PR | State | Provenance |
| --- | --- | --- | --- | --- | --- | --- |
| n1 Discover | SPE-48827 (+48834 to 48841) | from graph-mapping | 01 to 06 (all shipped with PR #50) | #50 merged b9df53d | merged; sub-issue closures not done | SPE-48827 FETCHED; subs REPO (graph-mapping.md) |
| n2 Decompose | SPE-48831 (+48842 to 48850) | from graph-mapping | 02 | #50 | merged; closures not done | REPO |
| n3 Tri-model | SPE-48830 (+48848 to 48858) | from graph-mapping | 01 | #50 | merged; closures not done | REPO |
| n4 DaC and Red Team | SPE-48829 (+48855 to 48862) | from graph-mapping | 03, 04 | #50 | merged; U4 flip done | SPE-48829 FETCHED (PR link added) |
| n5 Decisions | SPE-48828 (+48863 to 48870) | from graph-mapping | register | #50 | open by design (O1 to O5) | REPO |
| n6 Compare | SPE-48832 (+48871 to 48877) | from graph-mapping | 05 | #50 | merged | REPO |
| n7 Synthesize | SPE-48833 (+48878 to 48884) | from graph-mapping | 06 | #50 | merged | REPO |

## Current milestone (graph ut-09cb510bc3-290c2ec2, gsd-poteto request)

| Node | Linear | Notion page | GSD phase | PR | State | Provenance |
| --- | --- | --- | --- | --- | --- | --- |
| Task | none (Notion Task row) | 438bc1a0c7ae819a9541fb34885a7ba4 | this milestone | #51 | PR URL, PR number and branch written | FETCHED (Notion) |
| n1 Scope and ground truth | SPE-50942 | 438bc1a0c7ae81b9a974fd5d476d1fb3 | discovery (this file, INVENTORY.md) | none | partial | PLANNER |
| n2 Inventory | SPE-50944 | 438bc1a0c7ae81268138ccc06600b783 | inventory (INVENTORY.md) | none | partial, counts only | PLANNER |
| n3 Mapping | SPE-50943 | 438bc1a0c7ae8191b457c0ab7c322404 | this table | none | partial | PLANNER |
| n4 Actions upgrade strategy | SPE-50945 | 438bc1a0c7ae810384cad0b4fda17404 | actions (provider_order, setup-core, MIGRATION) | #51 | In Review | FETCHED (save_issue) |
| n5 Diagrams and docs structure | SPE-50946 | 438bc1a0c7ae8105b605ca863c39dda8 | diagrams and docs (12 SVGs, component pages, coverage checklist) | #51 | In Review | FETCHED (save_issue) |
| n6 Critique and HITL | SPE-50947 | 438bc1a0c7ae815f8e49eba7080458a3 | HITL-LOG.md | none | HITL batch pending | PLANNER |
| n7 Gates | SPE-50948 | 438bc1a0c7ae81fbabb4f10f65f470c6 | gates (baseline/gates.md) | none | baseline recorded; zizmor and gitleaks NOT RUN | PLANNER |
| n8 Wave plan | SPE-50949 | 438bc1a0c7ae81f58aebcafe49742e53 | this file | none | partial | PLANNER |

## Toolkit payload (.gsd/toolkit-trackers.json, phases 7 to 10)

- Not created as Linear issues. The payload asks for new parent issues, but row creation belongs to ultrathink-kickoff, and creating them here would duplicate graph rows. Left for kickoff.
- Commit messages on PR #51 cite SPE-49807 and SPE-49806. Those identifiers belong to a different graph (ut-5140ca9366-c471d2b3). Those citations are wrong. The PR body corrects them. History is not rewritten.

## Sync pass 2026-12-16

- Toolkit payload phases 7 to 10 (.gsd/toolkit-trackers.json) are superseded. Their content is the current graph's n4 (SPE-50945, Actions) and n5 (SPE-50946, diagrams and docs), which already exist with sub-issues. No new Linear parents were created, to avoid duplicates. Row creation stays with ultrathink-kickoff.

## Sync pass 2026-12-19

| Node | Linear | State now | Evidence |
| --- | --- | --- | --- |
| Expansion n1, n2, n3, n4, n6, n7 | SPE-48827, 48831, 48830, 48829, 48832, 48833 (+ sub-issues) | Done | PR #50 (b9df53d), U4 flip runs |
| Expansion n5 Decisions | SPE-48828 (+ 8 subs) | open | O1 deferred; O2 applied 2026-12-19; O3, O4 open |
| Toolkit n1, n3, n2, n4, n5, n6, n7 | SPE-50942, 50943, 50944, 50945, 50946, 50947, 50948 (+ sub-issues) | Done | PRs #51 to #56 |
| Toolkit n8 Wave plan | SPE-50949 (+ 8 subs) | In Progress | Phase 8 audit written; complete held (MILESTONE-AUDIT.md) |
| Wave 5 detections | SPE-47680 to 47684 | Done | detections #1, #5, #2 merged 2026-12-19; #6 caller permissions fix |

Every status above was written this run and is a tracker action, not proof of the work. The proof is the merged PR in the Evidence column.

## Graph ut-7310601d28-9807b5f6 (Run 8, 2026-12-20)

Parent SPE-47662. Notion Task row plus 11 Issue and 27 Sub-Issue rows in the Agent Task Graph data source; Linear state mirrored on every row.

| Node | Linear | State | Evidence |
| --- | --- | --- | --- |
| U1 re-review | SPE-52575 (+2) | Backlog | blocked on Muse quota |
| U2 re-pin | SPE-52576 (+3) | Done | /opt/org-github 4caefd7; third sub (re-pin after #65) Backlog |
| U3 governance | SPE-52580 (+3) | Done | detections #10; protection read back; pack-validate sub Backlog |
| U4 close-out | SPE-52577 (+3) | In Progress | Wave 7 finding disposed |
| U5 Sandchest runbook | SPE-52578 | In Review | .github #65 |
| U6 dead-man | SPE-52579 (+2) | In Review | .github #65 |
| U7 events and packs | SPE-52582 (+6) | In Review | .github #65, detections #11 |
| U8 promotion standard | SPE-52581 (+3) | In Review | .github #65 |
| U9 estate packs | SPE-52585 (+3) | In Review | detections #11 |
| U10 automation identity | SPE-52583 (+1) | In Review | .github #65 |
| U11 model pick | SPE-52584 (+1) | In Review | .github #65 |

Existing rows not touched: SPE-47685 (Sandchest App click), SPE-47689 (Wave 7), SPE-47677 and SPE-47678 (to close on the Z2 record).
