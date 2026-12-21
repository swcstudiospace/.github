# Sync queue: updates not yet applied

| # | Target | Change | Why queued |
| --- | --- | --- | --- |
| 1 | Notion Task 438bc1a0c7ae819a9541fb34885a7ba4, field Checks | set to the final CI state on PR #51 | the Muse run has not finished |
| 2 | Linear SPE-48827 (Expansion parent) | comment: PR #50 merged at b9df53d under owner exception | posted this run, see TRACKER-MAP |
| 3 | Linear Expansion sub-issues in graph-mapping (n1: 48834, 48835, 48836, 48837, 48838, 48840, 48841) | close on PR evidence | not verified this run; closing needs each issue read and its Notion row found |
| 4 | Linear SPE-48839 (n1 host-pending: branch-protection reads) | record: main has no protection, rulesets none | the evidence is in required-checks.md; posting after the admin decision |
| 5 | Notion and Linear rows for toolkit phases 7 to 10 | create | not done: kickoff owns row creation (see TRACKER-MAP) |
| 6 | Linear issue and Notion row for HITL O6 (re-review of #61, #62, #63, detections #8, #9; #62 first) | create as a blocking open item; close only on a recorded 5/5 per head | not written from CI (CI sessions make no tracker writes); the next owner or sync pass creates it. Until then HITL O6 and audit G9 are the record |

## Status update (2026-12-16)

- Done: item 1 (Notion Task Checks set to Blocked), item 2 (Linear SPE-48827 comment posted).
- Done: six Linear nodes set to In Progress (SPE-50942, 50943, 50944, 50947, 50948, 50949).
- Still queued: items 3, 4 and 5 above.

## Status update 2026-12-16 (sync pass)

- Done: item 1 (Notion Task Checks set to Blocked), item 2 (SPE-48827 comment), item 3 (n1 closures, all eight), item 4 (SPE-48839 closed with protection evidence).
- Superseded: item 5 (toolkit rows). Covered by SPE-50945 and SPE-50946; no duplicate issues.
- Host-only, not a tracker action: first setup-core run on a scratch repository (toolkit handoff step).

## Sync pass 2026-12-19 (gsd-poteto orchestration)

Linear (read back with `list_issues` / `get_issue` after the write):

- Done with their sub-issues: Expansion n1 SPE-48827, n2 SPE-48831, n3 SPE-48830, n4 SPE-48829, n6 SPE-48832, n7 SPE-48833; Toolkit SPE-50942, 50943, 50944, 50945, 50946, 50947, 50948. Wave 5 SPE-47680 with SPE-47681 to 47684.
- Left open on purpose: SPE-48828 (n5 decisions; O1 deferred, O3 and O4 open) and its 8 sub-issues; SPE-50949 (n8 wave plan; Phase 8 complete held) and its 8 sub-issues; Wave 6 SPE-47685, Wave 7 SPE-47689; programme parents SPE-46229 and SPE-47662.
- Not changed, unverified against git: SPE-47676 to 47678 (Wave 4 sub-issues), SPE-46252 to 46262 (older programme waves). Needs a per-issue read against the detections and provider-select history before closing.
- Comments with evidence posted on SPE-48827, 48828, 50942, 50943, 50944, 50947, 50948, 50949, 47680.

Notion (Agent Task Graph data source `collection://be3418f0-d2d8-411b-8677-fa8a95ee63be`): Issue and Sub-Issue rows of both graphs for the closed nodes set to Status Done, Linear State Done, Completed 2026-12-19. Rows for SPE-48828 (n5) and SPE-50949 (n8) untouched. The two Task rows are updated separately.

## Sync pass 2026-12-19 (Detection-as-Code)

Linear: SPE-46252, 46253, 46254, 46255 and 46259 set Done with evidence comments. The ultrathink graph ut-4629748565-de150c6d has no Linear issues or Notion rows (kickoff never ran), so ultrathink-sync had nothing to update. Notion graph rows for the earlier graphs are unchanged by this pass.

## Sync pass 2026-12-20 (Run 8)

Created (user-requested programming of the trackers; the ultrathink graph had no rows because kickoff never ran): Linear 11 node issues and 27 sub-issues under SPE-47662, Notion 1 Task, 11 Issue and 27 Sub-Issue rows, each Notion row carrying the Linear identifier and state. Read back from Notion by Graph ID: 39 rows, no duplicates.

Queued (after merge): set PR State and the Linear states of the In Review nodes to match the merged PRs; close SPE-47677, SPE-47678 on the Z2 record; SPE-47689 and SPE-47662 wait for SPE-47685.


## Sync pass 2026-12-21 (Run 9)

Linear (graph ut-7310601d28-9807b5f6 nodes are the Run 8 graph; Run 9 nodes SPE-52903 to SPE-52912 under SPE-47662): 30 sub-issues and nodes C,D,E,G,H,I,J set Done with PR links (#67 org: C,D,E,F,I,J; #12 detections: G,H). F (SPE-52903) stays In Progress on SPE-52943. SPE-52916 (detections caller re-pin) and SPE-52927 (template re-sync) stay open. SPE-47677 and SPE-47678 closed Done on the Z2 superseded record with evidence comments.

Notion: BLOCKED. Every read returns `restricted_resource` ("access limited because a payment failed; a workspace owner can pay the unpaid invoice"). R9 Issue/Sub-Issue rows were not created and existing rows were not updated in this pass. Retry the mirror after the invoice is paid; Linear is the current record.


## Sync pass 2026-12-21 (Run 11)

Linear: SPE-52916 Done (detections #15 + #16 merged at Muse pass). SPE-52575 (U1) commented with per-head verdicts: recorded 5/5 recreations for #60/#63/#64, dispositions for #61/#62/#65/#66/#67; node stays In Progress (no historical 5/5 attainable for superseded trees). SPE-52927 commented: full inventory (~100 repos behind; only .github current), detections synced, marketing exemplar #324 open at template-level findings. Parent SPE-47662 updated. Notion still blocked (workspace payment failed, `restricted_resource` — unchanged since Run 9 probes).
