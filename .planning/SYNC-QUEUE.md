# Sync queue: updates not yet applied

| # | Target | Change | Why queued |
| --- | --- | --- | --- |
| 1 | Notion Task 438bc1a0c7ae819a9541fb34885a7ba4, field Checks | set to the final CI state on PR #51 | the Muse run has not finished |
| 2 | Linear SPE-48827 (Expansion parent) | comment: PR #50 merged at b9df53d under owner exception | posted this run, see TRACKER-MAP |
| 3 | Linear Expansion sub-issues in graph-mapping (n1: 48834, 48835, 48836, 48837, 48838, 48840, 48841) | close on PR evidence | not verified this run; closing needs each issue read and its Notion row found |
| 4 | Linear SPE-48839 (n1 host-pending: branch-protection reads) | record: main has no protection, rulesets none | the evidence is in required-checks.md; posting after the admin decision |
| 5 | Notion and Linear rows for toolkit phases 7 to 10 | create | not done: kickoff owns row creation (see TRACKER-MAP) |

## Status update (2026-12-16)

- Done: item 1 (Notion Task Checks set to Blocked), item 2 (Linear SPE-48827 comment posted).
- Done: six Linear nodes set to In Progress (SPE-50942, 50943, 50944, 50947, 50948, 50949).
- Still queued: items 3, 4 and 5 above.

## Status update 2026-12-16 (sync pass)

- Done: item 1 (Notion Task Checks set to Blocked), item 2 (SPE-48827 comment), item 3 (n1 closures, all eight), item 4 (SPE-48839 closed with protection evidence).
- Superseded: item 5 (toolkit rows). Covered by SPE-50945 and SPE-50946; no duplicate issues.
- Host-only, not a tracker action: first setup-core run on a scratch repository (toolkit handoff step).
