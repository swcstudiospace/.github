# Expansion ship status (2026-12-15, sandbox)

**Not shipped.** The sandbox cannot push, open a PR, run CI or merge:

- no `gh`; `api.github.com` is unreachable;
- `.git` is `root`-owned, so no commit is possible;
- realm-written files are `root:0600`, so the sandbox cannot read `red-team.mjs` or the workflows it would verify;
- release-asset bytes come from `release-assets.githubusercontent.com`, which is blocked.

## Verified in this run

| Check | Result |
| --- | --- |
| origin `main` vs local HEAD | both `b4768e6` |
| Expansion branch on origin | absent (`feat/code-actions-expansion-3bot-dac-redteam`) |
| O5 collision check (replaces `gh pr list`) | open PRs: #43, #44, #45, #46, #47, #49. Overlap with Expansion files: **#46 `.github/workflows/muse-review.yml` only**. #43, #44, #45, #47, #49: none |
| Closed PRs touching Expansion files | #16, #34, #35, #36, #39, #42, #48. Not open. Ancestry misreads squash merges, so they look unmerged |
| Shared-file contamination | `README.md` and `docs/catalogue.md` held toolkit hunks. The hunks are saved in `.gsd/toolkit-root-readme-catalogue.patch` (sha256 `4a56cf53…`; `git apply --check -R` passed against the working tree) and reverted. Both files are now sha256-identical to their originals (`README.md` `abb305b8…`, `docs/catalogue.md` `02cb3471…`) |

## Not done, and why

- **Step 1b amendments (ADDENDUM items 1–5): not applied.** Catalogue row 36 exists in two versions: HANDOFF §1b(b) and ADDENDUM item 2. ADDENDUM is the later run, and it is recommended. Owner to confirm before applying.
- **Step 2 verification:** the sandbox cannot run `red-team.mjs`. The first real run is the host or CI.

## Host sequence

0. Delete `docs/probe-delete-me.md` and `.gsd/probe-delete-me.md`. `chmod 644` the realm-written files.
1. Normalise `.planning/`. Create `.github/DISCUSSION_TEMPLATE/` with the bodies from `docs/github-suite-gaps.md`.
2. Apply Step 1b: ADDENDUM items 1–5, with row 36 as above. Review each diff.
3. `node --check red-team.mjs`; `node red-team.mjs --mode enforce` (expect 8/8, exit 0); `--check-yaml` on the four files; `python3 -m unittest` for provider-select and the policy checks; `actionlint`.
4. Branch from `b4768e6`. Stage **explicit Expansion paths only**. Do not stage these toolkit-only paths: `profile/README.md`, `profile/diagrams/`, `docs/architecture.md`, `docs/core-gsd-pstack.md`, `docs/component-*.md`, `docs/pin-bump-runbook.md`, `actions/README.md`, `actions/provider-select/`, `.github/actions/provider-select/`, `actions/setup-core/`, `.gsd/toolkit-*`, `.gsd/staged-setup-core-action.yml`.
5. Open the PR via `ultrathink-ship`. Ride the gate to a genuine 5/5 with green CI. Run the U4 flip per the ADDENDUM.
6. Rebase risk: #46 edits `.github/workflows/muse-review.yml`. If #46 merges first, rebase Step 1b item 4 onto it.
7. Toolkit branch (stacked on the Expansion branch): after the Expansion commit, `git apply .gsd/toolkit-root-readme-catalogue.patch`.
