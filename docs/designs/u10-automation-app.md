# U10: bot-authored PRs that are actually validated

Status: **design, no build.** Decision needed from the owner.

## Problem

A pull request authored with the workflow `GITHUB_TOKEN` does not trigger
`pull_request` workflows (GitHub's recursion guard). Automation PRs such as the
`promote-check` promote PRs therefore skip `Validate detection pack`: the one
gate the detections repository relies on. The hole widens with every new
automation.

## Options

| | Option | Owner click | Trade-off |
|---|---|---|---|
| A | **Dispatch validation on the bot's branch.** The workflow that opens the PR then runs `gh workflow run` for `validate` and `pack-validate` on that branch. `workflow_dispatch` is exempt from the recursion guard, and the resulting check runs attach to the head commit. | none | Needs `workflow_dispatch:` on the two workflows. Does not trigger *other* `pull_request` workflows (Muse review). |
| B | **An organisation GitHub App** whose installation token authors the PR (`actions/create-github-app-token`, SHA-pinned). | one App creation | Triggers every `pull_request` workflow like a human PR. A new credential to store and rotate. |
| C | A machine-user PAT. | account + token | Rejected: a seat, broad scope, expiry. |

## Recommendation

Smallest change first (A). Verify it before relying on it: open a throwaway bot PR
on a scratch branch, dispatch the two workflows, and confirm the required contexts
`Validate detection pack` and `pack-validate` show green on the head SHA and that
branch protection accepts them. If it does, no owner step is needed. Build B only
when automation needs other `pull_request` workflows to run on bot PRs (for example
the Muse review), at which point the App is also the right identity for
Sandchest-adjacent automation, but it stays a separate App from Sandchest's.

## Acceptance

A promote PR opened by automation cannot be merged with an unvalidated head: the
required checks exist on its head SHA, whichever option provides them.
