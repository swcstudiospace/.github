# .github suite gaps — discussion templates (host-created)

Phase 02 of the Code Actions Expansion audited everything an org
`.github` repository can carry. Present and verified: `CODEOWNERS`,
`CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`,
`SUPPORT.md`, `LICENSE`, `.github/ISSUE_TEMPLATE/` (bug, action
request, config), `.github/pull_request_template.md`, dependabot,
labeler, release-drafter, CodeQL config, actionlint config,
`workflow-templates/`, `profile/`. Deliberately absent:
`.github/FUNDING.yml` (no verified funding handles — never invent).

Remaining gap at build time: `.github/DISCUSSION_TEMPLATE/`. The
2026-12-14 build sandbox cannot create directories, so the two
template bodies below are specced here **verbatim**; handoff step 1
creates them byte-for-byte:

```sh
mkdir -p .github/DISCUSSION_TEMPLATE
```

### `.github/DISCUSSION_TEMPLATE/ideas.yml`

```yaml
title: "[Idea] "
labels: ["idea"]
body:
  - type: markdown
    attributes:
      value: |
        Ideas for the org's automation estate (new catalogue actions,
        workflow shapes, tooling). For bugs, use Issues instead.
  - type: textarea
    id: proposal
    attributes:
      label: What should exist?
      description: The capability, the trigger, and who it serves.
    validations:
      required: true
  - type: textarea
    id: proof
    attributes:
      label: How would we know it works?
      description: The concrete run, fixture, or check that would prove it.
    validations:
      required: true
```

### `.github/DISCUSSION_TEMPLATE/q-and-a.yml`

```yaml
title: "[Q] "
labels: ["question"]
body:
  - type: markdown
    attributes:
      value: |
        Usage questions for org workflows, templates and the Muse
        Review gate. Link the run or PR you are asking about.
  - type: textarea
    id: question
    attributes:
      label: Your question
      description: Include repo, workflow name, and run/PR URL where relevant.
    validations:
      required: true
  - type: textarea
    id: tried
    attributes:
      label: What have you tried or checked?
      description: Docs, catalogue entry, check output - anything already ruled out.
    validations:
      required: false
```

After creation, delete the two fenced bodies' "specced" framing by
recording the landing in `.planning/STATE.md`; this page stays as the
audit record of the full org-health surface.
