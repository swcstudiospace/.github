# Security policy

## Reporting

Report a vulnerability privately to the repository owner (Oveshen Govender)
via GitHub's private vulnerability reporting on the affected repository, or by
email to the org owner. Do not open a public issue for a suspected
vulnerability, and never include a live credential in a report — name the
credential (env var / file path), do not paste it.

## Scope notes

This repo distributes workflow templates and reusable actions to the whole
organisation; a flaw here is a supply-chain flaw everywhere. Treat changes to
`workflow-templates/`, `.github/workflows/` and `actions/` as security-relevant
by default: pinned 40-hex action SHAs, least-privilege `permissions:` blocks,
and no secret echoing in logs are hard rules, enforced by review.
