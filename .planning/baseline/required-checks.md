# Required checks and protection, observed (2026-12-16)

Token: admin on swcstudiospace/.github (gh api repos/swcstudiospace/.github .permissions: admin true, push true). The token is also an org admin.

- Branch protection on main: GET repos/swcstudiospace/.github/branches/main/protection returns HTTP 404 "Branch not protected". For an admin token that is an absence answer, not an access error. The step-7 rule records a 404 as UNVERIFIED only when the token lacks access.
- Rulesets: GET repos/swcstudiospace/.github/rulesets returns HTTP 200 with an empty list.
- Required status contexts on main: none. Nothing to compare string-for-string against the validate.yml job names.

Consequence for the O2 step (add `Red Team` to required checks): there is no protection to attach a check to. Creating protection is an owner and admin decision (review rules, enforcement for admins, bypass list), so it stays a HITL item.

Org secrets (names only, values never read): MUSE_AUTH_JSON, MUSE_BOT_APP_ID, MUSE_BOT_PRIVATE_KEY, MUSE_OAUTH_TOKEN, MUSE_PANEL_SECRET, OPENROUTER_API_KEY, QWEN_AUTH_JSON.
