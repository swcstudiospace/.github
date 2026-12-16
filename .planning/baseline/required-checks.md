# Required checks and protection, observed

- Branch protection on main: none. The API answers HTTP 404 "Branch not protected" for this token.
- Rulesets: none returned for this repository.
- Required status contexts today: none (nothing to read).

Consequence for the O2 step in the handoff (add `Red Team` to required checks): there is no protection to add a check to. Creating protection is an owner and admin decision with its own review and admin-bypass settings, so it is recorded as a HITL item and not applied here.

Org secrets (names only, values never read): MUSE_AUTH_JSON, MUSE_BOT_APP_ID, MUSE_BOT_PRIVATE_KEY, MUSE_OAUTH_TOKEN, MUSE_PANEL_SECRET, OPENROUTER_API_KEY, QWEN_AUTH_JSON.
