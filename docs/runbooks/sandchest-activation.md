# Sandchest activation runbook

Prepared 2026-12-20 for the moment the GitHub App exists. Sandchest has been in
setup mode since install: healthy, no App, no scans. This runbook is the work that
follows the owner's click so the click is not the last step.

## Facts (verified 2026-12-20)

- Containers `sandchest-web-1` and `sandchest-postgres-1`: Up, healthy. Web binds
  `127.0.0.1:3000`; `/api/health` answers `{"ok":true}` locally. The host cannot
  resolve its own public name, so health must be probed on loopback or from outside.
- `/opt/sandchest` is pinned at `2489af0d8e2acb6cf7b8f7e05fe49959088a79a5`.
- The TLS cert (`sandchest.swcstudio.space`) expires 2027-03-16 and is managed by
  certbot (`/etc/letsencrypt/renewal/sandchest.swcstudio.space.conf`; `certbot.timer`
  active).
- Postgres: user `postgres`, database `sandchest`. No backup exists yet.

## Owner step (one click, not automatable)

1. `cd /opt/sandchest/docker && docker compose logs web | grep setup`: copy the
   one-time link. It is a setup token; do not paste it anywhere shared.
2. Open it and create the GitHub App under the organisation.
3. Paste the values the flow shows once into `/opt/sandchest/docker/.env`
   (names only: the `GITHUB_*` entries). Then `docker compose up -d`.

## After the click (agent steps)

1. **Canary install.** Install the App on `swcstudiospace/detections` plus one
   low-stakes repository, not the whole organisation. Widen only after step 4.
2. **First cycle.** Wait for the first threat model and PR check; confirm the web
   log no longer prints `Invalid server configuration: GITHUB_APP_ID`.
3. **Backup before anything accumulates.** Dump on a schedule:
   `docker exec sandchest-postgres-1 pg_dump -U postgres sandchest | gzip > /var/backups/sandchest/$(date +%F).sql.gz`
   (keep 14; the root disk is 95% full, so size one dump first). Restore test:
   load into a scratch database and count tables.
4. **Decide the consumption path before widening.** Findings that land in a
   database no one reads repeat the evaluator's unread-verdicts failure. Options:
   a Linear issue per high-severity finding, or a digest comment on the PR. Pick one;
   Sandchest stays advisory and is never a required check (standing design).
5. **Model.** Run the comparison in `docs/designs/u11-sandchest-model-pick.md` on the
   canary repositories before the first findings are trusted.

## Rollback

`docker compose stop web` stops all Sandchest activity; the App can be suspended
from the organisation's installed-apps page without deleting it.
