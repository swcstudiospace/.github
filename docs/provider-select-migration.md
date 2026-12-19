# provider-select: migration notes

## Deprecated inputs: `actor` and `actor_permission`

This is an interface change that needs owner approval before the next tag (see Status).

**Before (`main`, b4768e6).** A caller-supplied `actor_permission: admin` passed the repo-admin gate without asking GitHub. Any workflow that could set that input could pass the gate for an override.

**Now.** The gate always checks the workflow's triggering actor (`github.actor`) with `gh api repos/<repo>/collaborators/<actor>/permission`. A caller-supplied `actor` or `actor_permission` is never used. Supplying either prints a deprecation warning and has no effect.

## When the gate runs

- `force_provider` is set: the gate runs, because a forced provider is an override.
- `provider_order` is set to anything other than the default `muse,claude,deepseek,qwen,openrouter`: the gate runs, because reordering or trimming the hierarchy is admin-only.
- Neither is set: the gate does not run.

## Caller changes

1. Remove `actor` and `actor_permission` from `with:`.
2. Expose `GH_TOKEN` to the step that runs the composite. The composite does not set it. Without a token that can read collaborator permissions, a gated run is refused (fail closed).

## Status

- Breaking for a caller that passed `actor` or `actor_permission` on a gated run. Under the org rules this needs owner approval, a new major tag, and a deprecation window. Approved by the owner on 2026-12-16 (HITL Q5). The release that carries it gets a new major tag, and the old tag stays through a deprecation window. No tag is cut yet.
- Restoring the old behaviour would reopen the bypass. The fix stays; the open question is the migration window.
