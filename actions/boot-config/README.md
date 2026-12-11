# boot-config action

Resolves the muse-review boot configuration owned by `config/`
(root `config/boot.json` + per-tool and per-leg fragments, schema in
`config/schema/boot-config.schema.json`).

- `resolve.py` — loader + resolver (stdlib only). Fails closed:
  missing key, unknown tool, unknown leg, schema violation,
  secret-shaped value, or stale `schemaVersion` exit non-zero naming
  the offending key, before any resolved config is printed. Zero
  defaults — every boot value must be present in the JSON.
- `validate.py` — focused validator for the JSON-Schema subset the
  boot schema uses (type / required / properties /
  additionalProperties / enum / pattern / items / minItems / minimum /
  local `$ref`). No external dependencies.
- `check_literals.py` — grep proof that literals marked
  owned-by-config-now in `config/README.md` do not reappear
  hard-coded in this action's code.
- `tests/` — unittest suite: positive resolution of all three legs
  against the real `config/` tree, plus one-defect negative fixtures
  under `tests/fixtures/`.

Runbook, honest transport status per tool, and the 60-literal
migration table: see `config/README.md`.
