# Detection pipeline harness — `tools/detection-pipeline/`

The deterministic core of the org's Detection-as-Code pipeline
(DESIGN.md §12.3, in the Muse Code Actions programme record). One harness,
three homes:

| Home | How it runs |
| --- | --- |
| **PR CI** in `swcstudiospace/detections` | Via the org **Detection Pipeline** reusable (`.github/workflows/detection-pipeline.yml` in this repo), which checks this repo out beside the caller's corpus and drives the harness stage by stage, so a failure names its stage. |
| **A developer's laptop** | `python3 pipeline.py <stage> <corpus>` against a local checkout of the detections repo. |
| **The VPS evaluator** | The `evaluate` subcommand, run by the evaluator service against a deployed rule pack and an event stream. |

The matcher is pySigma's **SQLite backend in all three homes**, so a rule
that passes fixture replay in CI behaves the same in evaluation. The residual
gap is data realism, named in DESIGN.md §12.11 point 6: fixtures prove
*logic*; the drift job's positive-control replay through the real collection
path is what proves the *deployed* rule. Reports must not conflate the two.

No Muse step gates a rule (§12.10): validation is `sigma check`-class
deterministic tooling and this harness; the model drafts, humans merge.

## Subcommands

Each stage writes a JSON report when `--report <path>` is given, prints
`::error::` lines for failures, and exits 0 (pass) / 1 (fail) / 2 (usage, or an internal error: a crash
never reads as the 1 of a failed stage, and writes `{stage, error}` to the report).

| Subcommand | §12.3 stage | What it does |
| --- | --- | --- |
| `lint <corpus>` | 1 (lint & schema) | YAML/JSON parse of every rule, intel drop and the bindings manifest; shape checks on the JSON surface (intel drops are objects carrying `source`/`summary`/`techniques`; bindings entries carry `id`/`target`/`mode` with mode ∈ `shadow|live`, each id is bound once and names a rule under `rules/`). A duplicated YAML mapping key is a parse failure. |
| `conventions <corpus>` | 2 (validation) | Org conventions from §12.2: `id` is a UUID, unique across the corpus; required metadata (`title`, `description`, `author`, `date`, `logsource`, `detection`, `falsepositives`); `status` ∈ experimental/test/stable/deprecated; `level` vocabulary; `tags` is a list with at least one ATT&CK **technique** tag (`attack.t1059.004`; a tactic-only tag does not satisfy the mapping); `logsource.product` is a plain name (it becomes a directory); rule file stems are unique (fixtures are keyed by stem). |
| `replay <corpus>` | 3 (unit tests, both directions) | Fixture replay. A rule at `test`/`stable` **must** carry ≥1 positive and ≥1 negative fixture; every positive must fire, no negative may. `experimental` rules replay what fixtures they have and report (never block on) missing fixtures. |
| `sweep <corpus>` | 4 (baseline FP sweep) | Rules replay over `baselines/<logsource.product>/**` (or the single file `baselines/<logsource.product>.json|jsonl`) benign corpora. A match on a `stable` rule blocks; anything else is reported. |
| `compile <corpus>` | 5 (compile proof) | Every rule converts with every backend named in the bindings manifest (default: `sqlite`, the evaluator's backend), and every `\|re` pattern compiles and does not nest an unbounded quantifier (`(a+)+`: catastrophic backtracking; a heuristic guard). A backend named in bindings with no converter installed in the harness fails the stage — an untranslatable target must not merge. |
| `coverage <corpus> [--write]` | 6 (coverage artefact) | Regenerates the ATT&CK Navigator layer JSON with the three-level quality scale (1 = rule exists, its fixtures fail; 2 = rule exists untested, or a JSON query pack under `packs/`; 3 = rule tested: fixtures pass + baseline clean). A malformed baseline fails the stage. `--write` writes it to `<corpus>/coverage/navigator-layer.json`. No raw-percentage coverage claims (§12.11 point 4). |
| `evaluate <pack> <events.jsonl> <verdicts.jsonl>` | runtime | The VPS evaluator core: loads a deployed pack (`rules/` + `deploy/bindings.json`), prints the **pack hash** (sha256 over rule files + bindings — the rule-set hash the evaluator reports), and appends one verdict per matching event for every bound rule, **once**: each verdict carries a `verdict_key` (`sha256(rule_id + canonical event)`), and an event already verdicted, including by lines written before the key existed, is counted in `verdicts_deduped=` instead of written again (the inbox is re-read every run). `shadow|live` mode is carried into the verdict; alerting is the caller's business, not the matcher's. **Fails closed:** a bound rule that cannot evaluate, or a binding with no rule behind it, exits 1 (the other rules still write their verdicts; `errors=` counts one per failed batch) instead of reading as "no detections". A malformed, oversized or non-UTF-8 event line exits 2 and discards the run's staged verdicts (`verdicts_written=0`, the real verdicts file untouched), so a corrected rerun verdicts every event cleanly; the commit itself is atomic (fsync + rename over a merged file), so a crash mid-commit never leaves a partial verdict. |

## Corpus layout the harness expects

The detections repo layout (§12.12):

```
<corpus>/
├── rules/**/*.yml|yaml          # one Sigma rule per file
├── tests/<rule-file-stem>/
│   ├── positive/*.json|jsonl    # events that MUST fire (one object per
│   └── negative/*.json|jsonl    #   file, or a JSON array of events)
├── baselines/<logsource.product>/**/*.json|jsonl   # benign corpora
│   (or baselines/<logsource.product>.json|jsonl, one file per product)
├── packs/**/*.json              # JSON query packs (tags feed the coverage layer)
├── intel/*.json                 # threat-intel drops (the trigger surface)
├── deploy/bindings.json         # {bindings: [{id, target, mode}], backends: [...]}
└── coverage/navigator-layer.json  # generated by `coverage --write`
```

Fixture events are **flat JSON objects**; field names match the rule's
logsource fields verbatim (dotted names are literal keys). Sample logs are
scrubbed fixtures — a real credential in a fixture is a pipeline failure,
not a finding (§12.7). **Keyword selections** (most SigmaHQ linux/auth
rules) search the event's `message` field: the harness configures the
SQLite backend with `fulltext_field="message"`, so an event for a
keyword-based rule carries its raw log line in `message`.

## Matcher semantics

Events become rows of one SQLite table. A field an event lacks, or carries as
`null`, is SQL `NULL` (so `|exists` and `field: null` behave as Sigma says);
JSON booleans are `true`/`false`; lists and objects are canonical JSON text.
Fields the rule names but no event carries become `NULL` columns, so they are
a non-match, not an error. Field names are case-insensitive (SQLite): `Image`
and `image` are one column across events, but one event carrying both is
refused. Fixtures, baselines and rules are capped at 16 MiB each, a batch at
1000 distinct fields, and a fixture or baseline that is a symlink leaving the
corpus is refused. The evaluator's events file has no size cap: it is streamed
and matched in batches of 5000 lines (or 16 MiB), and a single line over 16 MiB
or not valid UTF-8 is named as an error, the run exits 2 and discards the run's staged verdicts (`verdicts_written=0`, the real verdicts file untouched — see `evaluate` above), so a corrected rerun verdicts every event cleanly (batching still bounds memory while reading the file).

## Dependencies

Pinned in `requirements.txt` (org-pinned toolchain): `sigma-cli`,
`pysigma-backend-sqlite`, `PyYAML`, `yamllint`. The same conversion path
proves fixtures in CI and evaluates events on the VPS.

## Feeding the evaluator: producers and the dead-man

The evaluator is only as real as its inbox. `producers/` holds the writers (schema and
identity rules: `docs/dac/event-schema.md`):

| Script | Source | Notes |
| --- | --- | --- |
| `producers/journal_producer.py` | systemd journal | Cursor-based and bounded (`--max-scan`); the cursor advances only after the inbox write; emits only identifiers the Linux rules and packs consume. |
| `producers/actions_producer.py` | GitHub Actions runs (`gh run list`) | The estate-signal source for the `stack_*_burst` packs in the detections repository. One unreachable repository is reported and the others are still ingested. |
| `producers/inbox.py` | shared writer | Locked, `event_id`-deduplicated, retention-trimmed (168 h), atomic when it rewrites. |

`deadman.py` is the alarm's evidence side: one OK/FAIL line per check (evaluator freshness,
inbox freshness, verdict growth, Sandchest health, disk), a status file, exit 1 on any FAIL.
Systemd units and the install runbook: `deploy/systemd/`, `docs/dac/vps-install.md`.
Nothing in this directory installs itself.

## Model hand-off — `handoff.py`

Detection Author, Intel Intake and Detection Tune each run a model. A model
controls its work tree, `.git` and any process it leaves behind, so a job
that runs one holds a read-only token, and its output crosses to a second
job as an artifact. That second job runs no model code, starts from a clean
checkout and calls `handoff.py` to admit the output. Nothing in the artifact
is trusted.

| Subcommand | Admits | Refuses |
| --- | --- | --- |
| `author --draft D --repo R --out F` | One new rule under `rules/<github\|linux\|stack>/` and its two fixtures. Writes the shadow binding itself. | An existing rule or rule id, any other path, a symlink, a rule outside the draft shape (`status: test`, the Detection Author as author, a UUID id, an ATT&CK technique tag), a credential-shaped value. |
| `intake --items I --drops D --repo R --date YYYY-MM-DD --out F` | One `intel/<date>-<id>.json` per drop. Identity and references are copied from the fetched item, never from the model. | A drop for an item that was not fetched, a duplicate, an indicator that is not literally in the fetched item, any sample event, an existing file. |
| `tune --clusters C [--proposals P] --threshold N --out F` | The tune report. Counts come from the cluster job. | A proposal for a rule under the threshold, and a second proposal for one rule. |

Model text that reaches a pull request or issue body is reduced to one inert
line: no mention, HTML, heading, issue reference, link or autolink.

Evidence a write job is checked against (the fetched items, the counted
clusters) comes from a job that ran no model, and the workflow compares its
SHA-256 with the value that job reported before using it.

Not closed by this split: the model job holds the Muse credential it runs
with and can copy it into its output. `author` refuses the common credential
shapes; that is a filter, not a guarantee.
