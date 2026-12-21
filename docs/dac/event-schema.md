# Detection-as-Code event schema

The evaluator inbox (`/var/lib/detections-evaluator/events.jsonl` on the VPS) is
JSON Lines: one event object per line. Producers
(`tools/detection-pipeline/producers/`) write it; the evaluator
(`pipeline.py evaluate`) and the pack runner read it. This page is the contract
between them.

## Required on every event

| Field | Type | Meaning |
|---|---|---|
| `timestamp` | RFC 3339 UTC string | When the thing happened (not when it was ingested). Aggregate packs window on it. |
| `event_id` | string | Unique per occurrence, stable across re-reads. Producers prefix the source (`journal:`, `actions:`). |

Events written before this contract (the 2026-12-08 sample set) have neither;
they are kept as-is and are never trimmed.

## Common optional fields

`source` (`journald`, `github_actions`, ...), `host`, `message`. The Sigma rules'
keyword and `message|contains` selections read `message`; keep its shape
`<identifier>[<pid>]: <text>` for host logs, matching the seed baselines.

## Sources in this repository

### `journald` (`journal_producer.py`)

`identifier` (syslog identifier), `unit`, `pid`, `message`, and, for sshd lines
containing `from <ip> port <n>`, `source_ip`. Only identifiers the Linux rules
and packs consume are emitted. `systemd` is narrowed further to crash-loop
verdicts (`repeated too quickly`) and core dumps: a crash-looping unit narrates
thousands of failures an hour and none of them is evidence a rule consumes.

### `github_actions` (`actions_producer.py`)

`org`, `repo`, `workflow`, `conclusion`, `branch`, `head_sha`, `trigger`,
`run_id`, `run_url`. One event per *completed* run; `event_id` carries the run
attempt so a re-run is a distinct occurrence. This is the estate-signal source
(`packs/stack/stack_review_gate_failure_burst.json`, `stack_ci_failure_burst.json`
in the detections repository).

## Identity and dedup

A verdict is identified by `sha256(rule_id + "\n" + rule_hash + "\n" + canonical_json(event))`
(`pipeline.py` `verdict_key`), where `rule_hash` is a hash of the rule content
plus its binding. The inbox is re-read every hour, so an event that
stays in the inbox is verdicted once per rule version, not once per run;
editing a rule changes its hash and its backlog is re-evaluated. Consequence for
producers: two genuinely distinct occurrences must differ in content, which is
what `timestamp` + `event_id` guarantee. A producer that emits identical bytes
for two occurrences will see the second one swallowed.

## Bounds

- Retention: producers trim dated events older than 168 h (`--retain-hours`).
- Writes: one exclusive lock (`events.jsonl.lock`); every write (append or trim)
  rewrites through a temp file and `os.replace`, so a reader sees the old or the
  new file, never half of either.
- A malformed line is left in place on purpose: the evaluator names it and exits
  2 rather than silently skipping evidence.
