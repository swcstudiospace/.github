# U11: choosing the Sandchest model on evidence

Status: **design, runs after the GitHub App exists.** Nothing blocks on it; it
prevents quiet lock-in.

## Background

The install substituted `deepseek/deepseek-v4-flash` (OpenRouter, $0.09 in / $0.18
out per million tokens) because no model in the catalogue at install time combined
the prepared recommendation's fewer-refusals property with tool-calling, and
tool-calling is a hard Sandchest requirement. That was a catalogue constraint under
time pressure, not a comparison.

## Method

1. Fix the sample: the canary repositories from the activation runbook, the same
   commits, each scanned by every candidate.
2. Candidates: the current model plus at most two tool-capable alternatives chosen
   from the catalogue **on the day** (the catalogue moves; naming models here would
   be stale). Each must pass a tool-call smoke test first.
3. Score per scan, recorded in one table:
   - tool-call success rate (runs that complete the threat-model workflow),
   - refusals (security content declined), counted by a human reading the log,
   - finding precision: of the findings, how many an owner accepts as real,
   - cost per scan from the provider usage figures.
4. Decide with the trade-off stated: fewer refusals versus precision and cost. A
   cheaper model that refuses to model attacks is not cheaper.

## Cost cap

Cap the comparison at the OpenRouter balance the owner sets before it starts.
The estate key showed $9.85 lifetime usage at install; a full comparison on two
repositories should be a few dollars. Stop on the cap, not on completion.

## Output

One table, a recommendation, and the setting to change (`LLM_MODEL` and the price
fields in `/opt/sandchest/docker/.env`). The owner decides; the setting is changed
by hand.
