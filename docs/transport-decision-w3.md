# Transport decision record — Wave 3 W3b (P-SPE-21, SPE-47514)

Decided 2026-12-11. Evidence base: `FORENSIC-W3.md` claims (iv) and
(vi), and runner probe **run 48714289293** on `swcstudiospace/.github`
(real GitHub-hosted runner, `ubuntu-24.04`, scratch branch deleted
after): public internet works (`api.github.com` 200 in 0.059 s);
**no Tailscale binary** (`which tailscale` exit 1) and **no CGNAT
route** (only the Azure LAN `10.1.0.0/20`); the **`SUBSTRATE_URL`
secret was not visible** to a workflow in the org's own repo
(`SUBSTRATE_URL_present=no`). Options are ranked by blast radius,
smallest first; the rank is the order in each table.

## Substrate from a runner

| Rank | Option | Blast radius | Evidence | Verdict |
|---|---|---|---|---|
| 1 | (e) off | None — no data leaves the runner, no context reaches the review | Always available; loses Substrate memory entirely | Not chosen: a scoped, inspectable fallback exists (rank 2) |
| 2 | (d) repo-scoped snapshot, carried as run artefact / checked-in generated file | One repo's decisions, conventions and prior review outcomes only; allowlist-generated, inspectable, timestamped, hash-carrying; a stale or tampered snapshot fails validation loudly | Needs no network, no secret, no runner change — every probe limitation is irrelevant to it. Consumer exists: ultrathink PR #506 `src/ship/boot/pipeline.ts` stage 5 validates repo match + `generatedAt` vs `maxAgeSeconds` and stamps `substrate.mode=snapshot` | **CHOSEN — built in this PR** (`actions/substrate-snapshot/`) |
| 3 | (c) relay via runner-reachable infrastructure | A new always-on relay becomes a trusted intermediary holding Substrate content for every repo; new attack surface, new service to run | Public egress is proven (probe), so a relay is *reachable* in principle; no relay exists today and building one is a separate programme, not a transport tweak | Not chosen: cost and surface dwarf the snapshot's benefit today |
| 4 | (b) workflow Tailscale join with ephemeral, ACL-scoped, auto-expiring auth key | A tailnet credential exists inside CI; a mis-scoped ACL or a leaked ephemeral key exposes VPS-side services for the key's lifetime | Probe proves the starting state: no binary, no route — this option must install Tailscale and join the tailnet before anything else can be tested; the live connection itself is **unproven** (no URL was available to attempt it) | **Reserved as the future live option.** Schema fields reserved now: `tools.substrate.literals.snapshot.liveTransport: null` and `reservedLiveTransports: ["tailscale-ephemeral"]` in `config/tools/substrate.json` |
| 5 | (a) direct public reachability | Largest: Substrate (or its `/events` endpoint) exposed to the public internet for every runner and anyone else who finds the URL | The only driver path is fail-open `POST <SUBSTRATE_URL>/events` registration (FORENSIC-W3 §5.1); no real hostname is recorded in either repo, and whether the endpoint answers from a runner is unproven | Rejected: widest exposure for an event-registration path |

**Verdict — Substrate: (d) snapshot now, (b) reserved.** The snapshot
is data, not a connection: it is generated per repo from an
allowlisted source set (types `decision | convention |
review-outcome` only), carries `generatedAt` and a sha256 content
hash, and the validator fails loudly past the config-owned maximum
age (`tools.substrate.literals.snapshot.maxAgeSeconds`, 86400).
Nowhere is the snapshot described as a live Substrate connection;
every boot manifest stamps it `snapshot` (PR #506 consumer).

### Consumer-shape delta (recorded honestly)

The W3b brief described the snapshot as `items[]` with
`type + content + source` per item. The actual PR #506 consumer
(`pipeline.ts` `SnapshotShape` + `fixtures/substrate-snapshot.json`
on `wave3/boot-pipeline`) reads **grouped arrays**:
`{repo, generatedAt, decisions[], conventions[],
priorReviewOutcomes[]}`. The generator therefore emits exactly that
shape — typed items are the generator's *input* format and are
grouped on output; each emitted entry keeps `content` + `source`
(review outcomes also keep extras such as `pr` / `score` / `note`).
One additive field, `contentHash`, is added at top level; the
consumer ignores unknown keys, and the hash is what lets the
validator prove the snapshot was not tampered with after generation.
The consumer-shape compatibility test encodes the consumer's checks
(repo equality, `generatedAt` parse, age vs `maxAgeSeconds`, the
three arrays) as assertions.

## Core (`/gsd-poteto`) from a runner

Core dispatch is `runner.py` on the VPS over Tailscale SSH
(`~/workspace/custom-connectors/custom.core/CONNECTOR.md`): no MCP
server, SSH-key gated, target repos are absolute VPS paths under
`/root/` or `/tmp/`, and nothing in the driver (`src/ship`) invokes
Core today (FORENSIC-W3 §7).

| Rank | Option | Blast radius | Evidence | Verdict |
|---|---|---|---|---|
| 1 | (e) off; `/gsd-poteto` prefix retained as prompt text only | None | FORENSIC-W3 §7.2: in CI the prefix is inert prompt-semantics text inside the payload file/stdin/@file; the surface probe finds no gsd-pstack dirs on a clean runner | **CHOSEN** — `tools.core.literals.transport: "off"` |
| 2 | (d) repo-scoped snapshot | n/a — Core is a dispatch engine, not a memory store; there is nothing meaningful to snapshot | — | Not applicable |
| 3 | (c) relay via runner-reachable infrastructure | A relay able to trigger VPS-side dispatch is effectively remote code execution by proxy | No such relay exists | Rejected |
| 4 | (b) workflow Tailscale join + SSH-key secret | A VPS SSH key inside CI plus tailnet presence: the largest credential ever placed in this workflow | Probe: no Tailscale on runners; no VPS SSH secret name exists in the review workflow today | Reserved only as the named future build below; fields reserved: `tools.core.literals.futureTransport: null`, `reservedFutureTransports: ["tailscale-ssh"]` |
| 5 | (a) direct public reachability (public SSH endpoint on the VPS) | VPS SSH exposed to the internet | No public SSH endpoint is recorded anywhere | Rejected |

**Verdict — Core: (e) off now, prefix retained as prompt text only.**

### Named future build: live Core dispatch from a runner

Not built, not claimed. A runner would need **all** of: (1) a
workflow Tailscale join (install + tailnet auth, absent by default
per the probe); (2) a VPS SSH key provisioned as a repo/org secret
(the connector's gate is SSH-key access; no such secret exists in
the review workflow); (3) the Core checkout + `runner.py` on the
VPS, with the target repo at a VPS path under `/root/` or `/tmp/` —
so dispatch would grade a VPS-side checkout, not the runner's PR
head, unless the head is transferred first; (4) a driver change to
call it (nothing in `src/ship` imports or invokes Core today). These
four requirements are also recorded as data in
`config/tools/core.json` (`literals.liveDispatchRequirements`).

## What this PR builds

- `actions/substrate-snapshot/` — generator (`generate.py`),
  validator (`validate.py`), composite `action.yml`, fixture sources
  and the test suite. Python stdlib only, following the
  `actions/boot-config/` + `actions/provider-select/` precedent.
- `config/tools/substrate.json` — additive `literals.snapshot` block:
  `path`, `maxAgeSeconds` (86400), `allowedTypes`,
  `contentHashAlgorithm`, generator/validator pointers, and the
  reserved live-mode fields (`liveTransport: null`,
  `reservedLiveTransports: ["tailscale-ephemeral"]`).
- `config/tools/core.json` — additive literals: `transport: "off"`,
  `futureTransport: null`, `reservedFutureTransports:
  ["tailscale-ssh"]`, `liveDispatchRequirements`.
- This decision record.

Stacking: this branch (`wave3/transport-snapshot`) is stacked on
`wave3/config-platform` (PR #43, open) because the validator reads
the maximum age from PR #43's `config/tools/substrate.json`
fragment; the config edits here are additive to that fragment.
