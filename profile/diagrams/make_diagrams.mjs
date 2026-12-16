#!/usr/bin/env node
// USSR Toolkit profile diagram generator. Zero dependencies.
//   node profile/diagrams/make_diagrams.mjs
// Writes one SVG per diagram beside this file. Writes nothing and exits 1 when
// a label overflows, a card leaves the margins or overlaps another, or an SVG
// is not well-formed.
import { writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Doc, cols, flow, wellFormed, M, W } from './svg_kit.mjs';

const OUT = dirname(fileURLToPath(import.meta.url));
const AS_OF = 'profile record as of 2026-12-08';

function architecture() {
  const d = new Doc('architecture.svg', 830, 'Agents, layers, models, users',
    'Read top-down in design order: Agent/Bot \u2192 Layer \u2192 Models \u2192 User. Any agent or bot can drive the Toolkit.',
    'Versions and counts: profile record (2026-12-08) and Core skill text (2026-12-15). Not re-verified live.');
  const inner = { x0: M + 16, x1: W - M - 16 };
  d.frame(M, 100, W - 2 * M, 128, '1 \u00b7 AGENT / BOT \u2014 what asks for work', 'indigo');
  flow(d, 140, 76, [
    { title: 'Muse', lines: ['Omp replacement \u00b7 VPS', 'bot: muse-code-review[bot]'], tone: 'indigo' },
    { title: 'Omp', lines: ['harness with Task subagents', 'installed in Actions as a CLI'], tone: 'indigo' },
    { title: 'Actions bots', lines: ['review \u00b7 triage \u00b7 fix loops', 'self-hosted vps runner'], tone: 'indigo' },
    { title: 'Other agents', lines: ['Cursor \u00b7 Claude Code \u00b7 Grok', 'any MCP or CLI host'], tone: 'slate', dashed: true },
  ], { ...inner, gap: 14, arrows: false });
  d.link([[W / 2, 228], [W / 2, 254]], { tone: 'slate' });

  d.frame(M, 254, W - 2 * M, 218, '2 \u00b7 LAYER \u2014 Core (gsd-pstack) and the USSR Toolkit services', 'green');
  flow(d, 290, 76, [
    { title: 'GSD-Core \u00b7 outer loop', lines: ['milestones \u00b7 roadmap \u00b7 phases', '.planning/ state on disk'], tone: 'indigo' },
    { title: 'pstack \u00b7 poteto-mode', lines: ['execution inside each plan', 'workers \u00b7 waves \u00b7 ralph loops'], tone: 'indigo' },
    { title: '/gsd-poteto + subcommands', lines: ['one entry point, both plugins', 'runner.py over tools.json'], tone: 'indigo' },
  ], { ...inner, gap: 14, arrows: false });
  flow(d, 380, 76, [
    { title: 'Ultrathink', lines: ['planning layer', 'prompt \u2192 spec + graph'], tone: 'green' },
    { title: 'Substrate', lines: ['memory fabric', 'ledger \u00b7 memory \u00b7 KB'], tone: 'green' },
    { title: 'Swarm', lines: ['task graphs \u00b7 waves', 'signed gate verdicts'], tone: 'green' },
    { title: 'Realm', lines: ['persistent sandboxes', 'checkpoints \u00b7 attach'], tone: 'green' },
    { title: 'Review gate', lines: ['org Actions: 5/5', '+ green CI \u00b7 humans'], tone: 'amber' },
  ], { ...inner, gap: 14, arrows: false });
  d.link([[W / 2, 472], [W / 2, 500]], { tone: 'slate' });

  d.frame(M, 500, W - 2 * M, 128, '3 \u00b7 MODELS \u2014 exposed through the exhaustion-only provider hierarchy', 'sky');
  flow(d, 536, 76, [
    { title: 'Tier 1 \u00b7 Muse', lines: ['muse-ember-1.1 (default)', 'preflight: muse usage'], tone: 'sky' },
    { title: 'Tier 2 \u00b7 Qwen', lines: ['qwen4-max (default)', 'classified on first call'], tone: 'sky' },
    { title: 'Tier 3 \u00b7 OpenRouter', lines: ['meta/muse-ember-1.1:free', 'HTTP 402 / 429 \u00b7 quota text'], tone: 'sky' },
    { title: 'More models', lines: ['new provider = probe +', 'classifier + tier order'], tone: 'slate', dashed: true },
  ], { ...inner, gap: 36 });
  d.link([[W / 2, 628], [W / 2, 656]], { tone: 'slate' });

  d.frame(M, 656, W - 2 * M, 128, '4 \u00b7 USER \u2014 the operator and the human gates (HITL decisions flow back up)', 'amber');
  flow(d, 692, 76, [
    { title: 'Operator', lines: ['sets intent \u00b7 answers HITL', 'reads the verdict and the PR'], tone: 'amber' },
    { title: 'Human gates', lines: ['merge of record \u00b7 deploys', 'deletes \u00b7 licences \u00b7 money'], tone: 'amber' },
  ], { ...inner, gap: 36, arrows: false });
  return d;
}

function coreComposition() {
  const d = new Doc('core-gsd-pstack.svg', 640, 'Core (gsd-pstack): how the two plugins compose',
    'GSD-Core owns the outer loop; pstack runs inside each plan; /gsd-poteto and runner.py join them',
    'Registry and suite counts: Core skill text as of 2026-12-15. Dispatch order is the runner contract.');
  d.frame(M, 100, 300, 300, 'GSD-CORE \u00b7 OUTER LOOP', 'indigo');
  d.card(M + 16, 134, 268, 76, { title: 'Milestones & phases', lines: ['ROADMAP \u00b7 STATE \u00b7 phase dirs', 'discuss \u2192 plan \u2192 execute'], tone: 'indigo' });
  d.card(M + 16, 218, 268, 76, { title: 'Gates', lines: ['plan-checker \u00b7 UAT \u00b7 verify', 'discuss is the question layer'], tone: 'indigo' });
  d.card(M + 16, 302, 268, 76, { title: 'Lifecycle record', lines: ['.planning/ on disk', 'GSD-Core owns this state'], tone: 'indigo' });
  d.frame(676, 100, 300, 300, 'PSTACK \u00b7 EXECUTION', 'green');
  d.card(692, 134, 268, 76, { title: 'poteto-mode', lines: ['executes inside each plan', 'smallest change \u00b7 prove it'], tone: 'green' });
  d.card(692, 218, 268, 76, { title: 'Workpool waves', lines: ['wave units, one yield each', 'Swarm workpool protocol'], tone: 'green' });
  d.card(692, 302, 268, 76, { title: 'Ralph loops', lines: ['exec \u00b7 milestone \u00b7 debug', 'milestone: cap or stall \u2192 HITL'], tone: 'green' });
  d.card(350, 124, 300, 84, { title: '/gsd-poteto', lines: ['one command for both plugins', 'free text or <subcommand>'], tone: 'sky' });
  d.card(350, 250, 300, 84, { title: 'runner.py \u00b7 dispatch', lines: ['exact first token wins', 'else scored \u00b7 HITL on near-tie'], tone: 'indigo' });
  d.card(350, 376, 300, 84, { title: 'tools.json \u00b7 registry', lines: ['71 tools, validated', 'run state \u2192 .gsd/<tool>/runs'], tone: 'slate' });
  d.link([[350, 166], [324, 166]], { tone: 'sky', both: true });
  d.link([[650, 166], [676, 166]], { tone: 'sky', both: true });
  d.link([[500, 208], [500, 250]], { tone: 'sky', label: 'subcommand or free text', lx: 512, ly: 233 });
  d.link([[500, 334], [500, 376]], { tone: 'indigo', label: 'dispatch', lx: 512, ly: 361 });
  d.card(M, 500, 300, 84, { title: '.planning/ \u00b7 GSD record', lines: ['STATE \u00b7 ROADMAP \u00b7 phase plans', 'GSD lifecycle truth'], tone: 'indigo' });
  d.card(350, 500, 300, 84, { title: '.gsd/<tool>/runs \u00b7 Core', lines: ['recorded before work begins', 'selections.jsonl per dispatch'], tone: 'slate' });
  d.card(676, 500, 300, 84, { title: 'Done = evidenced pass', lines: ['verifying \u2192 done on a pass', 'verdict from the verify leg'], tone: 'amber' });
  d.link([[174, 400], [174, 500]], { tone: 'indigo' });
  d.link([[500, 460], [500, 500]], { tone: 'slate' });
  d.link([[650, 542], [676, 542]], { tone: 'slate' });
  d.link([[826, 400], [826, 500]], { tone: 'amber' });
  return d;
}

function gsplLoop() {
  const d = new Doc('gspl-loop.svg', 430, 'The GSPL loop: one phase, end to end',
    'Graph State Phase Loop: each programme is a state machine walked phase by phase, gate by gate',
    'Fail-closed: a red gate stops the loop; checks are never weakened to pass. Human gates stay human.');
  const stages = [
    ['Uplift', ['prompt \u2192 XML spec', 'graph of thought'], 'green'],
    ['Decompose', ['phases and plans', 'tracked issues'], 'sky'],
    ['Execute', ['poteto-mode', 'inside each plan'], 'indigo'],
    ['Verify', ['tests \u00b7 receipts', 'exit codes,', 'not claims'], 'sky'],
    ['Gate', ['review 5/5 and', 'green CI, or a', 'human gate'], 'amber'],
    ['Record', ['memory and ledger', 'state for the', 'next loop'], 'green'],
  ].map(([title, lines, tone]) => ({ title, lines, tone }));
  const c = flow(d, 128, 96, stages, { gap: 22 });
  const y = 128 + 96;
  d.link([c[5].b, [c[5].b[0], y + 34], [c[0].b[0], y + 34], c[0].b], { tone: 'green', label: 'repeats per phase: state lives in files, not chat', lx: 300, ly: y + 50 });
  d.card(M, 310, W - 2 * M, 84, { title: 'Fail-closed throughout', lines: ['a red gate stops the loop; nothing is weakened to pass', 'state lives in files and ledgers, never in conversation memory'], tone: 'rose' });
  return d;
}

function providerHierarchy() {
  const d = new Doc('provider-hierarchy.svg', 520, 'Provider hierarchy: exhaustion-only, fail-closed',
    'provider-select picks exactly one review provider before any review step runs: Muse > Qwen > OpenRouter',
    'Source: actions/provider-select (select_provider.py, classify.py). Only usage-exhausted advances the hierarchy.');
  d.card(M, 120, 190, 96, { title: 'Review job starts', lines: ['provider-select first', 'before any review step'], tone: 'slate' });
  d.card(250, 120, 220, 96, { title: 'Tier 1 \u00b7 Muse', lines: ['muse usage preflight', 'ok \u2192 select (available)'], tone: 'sky' });
  d.card(500, 120, 220, 96, { title: 'Tier 2 \u00b7 Qwen', lines: ['no preflight by design', 'first real call is classified'], tone: 'sky' });
  d.card(750, 120, 226, 96, { title: 'Tier 3 \u00b7 OpenRouter', lines: ['HTTP 402 / 429 \u00b7 quota text', 'ok \u2192 select (last tier)'], tone: 'sky' });
  d.link([[214, 168], [250, 168]], { tone: 'slate' });
  d.link([[470, 168], [500, 168]], { tone: 'sky', label: 'exhausted', lx: 458, ly: 112 });
  d.link([[720, 168], [750, 168]], { tone: 'sky', label: 'exhausted', lx: 708, ly: 112 });
  d.card(M, 268, 190, 84, { title: 'Selection file', lines: ['provider-selection.json', 'written before review'], tone: 'green' });
  d.card(250, 268, 220, 84, { title: 'Retry once, then stop', lines: ['auth \u00b7 subscription \u00b7 outage', 'malformed \u2192 exit 2'], tone: 'amber' });
  d.card(500, 268, 220, 84, { title: 'Unknown output', lines: ['\u2192 malformed-output', 'never usage-exhausted'], tone: 'slate' });
  d.card(750, 268, 226, 84, { title: 'All configured exhausted', lines: ['exit 3 \u00b7 no review runs', 'nothing merges'], tone: 'rose', compact: true });
  d.link([[119, 216], [119, 268]], { tone: 'green', label: 'ok at any tier', lx: 130, ly: 246 });
  d.link([[863, 216], [863, 268]], { tone: 'rose', label: 'exhausted', lx: 873, ly: 246 });
  d.card(M, 372, W - 2 * M, 110, { title: 'Classification rules (classify.py)', lines: [
    'Spawn failures (E2BIG, ENOENT, EACCES, exit 126/127) \u2192 provider-outage, never usage-exhausted.',
    'HTTP 402 / 429 \u2192 usage-exhausted \u00b7 401 / 403 \u2192 auth-invalid \u00b7 500\u2013504 \u2192 provider-outage.',
    'An explicit HTTP status is checked before spawn text; exit-0 output is a provider response.',
    'Retryable classes get exactly one retry after backoff; they never advance the hierarchy.'], tone: 'white' });
  return d;
}

function reviewGate() {
  const d = new Doc('review-gate.svg', 420, 'Review gate: from PR to main',
    'Every change lands as a PR; it merges only at a genuine 5/5 with all CI green on its own head',
    'Source: org .github README and catalogue (platform laws). Gate detail: docs/architecture.md.');
  flow(d, 124, 86, [
    { title: 'PR opened', lines: ['caller template', 'per repo'], tone: 'slate' },
    { title: 'Policy gates', lines: ['pins \u00b7 hardening', 'provider sync'], tone: 'sky' },
    { title: 'Providers', lines: ['tier order', 'exhaustion only'], tone: 'indigo' },
    { title: 'Review + fix', lines: ['driver scores', 'fix loop on head'], tone: 'indigo' },
    { title: 'Verdict + CI', lines: ['genuine 5/5', 'all CI green'], tone: 'amber' },
    { title: 'Merge', lines: ['auto-merge armed', 'only at 5/5 + CI'], tone: 'green' },
  ], { gap: 22 });
  d.text(M, 268, 'Exceptions: a human or a fail-closed stop, never a quiet route-around', { size: 12, bold: true });
  flow(d, 286, 96, [
    { title: 'Red gate \u2192 fix loop', lines: ['a failing check stops the loop', 'checks are never weakened'], tone: 'amber' },
    { title: 'Providers exhausted', lines: ['all configured tiers used up', 'exit 3 \u00b7 nothing merges'], tone: 'rose' },
    { title: 'Detections repo', lines: ['human-merge-only exception', 'never auto-merged'], tone: 'indigo' },
    { title: 'Human gates', lines: ['deploys \u00b7 deletes \u00b7 licences', 'agents prepare, humans decide'], tone: 'slate' },
  ], { gap: 14, arrows: false });
  return d;
}

function component(file, title, sub, spec) {
  const d = new Doc(file, 530, title, sub, `Source: ${AS_OF}. Counts and status are the profile's own record, not re-verified here.`);
  const fy = 100;
  const fh = 286;
  spec.inputs.forEach((c, i) => d.card(M, fy + 40 + i * 80, 260, 70, { ...c, tone: 'sky' }));
  spec.outputs.forEach((c, i) => d.card(716, fy + 40 + i * 80, 260, 70, { ...c, tone: 'green' }));
  d.frame(320, fy, 360, fh, 'INTERNALS', 'indigo');
  const cs = cols(2, 334, 666, 12);
  spec.parts.forEach((p, i) => {
    const [x, w] = cs[i % 2];
    d.card(x, fy + 40 + Math.floor(i / 2) * 78, w, 70, { title: p.title, lines: p.lines, tone: 'white', compact: true });
  });
  d.card(M, 406, W - 2 * M, 76, { title: 'Status (profile record)', lines: spec.status, tone: 'white' });
  return d;
}

const components = {
  'component-ultrathink.svg': ['Ultrathink \u00b7 the planning layer', 'Rewrites a raw prompt into an XML-tagged spec and a Graph of Thought before any code exists', {
    inputs: [
      { title: 'Operator prompt', lines: ['raw request, kept verbatim'] },
      { title: 'Host agent', lines: ['answers each planning stage'] },
      { title: 'Operator decisions', lines: ['HITL answers, one at a time'] },
    ],
    parts: [
      { title: 'Uplift', lines: ['prompt \u2192 XML spec', 'constraints \u00b7 checks'] },
      { title: 'Graph of Thought', lines: ['nodes \u2192 branches \u2192', 'critique \u2192 synthesis'] },
      { title: 'Client loop', lines: ['host answers stages', 'server assembles'] },
      { title: 'Decisions', lines: ['recorded fallbacks', 'provider + reasons'] },
      { title: 'Tracking', lines: ['Linear sub-issues', 'mirrored in Notion'] },
      { title: 'ADLC FSM', lines: ['Loop Contract', 'reference semantics'] },
    ],
    outputs: [
      { title: 'XML spec + graph', lines: ['constraints, acceptance, nodes'] },
      { title: 'Issues and mirror', lines: ['issues, sub-issues, Notion'] },
      { title: 'Loop Contract', lines: ['reference semantics for FSMs'] },
    ],
    status: ['LIVE: 9 connector tools at parity with the Omp surface.', 'Release-train anchor leg is dry-run only; first live submit awaits authorisation.'],
  }],
  'component-substrate.svg': ['Substrate \u00b7 the memory fabric', 'Shared memory and coordination: Postgres index, hash-chained ledger, memory graph, knowledge base', {
    inputs: [
      { title: 'Sessions and events', lines: ['agents write; HTIL bus reads'] },
      { title: 'Project planning state', lines: ['.planning ingested as graph'] },
      { title: 'Ledger writes', lines: ['from Ultrathink, Swarm, Realm'] },
    ],
    parts: [
      { title: 'Coordination', lines: ['Postgres \u00b7 sessions', 'HTIL bus'] },
      { title: 'Work orders', lines: ['event-driven queue', 'first claim wins'] },
      { title: 'Ledger', lines: ['hash-chained log', 'GreptimeDB backend'] },
      { title: 'Memory graph', lines: ['derived memory', 'Hindsight'] },
      { title: 'Knowledge base', lines: ['LightRAG corpora', 'project-curated'] },
      { title: 'Anchors', lines: ['Solana devnet', 'roots + counts'] },
    ],
    outputs: [
      { title: 'Recall for next task', lines: ['memory steers the next loop'] },
      { title: 'Queued work orders', lines: ['to the session lane'] },
      { title: 'Anchor roots', lines: ['roots and counts only'] },
    ],
    status: ['LIVE: 89 MCP tools at operator parity, including the queue\'s five.', 'Two-claimant queue proof passed on the production deployment.'],
  }],
  'component-swarm.svg': ['Swarm \u00b7 graph engineering and subagents', 'Decomposes work into tracked task graphs; signed assignments and gate verdicts, checked not asserted', {
    inputs: [
      { title: 'Brief', lines: ['a task to decompose'] },
      { title: 'Orchestrator', lines: ['the only assigner (Ed25519)'] },
      { title: 'Gate evidence', lines: ['verdicts checked, not asserted'] },
    ],
    parts: [
      { title: 'Workpool', lines: ['brief \u2192 subtask DAG', 'Swarm workpool layer'] },
      { title: 'Scheduler waves', lines: ['parallel waves'] },
      { title: 'Assignments', lines: ['Ed25519-signed'] },
      { title: 'Verdicts', lines: ['signed gate verdicts', 'proofs checked'] },
      { title: 'Python oracle', lines: ['effects in Python'] },
      { title: 'Rust via PyO3', lines: ['crates via PyO3'] },
    ],
    outputs: [
      { title: 'Subagent steering', lines: ['the host spawns; Swarm steers'] },
      { title: 'Signed verdicts', lines: ['gate proofs, checked'] },
      { title: 'Task-graph state', lines: ['waves, assignments, gates'] },
    ],
    status: ['LIVE: 12 connector tools at parity, including signed assignments and gate verdicts.', 'Workpool upgrade in flight: #120 (workpool layer) and #123 (caller sync) merged.'],
  }],
  'component-realm.svg': ['Realm \u00b7 persistent sandboxes', 'Per-project sandboxes: runtimes and worktrees reconciled to finite states, with secure attach', {
    inputs: [
      { title: 'Sandbox requests', lines: ['per project and per graph'] },
      { title: 'Operator attach', lines: ['rcap2 UCAN + SIWS'] },
      { title: 'Checkpoint requests', lines: ['snapshot and restore'] },
    ],
    parts: [
      { title: 'Runtimes', lines: ['reconciled states', 'worktrees'] },
      { title: 'Event log', lines: ['per-graph JSONL', 'source of truth'] },
      { title: 'Checkpoints', lines: ['snapshot \u00b7 restore'] },
      { title: 'Secure attach', lines: ['rcap2 UCAN + SIWS'] },
      { title: 'Root guard', lines: ['fail-closed roots'] },
      { title: 'Anchor publish', lines: ['admitted, not run'] },
    ],
    outputs: [
      { title: 'Persistent sandbox', lines: ['runtimes and worktrees per project'] },
      { title: 'Event log', lines: ['source of truth for the graph'] },
      { title: 'Anchor publish', lines: ['deliberately not yet run'] },
    ],
    status: ['LIVE: 36 connector tools (MCP + ACP); blocked list empty.', 'Anchor publish admitted but unexercised; the FSM programme has not started.'],
  }],
};

function gsdCoreComponents() {
  const d = new Doc('gsd-core-components.svg', 600, 'GSD-Core: the outer loop',
    'Milestones, roadmap and phases on disk; every phase runs discuss, plan, execute, verify; irreversible steps wait for an override',
    'Source: Core skill list and gsd-poteto workflow (2026-12-15); profile record (2026-12-08) for the gates.');
  const grid = cols(5, M, W - M, 14);
  d.frame(M, 100, W - 2 * M, 146, 'PER PHASE · repeats for every phase in ROADMAP.md', 'indigo');
  const top = [
    ['new-milestone', ['update PROJECT.md', 'route to requirements']],
    ['discuss', ['adaptive questions', 'before planning']],
    ['plan', ['PLAN.md per phase', 'plan-checker gate']],
    ['execute', ['dependency-aware', 'waves of plans']],
    ['verify', ['conversational UAT', 'UAT gate']],
  ].map(([title, lines], i) => d.card(grid[i][0], 134, grid[i][1], 86, { title, lines, tone: 'indigo' }));
  for (let i = 0; i < 4; i++) d.link([top[i].r, top[i + 1].l], { tone: 'indigo' });

  d.frame(M, 268, W - 2 * M, 146, 'CLOSE A MILESTONE · irreversible steps are gated', 'indigo');
  // Row two runs right to left under verify, so the hand-off is one vertical arrow.
  const bottom = [
    ['ship', ['PR and review', 'after verify passes']],
    ['audit', ['vs original intent', 'gap-closure phases']],
    ['complete', ['archive the milestone', 'needs explicit override']],
    ['cleanup', ['archive phase dirs', 'of completed milestones']],
  ].map(([title, lines], k) => d.card(grid[4 - k][0], 302, grid[4 - k][1], 86, { title, lines, tone: 'indigo' }));
  d.link([top[4].b, bottom[0].t], { tone: 'indigo' });
  for (let k = 0; k < 3; k++) d.link([bottom[k].l, bottom[k + 1].r], { tone: 'indigo' });
  d.card(grid[0][0], 302, grid[0][1], 86, { title: 'Human gate', lines: ['explicit override', 'before complete'], tone: 'amber', dashed: true });

  d.frame(M, 436, W - 2 * M, 128, 'STATE · GATES · TOOLS', 'slate');
  const row3 = cols(3, M, W - M, 14);
  [
    ['State on disk', ['STATE.md · ROADMAP.md', 'phase dirs: CONTEXT · PLAN · SUMMARY']],
    ['Gates', ['plan-checker before execute', 'UAT before ship']],
    ['Tools and agents', ['gsd-core/bin/gsd-tools.cjs (node)', 'workflows/ · agents/ · skills']],
  ].forEach(([title, lines], i) => d.card(row3[i][0], 470, row3[i][1], 86, { title, lines, tone: 'white' }));
  return d;
}

function pstackComponents() {
  const d = new Doc('pstack-components.svg', 580, 'pstack: execution inside each plan',
    'poteto-mode principles judge each change; workbooks, workpool waves and ralph loops run it; HITL-only pauses guard it',
    'Source: Core skill text, gsd-poteto Poteto-inner section (2026-12-15). Suite table: 32 named entries plus the workbook fallback.');
  const row = (y, items, tone) => cols(items.length, M + 16, W - M - 16, 14)
    .map(([x, w], i) => d.card(x, y, w, 86, { ...items[i], tone }));
  d.frame(M, 100, W - 2 * M, 136, 'PRINCIPLES · how every change is judged', 'green');
  row(134, [
    { title: 'smallest change', lines: ['least diff that meets the', 'goal; no drive-by edits'] },
    { title: 'delete before add', lines: ['remove dead code first,', 'then add the minimum'] },
    { title: 'name the data shape', lines: ['shape the data first,', 'then write the code'] },
    { title: 'prove it works', lines: ['against the real artifact,', 'never a proxy or a compile'] },
  ], 'green');
  d.frame(M, 252, W - 2 * M, 136, 'EXECUTION · fan-out and loops', 'green');
  row(286, [
    { title: 'workbook selection', lines: ['GSD workbooks for phases;', 'matching workbook otherwise'] },
    { title: 'workpool waves', lines: ['one pool per phase step;', 'one yield per wave unit'] },
    { title: 'poteto-autonomous', lines: ['one playbook per phase type;', 'one background Task per unit'] },
    { title: 'ralph loops', lines: ['exec · milestone · debug;', 'milestone: cap or stall → HITL'] },
  ], 'green');
  d.frame(M, 404, W - 2 * M, 136, 'GUARDS · what stops a run', 'amber');
  row(438, [
    { title: 'HITL-only pauses', lines: ['deploys · deleted data · force-push', 'outside messages · failing head', 'user-visible bug · validation request'] },
    { title: 'retry once, then HITL', lines: ['verify fails: one bounded retry', 'with the evidence attached;', 'then HITL, both verdicts in STATE'] },
    { title: 'fresh worker per retry', lines: ['follow-ups get a fresh worker', 'with the original brief and the', 'prior report; never resume one'] },
  ], 'amber');
  return d;
}

function dispatchFlow() {
  const d = new Doc('dispatch-flow.svg', 690, 'runner.py: from request to a verified run',
    'Explicit first token wins; otherwise scored; HITL on a near-tie; every run is recorded before work begins',
    'Source: Core skill text, gsd-poteto subcommand dispatch (2026-12-15). Implementation: Core omp-plugin/scripts/runner.py.');
  const x = M, w = 340, sx = 576, sw = 400, y = [110, 202, 294, 386, 478, 570];
  const c1 = d.card(x, y[0], w, 70, { title: 'Request', lines: ['/gsd-poteto <tool> <prompt>', 'or free text; --tool beats the token'], tone: 'slate' });
  const c2 = d.card(x, y[1], w, 70, { title: 'First token a registry name?', lines: ['exact match after one leading /', 'lowercased; trailing :;, stripped'], tone: 'indigo' });
  const c3 = d.card(x, y[2], w, 70, { title: 'Score the prompt', lines: ['suite router patterns + the', `registry's declared cues`], tone: 'sky' });
  const c4 = d.card(x, y[3], w, 70, { title: 'One clear winner?', lines: ['materially different ties park;', 'weak scores fall back'], tone: 'sky' });
  const c5 = d.card(x, y[4], w, 70, { title: 'Record before work', lines: ['.gsd/<tool>/runs · selections.jsonl', 'then the work starts'], tone: 'slate' });
  const c6 = d.card(x, y[5], w, 70, { title: 'Work → verifying → done', lines: ['done only on an evidenced pass', `from the tool's verify leg`], tone: 'green' });
  const s1 = d.card(sx, y[1], sw, 70, { title: 'Explicit tool', lines: ['mode explicit_first_token is recorded;', 'the run is verified like any other'], tone: 'green' });
  const s2 = d.card(sx, 330, sw, 70, { title: 'Fallback: workbook-select', lines: ['below the confidence threshold,', 'the workbook-select route runs'], tone: 'slate' });
  const s3 = d.card(sx, 430, sw, 70, { title: 'Park for HITL', lines: ['two materially different tools', 'inside the ambiguity margin: ask'], tone: 'amber' });
  const s4 = d.card(sx, y[5], sw, 70, { title: 'Status and resume', lines: ['runner.py status / resume --run <id>', 'reports recorded state and owed work'], tone: 'slate' });
  d.link([c1.b, c2.t]);
  d.link([c2.r, s1.l], { tone: 'green', label: 'yes' });
  d.link([c2.b, c3.t], { label: 'no: score the full prompt', lx: 204, ly: 287 });
  d.link([c3.b, c4.t]);
  d.link([c4.b, c5.t], { label: 'clear winner', lx: 204, ly: 471 });
  d.link([c4.r, [470, c4.r[1]], [470, s2.l[1]], s2.l], { tone: 'slate' });
  d.link([c4.r, [470, c4.r[1]], [470, s3.l[1]], s3.l], { tone: 'amber' });
  d.link([c5.b, c6.t]);
  d.link([c6.r, s4.l], { tone: 'slate', dashed: true });
  return d;
}

const diagrams = {
  'architecture.svg': architecture,
  'core-gsd-pstack.svg': coreComposition,
  'gspl-loop.svg': gsplLoop,
  'provider-hierarchy.svg': providerHierarchy,
  'review-gate.svg': reviewGate,
  'gsd-core-components.svg': gsdCoreComponents,
  'pstack-components.svg': pstackComponents,
  'dispatch-flow.svg': dispatchFlow,
  ...Object.fromEntries(Object.entries(components).map(([file, [t, s, spec]]) => [file, () => component(file, t, s, spec)])),
};

const problems = [];
const out = new Map();
for (const [file, build] of Object.entries(diagrams)) {
  const d = build();
  problems.push(...d.errs);
  const svg = d.render();
  const wf = wellFormed(svg);
  if (wf) problems.push(`${file}: ${wf}`);
  out.set(file, svg);
}
if (problems.length) {
  for (const p of problems) console.error(`error: ${p}`);
  process.exit(1);
}
for (const [file, svg] of out) writeFileSync(join(OUT, file), svg);
console.log(`wrote ${out.size} diagrams to ${OUT}`);
