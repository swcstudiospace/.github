#!/usr/bin/env python3
"""Hand-built SVG diagram set for the USSR Toolkit org profile.
Style: GitHub-light — white ground, vibrant emerald accent, clean sans.
Sources live in-repo at profile/diagrams/ (this generator is committed as
the diagrams' build source alongside the SVGs)."""
import html, os

OUT = "/tmp/w2/diagrams"
EMERALD = "#10B981"; DEEP = "#047857"; INK = "#1F2937"; MUTE = "#6B7280"
PANEL = "#ECFDF5"; PANEL2 = "#F0FDF4"; LINE = "#A7F3D0"; CARD = "#FFFFFF"
FONT = "font-family=\"-apple-system,'Segoe UI',Helvetica,Arial,sans-serif\""

def esc(s): return html.escape(s, quote=True)

def svg_open(w, h, title, sub):
    return [f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img" aria-label="{esc(title)}">',
            f'<rect width="{w}" height="{h}" fill="#FFFFFF"/>',
            f'<rect x="0" y="0" width="{w}" height="64" fill="{PANEL}"/>',
            f'<rect x="0" y="64" width="{w}" height="3" fill="{EMERALD}"/>',
            f'<text x="28" y="34" font-size="21" font-weight="700" fill="{INK}" {FONT}>{esc(title)}</text>',
            f'<text x="28" y="55" font-size="12.5" fill="{MUTE}" {FONT}>{esc(sub)}</text>']

def box(x, y, w, h, title, lines, accent=False, fill=None):
    fill = fill or (PANEL if accent else CARD)
    stroke = EMERALD if accent else LINE
    out = [f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="{fill}" stroke="{stroke}" stroke-width="1.6"/>',
           f'<text x="{x+w/2}" y="{y+24}" font-size="14.5" font-weight="700" fill="{INK}" text-anchor="middle" {FONT}>{esc(title)}</text>']
    for i, ln in enumerate(lines):
        out.append(f'<text x="{x+w/2}" y="{y+44+i*16}" font-size="11.5" fill="{MUTE}" text-anchor="middle" {FONT}>{esc(ln)}</text>')
    return out

def arrow(x1, y1, x2, y2, label=None, lx=None, ly=None):
    out = [f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{DEEP}" stroke-width="1.8" marker-end="url(#ah)"/>']
    if label:
        out.append(f'<text x="{lx or (x1+x2)/2}" y="{ly or (y1+y2)/2 - 6}" font-size="11" fill="{DEEP}" text-anchor="middle" {FONT}>{esc(label)}</text>')
    return out

def defs():
    return [f'<defs><marker id="ah" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0,0 L8,3 L0,6 Z" fill="{DEEP}"/></marker></defs>']

def finish(parts, name):
    parts = parts[:2] + defs() + parts[2:] + ['</svg>']
    open(os.path.join(OUT, name), "w").write("\n".join(parts) + "\n")
    print("wrote", name)

# 1 — Overview
p = svg_open(960, 470, "The USSR Toolkit — Overview", "One operator, one agent hub, four instruments and a method layer — an FSM harnessed through Graph State Phase Loops")
p += box(330, 92, 300, 74, "Ove — the operator", ["sets the task, holds the gates,", "answers HITL decisions"], accent=True)
p += box(330, 206, 300, 84, "Muse — the hub", ["Omega Prime seat · Omp replacement", "plans, codes, verifies, reports"], accent=True)
p += arrow(480, 166, 480, 206, "task + decisions", 545, 190)
names = [("Ultrathink", ["planning layer", "prompt → XML spec + graph"]), ("Substrate", ["memory fabric", "ledger · memory · KB"]),
         ("Swarm", ["graph engineering", "subagents · gates · proofs"]), ("Realm", ["sandboxes", "persistent workspaces"])]
for i, (t, ls) in enumerate(names):
    x = 28 + i*232
    p += box(x, 330, 216, 84, t, ls)
    p += arrow(480, 290, x+108, 330)
p += [f'<text x="480" y="452" font-size="12" fill="{MUTE}" text-anchor="middle" {FONT}>Method layer throughout: GSD-Core (outer loop) · pstack / poteto-mode (execution) · token-optimisation</text>']
finish(p, "overview.svg")

# 2 — GSPL loop
p = svg_open(960, 430, "The GSPL Loop", "Graph State Phase Loops: every programme is a finite-state machine walked phase by phase, gate by gate")
stages = [("1 · Uplift", ["prompt → XML spec", "+ Graph of Thought"]), ("2 · Decompose", ["phases + plans", "tracked issues"]), ("3 · Execute", ["poteto-mode inside", "each plan"]), ("4 · Verify", ["tests · receipts", "exit codes, not claims"]), ("5 · Gate", ["review 5/5 + green CI", "or a human gate"]), ("6 · Record", ["memory + ledger", "state for the next loop"])]
for i, (t, ls) in enumerate(stages):
    x = 28 + i*152
    p += box(x, 150, 140, 96, t, ls, accent=(i in (0, 4)))
    if i < 5: p += arrow(x+140, 198, x+152, 198)
p += arrow(884, 246, 884, 300); p += arrow(884, 300, 96, 300); p += arrow(96, 300, 96, 246)
p += [f'<text x="480" y="292" font-size="12" fill="{DEEP}" text-anchor="middle" {FONT}>the loop repeats per phase — state lives in files and ledgers, never in conversation memory</text>']
p += [f'<text x="480" y="352" font-size="12.5" fill="{MUTE}" text-anchor="middle" {FONT}>Fail-closed throughout: a red gate stops the loop; nothing is weakened to pass (PD-3). Human gates stay human.</text>']
finish(p, "gspl-loop.svg")

# 3-6 — Components
def component(name, title, sub, rows, fname):
    p = svg_open(960, 400, title, sub)
    for i, (t, ls) in enumerate(rows):
        x = 28 + (i % 3)*308; y = 110 + (i//3)*130
        p += box(x, y, 292, 104, t, ls, accent=(i == 0))
    finish(p, fname)

component("u", "Ultrathink — the planning layer", "Rewrites a prompt into an XML-tagged spec and a Graph of Thought before any code exists",
          [("Uplift", ["prompt → dense XML spec", "constraints + acceptance"]), ("Graph of Thought", ["nodes: understand →", "decompose → critique → ship"]), ("Client-answered loop", ["the agent answers each", "stage; server assembles"]), ("Decisions", ["Jev provider with", "recorded fallbacks"]), ("Tracking gateway", ["Linear + Notion", "materialisation"]), ("ADLC FSM", ["the Loop Contract's", "reference semantics"])],
          "component-ultrathink.svg")
component("s", "Substrate — the memory fabric", "The unified memory and coordination layer every agent in the stack reads and writes",
          [("Coordination index", ["Postgres — sessions,", "work orders, HTIL bus"]), ("Ledger", ["append-only, hash-chained", "event record (GreptimeDB)"]), ("Memory graph", ["Hindsight — derived", "memory over the corpus"]), ("Knowledge base", ["LightRAG over the", "curated project corpora"]), ("Anchors", ["Solana devnet — roots", "and counts only"]), ("Work-order queue", ["event-driven wake", "first-claim-wins"])],
          "component-substrate.svg")
component("w", "Swarm — graph engineering & subagents", "Decomposes work into tracked task graphs and proves the results at signed gates",
          [("Workpools", ["decompose → task DAG", "→ parallel lanes"]), ("Task Store", ["every dispatch and", "transition recorded"]), ("Signed assignments", ["Ed25519 — only the", "orchestrator may assign"]), ("Signed gate verdicts", ["proofs checked, not", "asserted"]), ("Scheduler waves", ["parallelism inside", "the controller"]), ("Python oracle", ["effects stay Python;", "Rust via PyO3 native"])],
          "component-swarm.svg")
component("r", "Realm — persistent sandboxes", "One sandbox per project: runtimes and worktrees reconciled against finite states",
          [("Per-project sandbox", ["persistent, root-owned", "workspace rule enforced"]), ("Three FSMs", ["session, graph-state", "and driver machines"]), ("Event log", ["per-graph JSONL is", "the source of truth"]), ("Secure attach", ["rcap2 UCAN + SIWS", "(no direct bridges)"]), ("Checkpoints", ["create / restore", "via the realm CLI"]), ("ACP surface", ["the same six tools", "over the ACP protocol"])],
          "component-realm.svg")

# 7 — Method layer
p = svg_open(960, 400, "The method layer", "How work is run: GSD-Core owns the outer loop, poteto-mode executes, token-optimisation keeps it lean")
p += box(28, 120, 288, 120, "GSD-Core", ["milestones · roadmaps · phases", ".planning/ state on disk", "discuss = the only question layer", "plan-checker + UAT = the only gates"], accent=True)
p += box(336, 120, 288, 120, "pstack / poteto-mode", ["execution inside each plan", "engineering skills as the", "working standard", "gsd-poteto = both, named together"])
p += box(644, 120, 288, 120, "token-optimisation", ["context discipline for", "long-running sessions", "hours-to-days runs", "without losing the thread"])
p += [f'<text x="480" y="292" font-size="12.5" fill="{MUTE}" text-anchor="middle" {FONT}>Every programme in this stack — including the one that built this page — runs on this method layer.</text>']
p += [f'<text x="480" y="318" font-size="12.5" fill="{MUTE}" text-anchor="middle" {FONT}>Materialised as Linear issues with sub-issues, mirrored in Notion.</text>']
finish(p, "method-layer.svg")

# 8 — Connection layer
p = svg_open(960, 470, "The connection layer — Muse as hub", "The four VPS tools connected to Muse the same way they worked for Omp — verified parity, 2026-12-08")
p += box(330, 96, 300, 78, "Muse (Omega Prime)", ["the Omp replacement", "one seat for the whole stack"], accent=True)
rows = [("Ultrathink connector", ["9 tools · mutual-TLS", "planning loop + tracking"]), ("Substrate connector", ["89 tools · operator parity", "incl. the work-order queue"]), ("Swarm connector", ["12 tools · signed", "assignments + gate verdicts"]), ("Realm connector", ["36 tools · MCP + ACP", "blocked list empty"])]
for i, (t, ls) in enumerate(rows):
    x = 28 + i*232
    p += box(x, 250, 216, 88, t, ls)
    p += arrow(480, 174, x+108, 250)
p += [f'<text x="480" y="392" font-size="12.5" fill="{MUTE}" text-anchor="middle" {FONT}>Transport: Tailscale SSH to the VPS. Credentials never leave the VPS. Parity = same tools, same server-side gates, as the Omp surface.</text>']
p += [f'<text x="480" y="418" font-size="12.5" fill="{MUTE}" text-anchor="middle" {FONT}>Built ≠ wired ≠ live: parity above is the live state, proven tool-by-tool — not a config claim.</text>']
finish(p, "connection-layer.svg")

# 9 — System map
p = svg_open(960, 520, "System map — how it all works together", "A task's-eye view of the whole stack, end to end")
p += box(28, 100, 200, 84, "Operator (Ove)", ["briefs, decisions,", "human gates"])
p += box(268, 100, 200, 84, "Ultrathink", ["uplift → spec + graph", "phases materialised"], accent=True)
p += box(508, 100, 200, 84, "GSD + poteto", ["outer loop / execution", "in the VPS codebases"])
p += box(748, 100, 184, 84, "Realm sandboxes", ["one per project", "where code runs"])
p += arrow(228, 142, 268, 142); p += arrow(468, 142, 508, 142); p += arrow(708, 142, 748, 142)
p += box(268, 250, 200, 84, "Swarm", ["task graphs, waves,", "signed gate proofs"])
p += box(508, 250, 200, 84, "The gate", ["Muse Review 5/5", "+ all-green CI → merge"], accent=True)
p += box(748, 250, 184, 84, "GitHub org", [".github estate:", "templates + catalogue"])
p += arrow(848, 184, 848, 250); p += arrow(708, 292, 748, 292)
p += box(268, 400, 440, 74, "Substrate — memory fabric", ["ledger · work orders · KB · HTIL bus — every step above leaves its record here"], accent=True)
p += arrow(368, 334, 368, 400); p += arrow(608, 334, 608, 400)
p += arrow(268, 437, 120, 437); p += arrow(120, 437, 120, 184)
p += [f'<text x="86" y="330" font-size="11.5" fill="{DEEP}" {FONT}>memory steers the next task</text>']
finish(p, "system-map.svg")

# 10 — Lifecycle
p = svg_open(960, 410, "Lifecycle of a task", "From a sentence in chat to merged, recorded, remembered work")
steps = [("Brief", ["the operator's words,", "kept verbatim"]), ("Uplift", ["XML spec + graph", "of thought"]), ("Materialise", ["Linear issues +", "Notion mirror"]), ("Execute", ["poteto-mode in the", "project sandbox"]), ("Gate", ["5/5 review + green CI", "or a human gate"]), ("Merge + record", ["PR merges; ledger,", "memory, RUNLOG updated"])]
for i, (t, ls) in enumerate(steps):
    x = 28 + i*152
    p += box(x, 140, 140, 96, t, ls, accent=(i in (1, 4)))
    if i < 5: p += arrow(x+140, 188, x+152, 188)
p += [f'<text x="480" y="290" font-size="12.5" fill="{MUTE}" text-anchor="middle" {FONT}>Nothing skips a stage silently: a blocked gate emits a work order or a HITL question — it never quietly routes around.</text>']
p += [f'<text x="480" y="316" font-size="12.5" fill="{MUTE}" text-anchor="middle" {FONT}>Escalations are event-driven (queue wake in ~46 ms), never polled.</text>']
finish(p, "lifecycle.svg")

# 11 — Trust
p = svg_open(960, 430, "Why it can be trusted", "The stack's honesty machinery — the parts that make 'done' mean done")
rows = [("Receipts or it didn't happen", ["PD-1: every claim cites a", "command + exit code"]), ("No weakened gates", ["PD-3: fix at the root;", "never soften a check"]), ("Human gates stay human", ["merges, licenses, live", "money, first anchors"]), ("Fail-closed by default", ["unconfigured = refused,", "with the reason named"]), ("Honest scorecards", ["built ≠ wired ≠ live,", "stated distinctly, always"]), ("Secrets never move", ["credentials stay on the", "VPS; referenced by name"])]
for i, (t, ls) in enumerate(rows):
    x = 28 + (i % 3)*308; y = 110 + (i//3)*130
    p += box(x, y, 292, 104, t, ls, accent=(i == 0))
finish(p, "trust.svg")
print("ALL DONE")
