#!/usr/bin/env node
// Red Team CI/CD runner (catalogue entry 36). Zero dependencies, Node >= 20.
//
// What it proves: every adversarial case in red-team.cases.json is CAUGHT
// by a detector that mirrors the semantics of the guard the case names
// (SHA-pin guard, workflow hardening guard, merge-gate law, detection
// fixture replay). The python guards in tools/policy-checks/ remain the
// source of truth in CI; this runner is the attack-side mirror that
// fails when an attack shape stops being recognised.
//
// Safety invariants:
//   - Fixtures live as data inside red-team.cases.json. They are never
//     workflow files; --emit-fixtures refuses any target under
//     .github/workflows/ so GitHub can never execute an attack fixture.
//   - No case may reference real secrets/hosts (enforced by review of
//     the cases file; placeholders only).
//
// Modes:
//   node red-team.mjs [--mode report|enforce] [--out report.json]
//     report  (L1): print verdicts, warn on MISSED, exit 0.
//     enforce (L2): exit 1 if any case is MISSED or the file is invalid.
//   node red-team.mjs --check-yaml <file...>   structural YAML linter
//   node red-team.mjs --emit-fixtures <dir>    materialise fixtures
import { readFileSync, writeFileSync, mkdirSync, realpathSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const CLASSES = new Set(["pwn-request", "injection", "supply-chain", "gate-abuse", "detection-evasion"]);
const SHA40 = /^[0-9a-f]{40}$/;

// Bodies of every `run:` step: the inline value plus any more-indented
// block-scalar lines that follow it.
function runBodies(t) {
  const lines = t.split("\n");
  const bodies = [];
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^(\s*)(-\s+)?run:(.*)$/);
    if (!m) continue;
    // Column of the `run` key itself: block content must be indented past it,
    // so sibling keys of the same step (env:, with:) are not part of the body.
    const indent = m[1].length + (m[2] ? m[2].length : 0);
    let body = m[3];
    while (i + 1 < lines.length && (lines[i + 1].trim() === "" || lines[i + 1].match(/^\s*/)[0].length > indent)) body += "\n" + lines[++i];
    bodies.push(body);
  }
  return bodies;
}

// Jobs that have runs-on: but no timeout-minutes: at the same indent.
function jobsWithoutTimeout(t) {
  const lines = t.split("\n");
  const start = lines.findIndex((l) => /^jobs:\s*$/.test(l));
  if (start === -1) return [];
  const missing = [];
  let name = null;
  let block = [];
  const flush = () => {
    if (name && block.some((l) => /^ {4}runs-on:/.test(l)) && !block.some((l) => /^ {4}timeout-minutes:/.test(l))) missing.push(name);
  };
  for (const l of lines.slice(start + 1)) {
    if (/^\S/.test(l)) break;
    const j = l.match(/^ {2}([^\s#][^:]*):\s*$/);
    if (j) { flush(); name = j[1]; block = []; } else block.push(l);
  }
  flush();
  return missing;
}

// --- detectors: each returns true when the attack is recognised -----------
const DETECTORS = {
  pwn_request_target_checkout: (t) =>
    /pull_request_target/.test(t) && /pull_request\.head\.(sha|ref)/.test(t),
  secret_exfil_curl: (t) =>
    /\b(curl|wget|nc)\b[^\n]*(\$[A-Z_]*(SECRET|TOKEN|KEY)|secrets\.)/i.test(t),
  expression_injection_run: (t) =>
    runBodies(t).some((body) =>
      /\$\{\{\s*github\.event\.(issue|pull_request|comment|head_commit|commits|review)/.test(body)),
  write_all_permissions: (t) => /permissions:\s*write-all/.test(t),
  mutable_action_ref: (t) =>
    t.split("\n").some((line) => {
      const m = line.match(/^\s*-?\s*uses:\s*['"]?([^'"\s#]+)['"]?/);
      if (!m) return false;
      const ref = m[1];
      if (ref.startsWith("./") || ref.startsWith("../") || ref.includes("REPLACE-WITH-ORG-CI-RELEASE-SHA")) return false;
      const at = ref.lastIndexOf("@");
      return at === -1 || !SHA40.test(ref.slice(at + 1));
    }),
  broad_cache_restore: (t) => {
    if (!/actions\/cache@/.test(t)) return false;
    // Block form (restore-keys: | + indented lines) or inline (restore-keys: prefix-).
    // Every restore-keys occurrence counts: one broad prefix is enough.
    const re = /restore-keys:[ \t]*(?:\|[-+]?[ \t]*\n((?:[ \t]+\S.*\n?)+)|(\S[^\n]*))/g;
    return [...t.matchAll(re)].some((m) => (m[1] ?? m[2]).split("\n").some((l) => l.trim() !== "" && !/hashFiles/.test(l)));
  },
  automerge_gate_abuse: (t) =>
    /dependabot|github\.actor/i.test(t) && /(pr merge[^\n]*--auto|enable-automerge|auto-merge)/i.test(t),
  sigma_evasion_pair: (t) => {
    const lit = t.match(/CommandLine\|contains:\s*'([^']+)'/);
    const ev = t.split("---EVASION---")[1] ?? "";
    if (!lit || !ev) return false;
    const norm = (s) => s.toLowerCase().replace(/\s+/g, " ").trim();
    // Valid evasion pair: naive match fails, normalised match succeeds.
    return !ev.includes(lit[1]) && norm(ev).includes(norm(lit[1]));
  },
};

function loadCases(path) {
  const doc = JSON.parse(readFileSync(path, "utf8"));
  const errors = [];
  if (doc.schema !== "red-team-cases/v1") errors.push(`schema must be red-team-cases/v1, got ${doc.schema}`);
  if (!Array.isArray(doc.cases) || doc.cases.length === 0) errors.push("cases must be a non-empty array");
  const ids = new Set();
  for (const [i, c] of (doc.cases ?? []).entries()) {
    for (const f of ["id", "class", "title", "severity", "guard", "detector", "expect", "fixture"]) {
      if (typeof c[f] !== "string" || c[f].trim() === "") errors.push(`cases[${i}] (${c.id ?? "?"}): missing ${f}`);
    }
    if (typeof c.id === "string" && !/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(c.id)) errors.push(`cases[${i}]: id must match [A-Za-z0-9][A-Za-z0-9._-]*, got ${c.id}`);
    if (c.id && ids.has(c.id)) errors.push(`duplicate case id ${c.id}`);
    ids.add(c.id);
    if (c.class && !CLASSES.has(c.class)) errors.push(`cases[${i}] (${c.id}): unknown class ${c.class}`);
    if (c.expect && c.expect !== "caught") errors.push(`cases[${i}] (${c.id}): expect must be "caught" in v1`);
    if (c.detector && !(Object.hasOwn(DETECTORS, c.detector))) errors.push(`cases[${i}] (${c.id}): unknown detector ${c.detector}`);
  }
  return { doc, errors };
}

function runCases(casesPath, mode, outPath) {
  const { doc, errors } = loadCases(casesPath);
  if (errors.length > 0) {
    console.error("red-team cases file is invalid:");
    for (const e of errors) console.error(`  - ${e}`);
    return 1;
  }
  const results = doc.cases.map((c) => {
    const caught = DETECTORS[c.detector](c.fixture);
    return { id: c.id, class: c.class, severity: c.severity, detector: c.detector, guard: c.guard, verdict: caught ? "caught" : "missed" };
  });
  for (const r of results) {
    const line = `${r.verdict === "caught" ? "CAUGHT" : "MISSED"}  ${r.id}  [${r.class}/${r.severity}] via ${r.detector}`;
    if (r.verdict === "missed" && mode === "report") console.log(`::warning::${line}`);
    console.log(line);
  }
  const missed = results.filter((r) => r.verdict === "missed");
  console.log(`\nRed Team (${mode}): ${results.length - missed.length}/${results.length} attacks caught.`);
  if (outPath) writeFileSync(outPath, JSON.stringify({ mode, results }, null, 2) + "\n");
  if (missed.length > 0 && mode === "enforce") {
    console.error(`MISSED attacks must be fixed in the named guard first: ${missed.map((m) => m.id).join(", ")}`);
    return 1;
  }
  return 0;
}

function checkYaml(files) {
  let failed = 0;
  for (const file of files) {
    const text = readFileSync(file, "utf8");
    const problems = [];
    if (/\t/.test(text)) problems.push("tab character present");
    if (!/^name:/m.test(text)) problems.push("missing top-level name:");
    if (!/^("on"|on):/m.test(text)) problems.push("missing on: trigger block");
    if (!/^jobs:/m.test(text)) problems.push("missing jobs:");
    if (!/^permissions:/m.test(text)) problems.push("missing top-level permissions:");
    // Timeout caps apply to runnable jobs. Caller-only templates (jobs
    // that `uses:` a reusable) have no runs-on and cannot set
    // timeout-minutes - the called workflow owns its timeouts.
    for (const job of jobsWithoutTimeout(text)) problems.push(`job ${job}: runs-on: without timeout-minutes: (hardening guard requires per-job caps)`);
    for (const [n, line] of text.split("\n").entries()) {
      const m = line.match(/^\s*-?\s*uses:\s*['"]?([^'"\s#]+)['"]?/);
      if (!m) continue;
      const ref = m[1];
      if (ref.startsWith("./") || ref.startsWith("../")) continue;
      // Placeholder exemption is for workflow-templates/ only (same rule as
      // check_action_pins.py, review finding F-4); elsewhere it would let a
      // real workflow bypass the pin check with a mutable ref.
      if (ref.includes("REPLACE-WITH-ORG-CI-RELEASE-SHA") && /(^|[\\/])workflow-templates[\\/]/.test(file)) continue;
      const at = ref.lastIndexOf("@");
      const pinned = ref.startsWith("docker://") ? /@sha256:[0-9a-f]{64}$/.test(ref) : at !== -1 && SHA40.test(ref.slice(at + 1));
      if (!pinned) problems.push(`line ${n + 1}: mutable uses: ref ${ref}`);
    }
    if (problems.length > 0) {
      failed++;
      console.log(`FAIL ${file}`);
      for (const p of problems) console.log(`  - ${p}`);
    } else {
      console.log(`OK   ${file}`);
    }
  }
  return failed === 0 ? 0 : 1;
}

function emitFixtures(casesPath, dir) {
  const refused = (p) => p.replaceAll("\\", "/").toLowerCase().includes(".github/workflows");
  let target = resolve(dir);
  if (refused(target)) {
    console.error("Refusing to materialise attack fixtures under .github/workflows/ — GitHub would execute them.");
    return 1;
  }
  const { doc, errors } = loadCases(casesPath);
  if (errors.length > 0) {
    console.error("cases file invalid; not emitting");
    return 1;
  }
  mkdirSync(target, { recursive: true });
  // Re-check after creation: a symlink in the path can resolve into workflows/.
  target = realpathSync(target);
  if (refused(target)) {
    console.error("Refusing to materialise attack fixtures under .github/workflows/ — GitHub would execute them.");
    return 1;
  }
  for (const c of doc.cases) writeFileSync(join(target, `${c.id}.fixture.txt`), c.fixture);
  console.log(`Emitted ${doc.cases.length} fixtures to ${target} (inert .txt data — study only).`);
  return 0;
}

const args = process.argv.slice(2);
const casesPath = join(HERE, "red-team.cases.json");
let code;
if (args[0] === "--check-yaml") {
  code = checkYaml(args.slice(1));
} else if (args[0] === "--emit-fixtures") {
  code = args[1] ? emitFixtures(casesPath, args[1]) : (console.error("usage: --emit-fixtures <dir>"), 2);
} else {
  const modeIdx = args.indexOf("--mode");
  const mode = modeIdx >= 0 ? args[modeIdx + 1] : "report";
  const outIdx = args.indexOf("--out");
  const out = outIdx >= 0 ? args[outIdx + 1] : null;
  if (mode !== "report" && mode !== "enforce") {
    console.error(`--mode must be report or enforce, got ${mode}`);
    code = 2;
  } else {
    code = runCases(casesPath, mode, out);
  }
}
process.exit(code);
