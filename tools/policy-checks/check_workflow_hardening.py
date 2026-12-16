#!/usr/bin/env python3
"""Workflow hardening guard for this repo (SPE-47679, Wave 4).

Locks in the estate's measured hardening state (Wave 4 audit, 2026-12-13)
so it cannot silently regress:

  1. Every in-repo workflow declares a top-level `permissions:` block,
     and it is never `write-all`.
  2. Every job that runs steps (i.e. not a reusable-workflow caller job,
     which GitHub does not allow a timeout on) declares
     `timeout-minutes:` — a literal value of at most 120 (the estate cap),
     or a parameterised `${{ inputs.* }}` value whose workflow_call input
     default, when declared, is also at most 120.
  3. A workflow triggered by `pull_request` (event-triggered, not a
     workflow_call reusable) must carry the same-repo fork guard
     (`head.repo.full_name == github.repository`) on at least one job, so
     fork PRs cannot reach jobs that use secrets.

Scope: .github/workflows/*.yml only. workflow-templates/ are caller-side
files: their jobs call reusables (no timeout is permitted on such jobs)
and their hardening is the adopting repo's caller policy, already
recorded in the templates' law headers.

Exit 0 = no violations. Exit 1 = violations (table on stdout).
"""
import re
import sys
from pathlib import Path

MAX_TIMEOUT = 120
SCAN_GLOBS = [".github/workflows/*.yml", ".github/workflows/*.yaml"]
FORK_GUARD = "head.repo.full_name == github.repository"
# A job that runs ONLY for fork PRs and fails closed (e.g. to give a required
# check a failing twin of its same-repo job). It must touch no secrets and
# check out nothing.
FORK_ONLY = "head.repo.full_name != github.repository"


def split_jobs(lines):
    """Yield (job_id, [lines]) for each job under the top-level jobs: key."""
    jobs, current, buf = [], None, []
    in_jobs = False
    for line in lines:
        if re.match(r"^jobs:\s*$", line):
            in_jobs = True
            continue
        if in_jobs and re.match(r"^[a-zA-Z]", line):
            break
        if in_jobs:
            m = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
            if m:
                if current is not None:
                    jobs.append((current, buf))
                current, buf = m.group(1), []
                continue
            if current is not None:
                buf.append(line)
    if current is not None:
        jobs.append((current, buf))
    return jobs


def input_defaults(lines):
    """Map workflow_call input names to their numeric defaults, if any."""
    defaults, current = {}, None
    in_inputs = False
    for line in lines:
        if re.match(r"^\s+inputs:\s*$", line):
            in_inputs = True
            continue
        if in_inputs:
            m = re.match(r"^\s{6}([A-Za-z0-9_-]+):\s*$", line)
            if m:
                current = m.group(1)
                continue
            m = re.match(r"^\s+default:\s*(\d+)\s*$", line)
            if m and current:
                defaults[current] = int(m.group(1))
            if re.match(r"^\s{4}[A-Za-z]", line) and not re.match(r"^\s{6}", line):
                in_inputs = False
    return defaults


def check_file(path: Path):
    violations = []
    text = path.read_text()
    lines = text.splitlines()

    if not re.search(r"^permissions:\s*$", text, re.M) and \
            not re.search(r"^permissions:\s*\{", text, re.M):
        violations.append("no top-level permissions: block")
    if re.search(r"^permissions:\s*write-all\s*$", text, re.M):
        violations.append("top-level permissions: write-all")
    # F-5: a job-level permissions: write-all overrides the top-level
    # block just as surely; forbid the scalar at any level.
    for m in re.finditer(r"^\s+permissions:\s*write-all\s*$", text, re.M):
        violations.append("job-level permissions: write-all")

    defaults = input_defaults(lines)
    for job_id, job_lines in split_jobs(lines):
        body = "\n".join(job_lines)
        if re.search(r"^\s+uses:\s", body, re.M):
            continue  # reusable-caller job: GitHub forbids timeout-minutes
        values = re.findall(r"timeout-minutes:\s*(.+?)\s*$", body, re.M)
        if not values:
            violations.append(f"job '{job_id}' has no timeout-minutes")
            continue
        for value in values:
            value = value.split("#")[0].strip().strip("'\"")
            if value.isdigit():
                if int(value) > MAX_TIMEOUT:
                    violations.append(
                        f"job '{job_id}' timeout-minutes {value} exceeds cap {MAX_TIMEOUT}")
            else:
                im = re.search(r"inputs\.([A-Za-z0-9_-]+)", value)
                if not im:
                    violations.append(
                        f"job '{job_id}' timeout-minutes value '{value}' is neither "
                        f"a number nor a workflow_call input")
                elif im.group(1) in defaults and defaults[im.group(1)] > MAX_TIMEOUT:
                    violations.append(
                        f"job '{job_id}' timeout input '{im.group(1)}' defaults to "
                        f"{defaults[im.group(1)]}, over cap {MAX_TIMEOUT}")

    # Trigger detection covers block form, flow form (on: [pull_request],
    # on: {pull_request: ...}) and a quoted 'on': key (F-3).
    on_idx, on_rest = None, ""
    for i, ln in enumerate(lines):
        m = re.match(r"^['\"]?on['\"]?:\s*(.*)$", ln)
        if m:
            on_idx, on_rest = i, m.group(1)
            break
    on_block = on_rest
    if on_idx is not None:
        for ln in lines[on_idx + 1:]:
            if ln.startswith((" ", "\t")) or not ln.strip():
                on_block += "\n" + ln
            else:
                break
    pr_triggered = "pull_request" in on_block
    if pr_triggered:
        # F-2: the guard must be a job-level if: on a step-running job,
        # not merely the literal string somewhere in the file (a comment
        # or an unrelated job must not satisfy it). Caller jobs are exempt:
        # they run no steps and use no secrets in this repo.
        for job_id, job_lines in split_jobs(lines):
            body = "\n".join(job_lines)
            if re.search(r"^\s+uses:\s", body, re.M):
                continue
            def _if_has_guard(job_lines):
                for i, ln in enumerate(job_lines):
                    if re.match(r"^\s+if:\s", ln):
                        expr = ln
                        for nxt in job_lines[i + 1:]:
                            if nxt.strip() and (len(nxt) - len(nxt.lstrip())) > \
                                    (len(ln) - len(ln.lstrip())):
                                expr += " " + nxt.strip()
                            else:
                                break
                        if FORK_GUARD in expr:
                            return True
                        if FORK_ONLY in expr and "secrets." not in body \
                                and "actions/checkout" not in body:
                            return True
                return False
            if not _if_has_guard(job_lines):
                violations.append(
                    f"job '{job_id}' in a pull_request-triggered workflow "
                    f"carries no same-repo fork guard in its if: "
                    f"('{FORK_GUARD}')")
    return violations


def main(root: Path) -> int:
    files = sorted(p for glob in SCAN_GLOBS for p in root.glob(glob))
    all_violations = []
    for f in files:
        for v in check_file(f):
            all_violations.append(f"{f.relative_to(root)}: {v}")
    if all_violations:
        print("Workflow hardening violations:")
        for v in all_violations:
            print(f"  {v}")
        print(f"{len(all_violations)} violation(s). See SPE-47679 for the "
              f"hardening rules this guard enforces.")
        return 1
    print(f"Workflow hardening check OK: {len(files)} workflows carry "
          f"top-level permissions, capped job timeouts, and fork guards "
          f"where PR-triggered.")
    return 0


if __name__ == "__main__":
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".")
    sys.exit(main(root))
