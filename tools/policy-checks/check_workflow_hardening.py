#!/usr/bin/env python3
"""Workflow hardening guard for this repo (SPE-47679, Wave 4).

Locks in the estate's measured hardening state (Wave 4 audit, 2026-12-13)
so it cannot silently regress:

  1. Every in-repo workflow declares a top-level `permissions:` block,
     and it is never `write-all`, at the top level or on any job.
  2. Every job that runs steps (i.e. not a reusable-workflow caller job,
     which GitHub does not allow a timeout on) declares
     `timeout-minutes:` — a literal value of at most 120 (the estate cap),
     or exactly `${{ inputs.<name> }}` naming a declared workflow input
     whose default, when declared, is also at most 120.
  3. In a workflow triggered by a `pull_request*` event (event-triggered,
     not a workflow_call reusable), every job that runs steps, and every
     caller job that passes `secrets:`, must carry the same-repo fork
     guard (`github.event.pull_request.head.repo.full_name ==
     github.repository`) in its job-level `if:`, so fork PRs cannot reach
     jobs that use secrets. The guard may be joined with `&&` to other
     terms, and with `||` only to alternatives that are false for every
     pull_request* trigger of the workflow (for example
     `github.event_name != 'pull_request' || <guard>`).
     The one alternative is a fork-only twin job (`... != github.repository`)
     that fails closed: it runs no action, reads no secret or token and
     fetches no code.

The workflow is parsed as YAML (PyYAML) and the rules are applied to the
parsed structure. A file that does not parse, holds more than one
document, repeats a mapping key, or has no `on:` block or no jobs is a
violation.

Scope: .github/workflows/*.yml only. workflow-templates/ are caller-side
files: their jobs call reusables (no timeout is permitted on such jobs)
and their hardening is the adopting repo's caller policy, already
recorded in the templates' law headers.

Exit 0 = no violations. Exit 1 = violations (table on stdout), or no
workflow to scan.
"""
import re
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any, cast

import yaml

MAX_TIMEOUT = 120
SCAN_GLOBS = [".github/workflows/*.yml", ".github/workflows/*.yaml"]
FORK_GUARD = "github.event.pull_request.head.repo.full_name == github.repository"
# A job that runs ONLY for fork PRs and fails closed (e.g. to give a required
# check a failing twin of its same-repo job). It must touch no secrets and
# check out nothing.
FORK_ONLY = "github.event.pull_request.head.repo.full_name != github.repository"

REPO_RE = re.compile(r"github\.event\.pull_request\.head\.repo\.full_name\s*(==|!=)\s*github\.repository")
EVENT_RE = re.compile(r"github\.event_name\s*(==|!=)\s*'([A-Za-z_]+)'")
INPUT_RE = re.compile(r"\$\{\{\s*inputs\.([A-Za-z0-9_-]+)\s*\}\}")
DECIMAL_RE = re.compile(r"[0-9]{1,9}")
SECRET_RE = re.compile(r"\bsecrets\b|\bgithub\s*(?:\.\s*token\b|\[|\))", re.I)
# Token *expansion* in a run script, or a token-named env key with a value: the two
# scoped shapes a fork-only job must not carry. Bare mentions of the words in
# prose (echo "GH_TOKEN is required") are not flagged.
TOKEN_ENV_KEY_RE = re.compile(r"gh_token|github_token", re.I)  # used with fullmatch: exact keys only
RUN_TOKEN_RE = re.compile(
    r"\$[{]?(?:GH_TOKEN|GITHUB_TOKEN)\b|\$\{\{\s*(?:secrets\.|github\.token)|\bgh\s+auth\s+token\b"
    r"|\bprintenv\b|\bdeclare\s+-x\b|\bcompgen\s+-e\b|\bexport\s+-p\b|\$\{!", re.I)
FETCH_RE = re.compile(r"checkout|\bgit\s+(?:clone|fetch|pull)\b|\bgh\s+(?:pr|repo|auth|api)\b", re.I)
MERGE_TAG = "tag:yaml.org,2002:merge"

# What a job-level `if:` means for one pull_request* event.
NEVER = "never runs"
GUARDED = "runs for same-repo PRs only"
FORK = "runs for fork PRs only"
OPEN = "may run for any PR"


class _WorkflowLoader(yaml.SafeLoader):
    """SafeLoader that records duplicate mapping keys and reads integers as plain decimals."""

    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        self.duplicate_keys: list[str] = []

    def construct_mapping(self, node: yaml.Node, deep: bool = False) -> dict[Any, Any]:
        if isinstance(node, yaml.MappingNode):
            seen: set[Any] = set()
            for key_node, _ in node.value:
                if not isinstance(key_node, yaml.ScalarNode) or key_node.tag == MERGE_TAG:
                    continue
                key = self.construct_object(key_node)
                if key in seen:
                    self.duplicate_keys.append(f"'{key}' (line {key_node.start_mark.line + 1})")
                seen.add(key)
        return super().construct_mapping(cast(yaml.MappingNode, node), deep=deep)


def _decimal_int(loader: yaml.SafeLoader, node: yaml.ScalarNode) -> int | str:
    """Read an integer the way GitHub does: decimal digits only, so `0170` is 170 and `0x78` is text."""
    text = loader.construct_scalar(node)
    return int(text) if DECIMAL_RE.fullmatch(text) else text


_WorkflowLoader.add_constructor("tag:yaml.org,2002:int", _decimal_int)


def load_documents(text: str) -> tuple[list[Any], list[str]]:
    """Parse every YAML document in `text`; also return the duplicate mapping keys found."""
    loader = _WorkflowLoader(text)
    try:
        documents: list[Any] = []
        while loader.check_data():
            documents.append(loader.get_data())
    finally:
        loader.dispose()
    return documents, loader.duplicate_keys


def trigger_events(workflow: dict[Any, Any]) -> dict[str, Any]:
    """Map each trigger event to its configuration; empty when `on:` is missing or malformed.

    PyYAML reads the bare key `on` as the YAML 1.1 boolean True and a quoted one as the string.
    """
    events: dict[str, Any] = {}
    for key in ("on", True):
        if key not in workflow:
            continue
        value = workflow[key]
        if isinstance(value, str):
            events[value] = None
        elif isinstance(value, list) and all(isinstance(item, str) for item in value):
            events.update(dict.fromkeys(value))
        elif isinstance(value, dict) and all(isinstance(name, str) for name in value):
            events.update(value)
        else:
            return {}
    return events


def declared_inputs(events: dict[str, Any]) -> dict[str, list[Any]]:
    """Map every workflow_call / workflow_dispatch input name to its declarations."""
    inputs: dict[str, list[Any]] = {}
    for event in ("workflow_call", "workflow_dispatch"):
        config = events.get(event)
        declared = config.get("inputs") if isinstance(config, dict) else None
        if isinstance(declared, dict):
            for name, spec in declared.items():
                inputs.setdefault(name, []).append(spec)
    return inputs


def as_minutes(value: Any) -> int | None:
    """Read a decimal minute count from a YAML integer or a quoted number; None for anything else."""
    if type(value) is int:
        return value
    if isinstance(value, str) and DECIMAL_RE.fullmatch(value):
        return int(value)
    return None


def check_timeout(job_id: Any, job: dict[Any, Any], inputs: dict[str, list[Any]]) -> list[str]:
    """Rule 2 for one step-running job."""
    if "timeout-minutes" not in job:
        return [f"job '{job_id}' has no timeout-minutes"]
    value = job["timeout-minutes"]
    minutes = as_minutes(value)
    if minutes is not None:
        if minutes > MAX_TIMEOUT:
            return [f"job '{job_id}' timeout-minutes {minutes} exceeds cap {MAX_TIMEOUT}"]
        return []
    match = INPUT_RE.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        return [f"job '{job_id}' timeout-minutes value '{value}' is neither "
                f"a number nor a workflow_call input"]
    name = match.group(1)
    if name not in inputs:
        return [f"job '{job_id}' timeout input '{name}' is not a declared workflow input"]
    violations: list[str] = []
    for spec in inputs[name]:
        default = spec.get("default") if isinstance(spec, dict) else None
        if default is None:
            continue
        minutes = as_minutes(default)
        if minutes is None:
            violations.append(f"job '{job_id}' timeout input '{name}' has a non-numeric default '{default}'")
        elif minutes > MAX_TIMEOUT:
            violations.append(f"job '{job_id}' timeout input '{name}' defaults to "
                              f"{minutes}, over cap {MAX_TIMEOUT}")
    return violations


def _split(expression: str, operator: str) -> list[str]:
    """Split on a top-level operator, ignoring any inside parentheses, brackets or string literals."""
    parts: list[str] = []
    depth, quoted, start, index = 0, False, 0, 0
    while index < len(expression):
        char = expression[index]
        if char == "'":
            quoted = not quoted
        elif not quoted:
            if char in "([":
                depth += 1
            elif char in ")]":
                depth -= 1
            elif depth == 0 and expression.startswith(operator, index):
                parts.append(expression[start:index])
                index += len(operator)
                start = index
                continue
        index += 1
    parts.append(expression[start:])
    return parts


def _term(term: str, event: str) -> str:
    """Classify one `&&` operand for a pull_request* event."""
    text = term.strip()
    match = REPO_RE.fullmatch(text)
    if match:
        return GUARDED if match.group(1) == "==" else FORK
    match = EVENT_RE.fullmatch(text)
    if match is None:
        return OPEN  # an unknown term may be true for a fork PR
    names_event = match.group(2).lower() == event.lower()
    return OPEN if names_event == (match.group(1) == "==") else NEVER


def _conjunction(expression: str, event: str) -> str:
    """Classify one `||` alternative: a false term or a contradiction kills it, a repo term scopes it."""
    verdicts = {_term(part, event) for part in _split(expression, "&&")}
    if NEVER in verdicts or {GUARDED, FORK} <= verdicts:
        return NEVER
    return next(verdict for verdict in (GUARDED, FORK, OPEN) if verdict in verdicts)


def classify(condition: str, event: str) -> str:
    """Classify a job-level `if:` for one pull_request* event of its workflow."""
    expression = condition.strip()
    if expression.startswith("${{") and expression.endswith("}}"):
        expression = expression[3:-2]
    if "${{" in expression or "}}" in expression:
        return OPEN  # text mixed with ${{ }} is a non-empty string, which GitHub treats as true
    verdicts = {_conjunction(part, event) for part in _split(expression, "||")}
    return next(verdict for verdict in (OPEN, FORK, GUARDED, NEVER) if verdict in verdicts)


def _strings(value: Any, seen: set[int]) -> Iterator[str]:
    """Yield every string key and value nested in `value`."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, (dict, list)) and id(value) not in seen:
        seen.add(id(value))
        items = value if isinstance(value, list) else [*value.keys(), *value.values()]
        for item in items:
            yield from _strings(item, seen)


def is_inert(job: dict[Any, Any], workflow_env: dict[Any, Any] | None = None) -> bool:
    """True when a fork-only job runs no action, reads no secret or token and fetches no code.

    Token checks are scoped: a token-named env key with a value (job or
    workflow level - the workflow block reaches fork-only jobs without
    appearing in the job dict), or a token expansion/command in a `run:`
    script. Bare mentions of the words in prose stay inert.
    """
    steps = job.get("steps")
    if "uses" in job or not isinstance(steps, list):
        return False
    if any(not isinstance(step, dict) or "uses" in step for step in steps):
        return False
    env_maps = [job.get("env"), workflow_env or {}]
    env_maps += [step.get("env") for step in steps if isinstance(step, dict)]
    for env_map in env_maps:
        if isinstance(env_map, dict) and any(
            TOKEN_ENV_KEY_RE.fullmatch(str(key)) and str(value).strip()
            for key, value in env_map.items()
        ):
            return False
    run_text = "\n".join(
        str(step["run"]) for step in steps if isinstance(step, dict) and isinstance(step.get("run"), str)
    )
    if RUN_TOKEN_RE.search(run_text):
        return False
    text = "\n".join(_strings(job, set())) + "\n" + "\n".join(_strings(workflow_env or {}, set()))
    return not SECRET_RE.search(text) and not FETCH_RE.search(text)


def check_fork_guard(job_id: Any, job: dict[Any, Any], pr_events: list[str],
                     workflow_env: dict[Any, Any] | None = None) -> list[str]:
    """Rule 3 for one job of a pull_request*-triggered workflow."""
    condition = job.get("if")
    verdicts = {classify(condition, event) for event in pr_events} if isinstance(condition, str) else {OPEN}
    if OPEN in verdicts:
        return [f"job '{job_id}' in a pull_request-triggered workflow "
                f"carries no same-repo fork guard in its if: "
                f"('{FORK_GUARD}')"]
    if FORK in verdicts and not is_inert(job, workflow_env):
        return [f"job '{job_id}' runs for fork PRs but uses an action, a secret, a token or a checkout; "
                f"it needs the same-repo fork guard ('{FORK_GUARD}')"]
    return []


# A GitHub context written with one brace is a literal string, not an expression
# (found live: six `${ job.workflow_sha }` checkouts in the detection workflows,
# silently checking out a repository/ref of that literal name). Shell's own
# ${VAR} is unaffected: shell names contain no dot or space.
SINGLE_BRACE_EXPR = re.compile(
    r"\$\{\s*(?:job|steps|inputs|github|secrets|vars|matrix|needs|strategy|runner|env)\."
)


def check_file(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    try:
        documents, duplicates = load_documents(text)
    except (yaml.YAMLError, ValueError) as exc:
        return [f"does not parse as YAML: {' '.join(str(exc).split())}"]
    if len(documents) != 1 or not isinstance(documents[0], dict):
        return ["is not a single YAML mapping document"]
    workflow = documents[0]
    violations = [f"duplicate key {key}" for key in duplicates]
    for lineno, line in enumerate(text.splitlines(), 1):
        if SINGLE_BRACE_EXPR.search(line):
            violations.append(
                f"line {lineno}: single-brace GitHub context is a literal string, not an expression"
            )

    permissions = workflow.get("permissions")
    if permissions == "write-all":
        violations.append("top-level permissions: write-all")
    elif not isinstance(permissions, dict):
        violations.append("no top-level permissions: block")

    events = trigger_events(workflow)
    if not events:
        violations.append("no usable top-level on: trigger block")
    pr_events = sorted(event for event in events if event.startswith("pull_request"))
    inputs = declared_inputs(events)

    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        return [*violations, "no jobs found under the top-level jobs: key"]
    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            violations.append(f"job '{job_id}' is not a mapping")
            continue
        # F-5: a job-level permissions: write-all overrides the top-level
        # block just as surely; forbid the scalar at any level.
        if job.get("permissions") == "write-all":
            violations.append(f"job-level permissions: write-all (job '{job_id}')")
        # A reusable-workflow caller job has a job-level uses: and no steps:;
        # GitHub forbids timeout-minutes on it.
        is_caller = "uses" in job and "steps" not in job
        if not is_caller:
            violations += check_timeout(job_id, job, inputs)
        # F-2: the guard must be a job-level if:. A caller job is exempt
        # only while it passes no secrets.
        if pr_events and (not is_caller or "secrets" in job):
            violations += check_fork_guard(job_id, job, pr_events, workflow.get("env"))
    return violations


def main(root: Path) -> int:
    files = sorted({p for pattern in SCAN_GLOBS for p in root.glob(pattern) if p.is_file()})
    if not files:
        print(f"Workflow hardening check FAILED: no workflow files found under "
              f"{root / '.github' / 'workflows'}.")
        return 1
    all_violations: list[str] = []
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
