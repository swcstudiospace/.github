#!/usr/bin/env python3
"""Fixture tests for the workflow hardening guard (SPE-47679, F-15).

Run: python3 -m unittest discover -s tools/policy-checks/tests -v
"""
import json
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent / "check_workflow_hardening.py"

GOOD = """name: ok
on:
  pull_request:
permissions:
  contents: read
jobs:
  a:
    if: github.event.pull_request.head.repo.full_name == github.repository
    runs-on: ubuntu-24.04
    timeout-minutes: 30
    steps:
      - run: echo hi
"""

WRITE_ALL_JOB = """name: bad
on:
  pull_request:
permissions:
  contents: read
jobs:
  a:
    if: github.event.pull_request.head.repo.full_name == github.repository
    permissions: write-all
    runs-on: ubuntu-24.04
    timeout-minutes: 30
    steps:
      - run: echo hi
"""

COMMENT_ONLY_GUARD = """name: bad
on: [pull_request]
permissions:
  contents: read
jobs:
  a:
    # head.repo.full_name == github.repository (comment only, not a guard)
    runs-on: ubuntu-24.04
    timeout-minutes: 30
    steps:
      - run: echo hi
"""

FORK_ONLY_OK = """name: ok
on:
  pull_request:
permissions:
  contents: read
jobs:
  a:
    if: github.event.pull_request.head.repo.full_name != github.repository
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - run: exit 1
"""

FORK_ONLY_CHECKOUT = """name: bad
on:
  pull_request:
permissions:
  contents: read
jobs:
  a:
    if: github.event.pull_request.head.repo.full_name != github.repository
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
"""

FORK_ONLY_TOKEN_RUN = """name: bad
on:
  pull_request:
permissions:
  contents: read
jobs:
  a:
    if: github.event.pull_request.head.repo.full_name != github.repository
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    env:
      GH_TOKEN: ${{ github.token }}
    steps:
      - run: echo $GH_TOKEN
"""

FORK_ONLY_WORKFLOW_ENV_TOKEN = """name: bad
on:
  pull_request:
permissions:
  contents: read
env:
  GH_TOKEN: ${{ github.token }}
jobs:
  a:
    if: github.event.pull_request.head.repo.full_name != github.repository
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - run: echo hello
"""

FORK_ONLY_STEP_ENV_TOKEN = """name: bad
on:
  pull_request:
permissions:
  contents: read
jobs:
  a:
    if: github.event.pull_request.head.repo.full_name != github.repository
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - run: echo found
        env:
          GH_TOKEN: literal-value
"""

FORK_ONLY_ENV_DUMP = """name: bad
on:
  pull_request:
permissions:
  contents: read
jobs:
  a:
    if: github.event.pull_request.head.repo.full_name != github.repository
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - run: printenv
        env:
          SESSION: ${{ github.token }}
"""

FORK_ONLY_TOKEN_SUBSTRING_KEY = """name: ok
on:
  pull_request:
permissions:
  contents: read
jobs:
  a:
    if: github.event.pull_request.head.repo.full_name != github.repository
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    env:
      MY_GITHUB_TOKEN_BACKUP_URL: https://example.invalid/backup
    steps:
      - run: echo hello
"""

FORK_ONLY_GH_AUTH = """name: bad
on:
  pull_request:
permissions:
  contents: read
jobs:
  a:
    if: github.event.pull_request.head.repo.full_name != github.repository
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - run: gh auth token
"""

OVER_CAP_SECOND = """name: bad
on:
  workflow_dispatch:
permissions:
  contents: read
jobs:
  a:
    runs-on: ubuntu-24.04
    timeout-minutes: 30
    timeout-minutes: 999
    steps:
      - run: echo hi
"""


def run_guard(workflows):
    with tempfile.TemporaryDirectory() as td:
        wf = Path(td) / ".github" / "workflows"
        wf.mkdir(parents=True)
        for name, body in workflows.items():
            (wf / name).write_text(body)
        return subprocess.run(
            [sys.executable, str(SCRIPT), td], capture_output=True, text=True, check=False
        )


class HardeningGuardTests(unittest.TestCase):
    def test_good_workflow_passes(self):
        p = run_guard({"ok.yml": GOOD})
        self.assertEqual(p.returncode, 0, p.stdout)

    def test_job_level_write_all_fails(self):
        p = run_guard({"bad.yml": WRITE_ALL_JOB})
        self.assertEqual(p.returncode, 1)
        self.assertIn("write-all", p.stdout)

    def test_comment_only_guard_and_flow_form_fail(self):
        p = run_guard({"bad.yml": COMMENT_ONLY_GUARD})
        self.assertEqual(p.returncode, 1)
        self.assertIn("fork guard", p.stdout)

    def test_fork_only_fail_closed_job_passes(self):
        p = run_guard({"ok.yml": FORK_ONLY_OK})
        self.assertEqual(p.returncode, 0, p.stdout)

    def test_fork_only_job_with_checkout_fails(self):
        p = run_guard({"bad.yml": FORK_ONLY_CHECKOUT})
        self.assertEqual(p.returncode, 1)
        self.assertIn("fork guard", p.stdout)

    def test_fork_only_token_bearing_jobs_fail(self):
        for name, body in (("run", FORK_ONLY_TOKEN_RUN),
                           ("workflow env", FORK_ONLY_WORKFLOW_ENV_TOKEN),
                           ("step env", FORK_ONLY_STEP_ENV_TOKEN),
                           ("env dump", FORK_ONLY_ENV_DUMP),
                           ("gh auth", FORK_ONLY_GH_AUTH)):
            with self.subTest(name=name):
                p = run_guard({"bad.yml": body})
                self.assertEqual(p.returncode, 1, p.stdout)
                self.assertIn("fork PRs but uses", p.stdout)

    def test_fork_only_token_substring_key_name_stays_inert(self):
        p = run_guard({"ok.yml": FORK_ONLY_TOKEN_SUBSTRING_KEY})
        self.assertEqual(p.returncode, 0, p.stdout)

    def test_second_over_cap_timeout_fails(self):
        p = run_guard({"bad.yml": OVER_CAP_SECOND})
        self.assertEqual(p.returncode, 1)
        self.assertIn("999", p.stdout)

    def test_single_brace_expression_fails_and_double_brace_passes(self):
        head = (
            "name: t\non:\n  workflow_dispatch:\npermissions:\n  contents: read\n"
            "jobs:\n  a:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    steps:\n"
            "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
            "        with:\n"
        )
        bad = run_guard({"bad.yml": head + "          ref: ${ job.workflow_sha }\n"})
        self.assertEqual(bad.returncode, 1)
        self.assertIn("single-brace", bad.stdout)
        good = run_guard({"ok.yml": head + "          ref: ${{ job.workflow_sha }}\n"
                          "      - run: echo ${HOME} ${{ github.sha }}\n"})
        self.assertEqual(good.returncode, 0, good.stdout)


PERMS = "permissions:\n  contents: read\n"
TOP = "name: t\n" + PERMS
DISPATCH = "on:\n  workflow_dispatch:\n"
PULL_REQUEST = "on:\n  pull_request:\n"
RUN_STEPS = "    runs-on: ubuntu-24.04\n    steps:\n      - run: echo hi\n"
OK_JOB = "jobs:\n  a:\n    timeout-minutes: 5\n" + RUN_STEPS
SAME_REPO = "github.event.pull_request.head.repo.full_name == github.repository"
FORK_REPO = "github.event.pull_request.head.repo.full_name != github.repository"
CHECKOUT_SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1"


def job_with_if(condition):
    return f"jobs:\n  a:\n    if: {condition}\n    timeout-minutes: 5\n{RUN_STEPS}"


def job_with_timeout(value):
    return f"jobs:\n  a:\n    timeout-minutes: {value}\n{RUN_STEPS}"


def call_with_minutes_default(default):
    return (
        "on:\n  workflow_call:\n    inputs:\n      minutes:\n"
        f"        type: number\n        default: {default}\n"
    )


class JobDiscoveryTests(unittest.TestCase):
    def test_job_with_a_named_uses_step_is_not_treated_as_a_caller(self):
        body = (
            "name: t\non: pull_request_target\npermissions: {}\njobs:\n  build:\n"
            "    runs-on: ubuntu-latest\n    steps:\n      - name: Checkout\n"
            f"        uses: actions/checkout@{CHECKOUT_SHA}\n"
            '      - run: ./deploy.sh "${{ secrets.DEPLOY_KEY }}"\n'
        )
        p = run_guard({"bad.yml": body})
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("job 'build' has no timeout-minutes", p.stdout)
        self.assertIn("fork guard", p.stdout)

    def test_jobs_are_found_in_every_yaml_style(self):
        shapes = {
            "comment after jobs key": "jobs: # ci\n  build:\n" + RUN_STEPS,
            "four-space indent": (
                "jobs:\n    build:\n        runs-on: ubuntu-24.04\n"
                "        steps:\n            - run: echo hi\n"
            ),
            "quoted job id": 'jobs:\n  "build":\n' + RUN_STEPS,
            "flow-style job": "jobs:\n  build: {runs-on: ubuntu-24.04, steps: [{run: echo hi}]}\n",
            "comment after job id": OK_JOB + "  build: # prod\n" + RUN_STEPS,
        }
        for name, jobs in shapes.items():
            with self.subTest(shape=name):
                p = run_guard({"bad.yml": TOP + DISPATCH + jobs})
                self.assertEqual(p.returncode, 1, p.stdout)
                self.assertIn("job 'build' has no timeout-minutes", p.stdout)

    def test_workflow_without_jobs_fails(self):
        p = run_guard({"bad.yml": TOP + DISPATCH + "jobs: {}\n"})
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("no jobs", p.stdout)

    def test_unparseable_workflow_fails(self):
        p = run_guard({"bad.yml": TOP + DISPATCH + "jobs: [unclosed\n"})
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("does not parse", p.stdout)

    def test_tree_without_workflows_fails(self):
        p = run_guard({})
        self.assertEqual(p.returncode, 1, p.stdout)


class TimeoutTests(unittest.TestCase):
    def test_only_a_job_level_timeout_satisfies_the_rule(self):
        shapes = {
            "commented out": "jobs:\n  a:\n    # timeout-minutes: 10\n" + RUN_STEPS,
            "step level": "jobs:\n  a:\n" + RUN_STEPS + "        timeout-minutes: 5\n",
        }
        for name, jobs in shapes.items():
            with self.subTest(shape=name):
                p = run_guard({"bad.yml": TOP + DISPATCH + jobs})
                self.assertEqual(p.returncode, 1, p.stdout)
                self.assertIn("job 'a' has no timeout-minutes", p.stdout)

    def test_timeout_expression_with_a_fallback_value_fails(self):
        body = TOP + "on:\n  workflow_call:\n" + job_with_timeout("${{ inputs.nope || 100000 }}")
        p = run_guard({"bad.yml": body})
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("neither a number", p.stdout)

    def test_undeclared_timeout_input_fails(self):
        body = TOP + "on:\n  workflow_call:\n" + job_with_timeout("${{ inputs.nope }}")
        p = run_guard({"bad.yml": body})
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("not a declared", p.stdout)

    def test_over_cap_input_default_with_a_trailing_comment_fails(self):
        on = call_with_minutes_default("9999 # generous")
        p = run_guard({"bad.yml": TOP + on + job_with_timeout("${{ inputs.minutes }}")})
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("9999", p.stdout)

    def test_declared_timeout_input_within_the_cap_passes(self):
        on = call_with_minutes_default("20")
        p = run_guard({"ok.yml": TOP + on + job_with_timeout("${{ inputs.minutes }}")})
        self.assertEqual(p.returncode, 0, p.stdout)

    def test_zero_prefixed_timeout_is_read_as_decimal(self):
        p = run_guard({"bad.yml": TOP + DISPATCH + job_with_timeout("0170")})
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("170", p.stdout)

    def test_over_cap_timeout_hidden_by_a_later_duplicate_fails(self):
        jobs = "jobs:\n  a:\n    timeout-minutes: 999\n    timeout-minutes: 30\n" + RUN_STEPS
        p = run_guard({"bad.yml": TOP + DISPATCH + jobs})
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("duplicate key", p.stdout)


class PermissionsTests(unittest.TestCase):
    def test_job_level_write_all_fails_in_every_spelling(self):
        spellings = (
            "permissions: write-all # release",
            "permissions: 'write-all'",
            '"permissions": write-all',
        )
        for spelling in spellings:
            with self.subTest(spelling=spelling):
                jobs = f"jobs:\n  a:\n    {spelling}\n    timeout-minutes: 5\n{RUN_STEPS}"
                p = run_guard({"bad.yml": TOP + DISPATCH + jobs})
                self.assertEqual(p.returncode, 1, p.stdout)
                self.assertIn("write-all", p.stdout)


class TriggerTests(unittest.TestCase):
    def test_pull_request_trigger_is_found_in_every_yaml_style(self):
        shapes = {
            "comment inside the on block": TOP + "on:\n  push:\n# PRs too\n  pull_request_target:\n",
            "space before the colon": TOP + "on : pull_request_target\n",
            "escaped event name": TOP + 'on: ["pull\\x5frequest_target"]\n',
            "aliased event name": "name: &ev pull_request\n" + PERMS + "on: *ev\n",
        }
        for name, head in shapes.items():
            with self.subTest(shape=name):
                p = run_guard({"bad.yml": head + OK_JOB})
                self.assertEqual(p.returncode, 1, p.stdout)
                self.assertIn("fork guard", p.stdout)

    def test_workflow_without_a_trigger_block_fails(self):
        p = run_guard({"bad.yml": TOP + OK_JOB})
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("on: trigger", p.stdout)


class ForkGuardTests(unittest.TestCase):
    def test_condition_that_does_not_enforce_the_guard_fails(self):
        conditions = (
            f"always() # {SAME_REPO}",
            f"{SAME_REPO} || true",
            "${{ !(" + SAME_REPO + ") }}",
        )
        for condition in conditions:
            with self.subTest(condition=condition):
                p = run_guard({"bad.yml": TOP + PULL_REQUEST + job_with_if(condition)})
                self.assertEqual(p.returncode, 1, p.stdout)
                self.assertIn("fork guard", p.stdout)

    def test_step_level_guard_does_not_guard_the_job(self):
        body = TOP + PULL_REQUEST + OK_JOB + f"        if: {SAME_REPO}\n"
        p = run_guard({"bad.yml": body})
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("fork guard", p.stdout)

    def test_event_exclusion_must_cover_every_pull_request_trigger(self):
        on = "on:\n  pull_request:\n  pull_request_target:\n"
        body = TOP + on + job_with_if(f"github.event_name != 'pull_request' || {SAME_REPO}")
        p = run_guard({"bad.yml": body})
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("fork guard", p.stdout)

    def test_guard_joined_to_a_non_pull_request_event_passes(self):
        on = "on:\n  pull_request:\n  push:\n  workflow_dispatch:\n"
        conditions = (
            f"github.event_name != 'pull_request' || {SAME_REPO}",
            f"github.event_name == 'workflow_dispatch' || {SAME_REPO}",
            "${{ " + SAME_REPO + " && always() }}",
        )
        for condition in conditions:
            with self.subTest(condition=condition):
                p = run_guard({"ok.yml": TOP + on + job_with_if(condition)})
                self.assertEqual(p.returncode, 0, p.stdout)

    def test_fork_only_job_reaching_a_secret_token_or_code_fails(self):
        steps = (
            "run: echo \"${{ secrets['DEPLOY_KEY'] }}\"",
            "run: echo '${{ toJSON(secrets) }}'",
            'run: echo "${{ github.token }}"',
            f"uses: Actions/Checkout@{CHECKOUT_SHA}",
            "run: git clone https://example.com/fork.git",
        )
        for step in steps:
            with self.subTest(step=step):
                body = (
                    TOP + "on: pull_request_target\n"
                    + f"jobs:\n  a:\n    if: {FORK_REPO}\n    runs-on: ubuntu-24.04\n"
                    + f"    timeout-minutes: 5\n    steps:\n      - {step}\n"
                )
                p = run_guard({"bad.yml": body})
                self.assertEqual(p.returncode, 1, p.stdout)
                self.assertIn("fork guard", p.stdout)

    def test_caller_job_passing_secrets_needs_the_fork_guard(self):
        body = (
            TOP + "on: pull_request_target\n"
            + "jobs:\n  deploy:\n    uses: ./.github/workflows/deploy.yml\n    secrets: inherit\n"
        )
        p = run_guard({"bad.yml": body})
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("fork guard", p.stdout)

    def test_caller_job_without_secrets_needs_no_guard_or_timeout(self):
        body = TOP + PULL_REQUEST + "jobs:\n  call:\n    uses: ./.github/workflows/ci.yml\n"
        p = run_guard({"ok.yml": body})
        self.assertEqual(p.returncode, 0, p.stdout)


GATE = HERE.parent / "actionlint_gate.sh"
JOB_TYPE = (
    "{check_run_id: number; container: {id: string; network: string}; "
    "services: {string => {id: string; network: string; ports: {string => string}}}; status: string}"
)
KNOWN_NOISE = f'property "workflow_sha" is not defined in object type {JOB_TYPE}'


def finding(message, kind="expression", filepath=".github/workflows/a.yml"):
    return {"message": message, "filepath": filepath, "line": 1, "column": 1, "kind": kind}


@unittest.skipUnless(shutil.which("bash") and shutil.which("jq"), "the actionlint gate needs bash and jq")
class ActionlintGateTests(unittest.TestCase):
    """The gate is driven with a stub linter that prints a prepared JSON report."""

    def run_gate(self, output, exit_code, files=(".github/workflows/a.yml",)):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            root.mkdir()
            for rel in files:
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("name: t\n")
            args_file = Path(td) / "args.txt"
            out_file = Path(td) / "out.json"
            out_file.write_text(output)
            stub = Path(td) / "actionlint"
            stub.write_text(
                "#!/usr/bin/env bash\n"
                f"printf '%s\\n' \"$@\" > {shlex.quote(str(args_file))}\n"
                f"cat {shlex.quote(str(out_file))}\n"
                f"exit {exit_code}\n"
            )
            stub.chmod(0o755)
            p = subprocess.run(["bash", str(GATE), str(stub), str(root)], capture_output=True, text=True, check=False)
            args = args_file.read_text() if args_file.exists() else ""
        return p, args

    def test_known_job_context_false_positive_is_filtered(self):
        p, _ = self.run_gate(json.dumps([finding(KNOWN_NOISE)]), 1)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("1 known", p.stdout)

    def test_finding_in_a_file_named_like_the_false_positive_still_fails(self):
        path = f".github/workflows/{KNOWN_NOISE}.yml"
        p, _ = self.run_gate(json.dumps([finding('unexpected key "foo"', "syntax-check", path)]), 1)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("unexpected key", p.stdout)

    def test_undefined_property_of_another_context_still_fails(self):
        message = 'property "workflow_ref" is not defined in object type {name: string}'
        p, _ = self.run_gate(json.dumps([finding(message)]), 1)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)

    def test_linter_that_dies_or_reports_nothing_on_exit_1_fails(self):
        for output, exit_code in (("", 3), ("[]", 1)):
            with self.subTest(exit_code=exit_code):
                p, _ = self.run_gate(output, exit_code)
                self.assertEqual(p.returncode, 1, p.stdout + p.stderr)

    def test_workflow_templates_are_linted(self):
        p, args = self.run_gate("[]", 0, files=(".github/workflows/a.yml", "workflow-templates/t.yml"))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("workflow-templates/t.yml", args)

    def test_tree_without_workflow_files_fails(self):
        p, _ = self.run_gate("[]", 0, files=())
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
