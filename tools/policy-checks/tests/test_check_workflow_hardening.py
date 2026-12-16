#!/usr/bin/env python3
"""Fixture tests for the workflow hardening guard (SPE-47679, F-15).

Run: python3 -m unittest discover -s tools/policy-checks/tests -v
"""
import subprocess, sys, tempfile, unittest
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
        p = subprocess.run([sys.executable, str(SCRIPT), td],
                           capture_output=True, text=True)
        return p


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

    def test_second_over_cap_timeout_fails(self):
        p = run_guard({"bad.yml": OVER_CAP_SECOND})
        self.assertEqual(p.returncode, 1)
        self.assertIn("999", p.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
