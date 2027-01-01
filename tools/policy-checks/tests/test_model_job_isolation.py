#!/usr/bin/env python3
"""The model and publish jobs of the split workflows stay apart.

In each workflow below one read-only job runs the model and another job, which
runs no model, holds the write token. These tests pin that boundary and the
handover between the two.

Run: python3 -m unittest discover -s tools/policy-checks/tests -v
"""
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

WORKFLOWS = Path(__file__).resolve().parents[3] / ".github" / "workflows"
# workflow -> (model job, publish job)
SPLIT = {
    "adr-drafter": ("draft", "draft-adr"),
    "coverage-delta-review": ("draft", "review"),
    "flaky-test-quarantine": ("draft", "quarantine"),
    "muse-docs-changelog": ("draft", "docs-changelog"),
    "muse-triage": ("draft", "triage"),
    "policy-as-code-check": ("evaluate", "policy"),
    "postmortem-drafter": ("draft", "draft-postmortem"),
    "release-notes-composer": ("draft", "compose"),
    "test-gap-hunter": ("draft", "hunt"),
}


def load(name):
    return yaml.safe_load((WORKFLOWS / f"{name}.yml").read_text(encoding="utf-8"))["jobs"]


def uses(job, action):
    return [s for s in job["steps"] if s.get("uses", "").startswith(f"actions/{action}@")]


def runs_model(step):
    return "muse exec" in step.get("run", "")


def split_jobs():
    """(workflow, all jobs, model job name, model job, publish job) of each split workflow."""
    for name, (model, publish) in SPLIT.items():
        jobs = load(name)
        yield name, jobs, model, jobs[model], jobs[publish]


class SplitJobTests(unittest.TestCase):
    def test_model_job_cannot_write(self):
        for name, _, _, model, _ in split_jobs():
            with self.subTest(workflow=name):
                self.assertTrue(any(map(runs_model, model["steps"])))
                self.assertEqual(set(model["permissions"].values()), {"read"})
                for step in uses(model, "checkout"):
                    self.assertIs(step["with"]["persist-credentials"], False)

    def test_model_step_sees_no_github_token(self):
        for name, _, _, model, _ in split_jobs():
            with self.subTest(workflow=name):
                self.assertNotIn("GH_TOKEN", model.get("env", {}))
                for step in filter(runs_model, model["steps"]):
                    self.assertNotIn("GH_TOKEN", step.get("env", {}))

    def test_no_job_with_a_write_token_runs_the_model(self):
        for name, jobs, _, _, _ in split_jobs():
            with self.subTest(workflow=name):
                for job in jobs.values():
                    if "write" in job["permissions"].values():
                        self.assertFalse(any(map(runs_model, job["steps"])))

    def test_handover_is_pinned_to_the_uploaded_artifact(self):
        """By id from the model job's outputs, never by a name the model could upload again."""
        for name, _, model_name, model, publish in split_jobs():
            with self.subTest(workflow=name):
                uploads = {f"{s['id']}_id": s for s in uses(model, "upload-artifact")}
                downloads = uses(publish, "download-artifact")
                self.assertEqual(len(downloads), len(uploads))
                wanted = set()
                for step in downloads:
                    self.assertNotIn("name", step["with"])
                    ref = re.fullmatch(r"\$\{\{ needs\.([\w-]+)\.outputs\.(\w+) \}\}", step["with"]["artifact-ids"])
                    self.assertEqual(ref[1], model_name)
                    wanted.add(ref[2])
                    self.assertEqual(model["outputs"][ref[2]],
                                     f"${{{{ steps.{uploads[ref[2]]['id']}.outputs.artifact-id }}}}")
                self.assertEqual(wanted, set(uploads))

    def test_trusted_record_is_uploaded_before_the_model_runs(self):
        for name, _, _, model, _ in split_jobs():
            with self.subTest(workflow=name):
                ids = [s.get("id") for s in model["steps"]]
                if "record" in ids:
                    first_model = next(i for i, s in enumerate(model["steps"]) if runs_model(s))
                    self.assertLess(ids.index("record"), first_model)

    def test_an_empty_id_is_refused_where_the_model_job_may_have_failed(self):
        """download-artifact fetches every artifact when it gets no id."""
        for name, _, _, _, publish in split_jobs():
            with self.subTest(workflow=name):
                if "cancelled()" not in str(publish.get("if", "")):
                    continue  # needs: alone requires a successful model job
                gates = " ".join(str(s.get("if", "")) for s in publish["steps"])
                for step in uses(publish, "download-artifact"):
                    ref = step["with"]["artifact-ids"].strip("${} ")
                    self.assertTrue(f"{ref} == ''" in gates or f"{ref} != ''" in str(step.get("if", ""))
                                    or ".result != 'success'" in gates, ref)


class OpenPullRequestTests(unittest.TestCase):
    """The step that opens the follow-up PR, against a stub `gh`."""

    STUB = """#!/bin/bash
echo "$2" >> "$STATE/calls"
if [ "$2" = list ]; then
  n="$(grep -c '^list$' "$STATE/calls")"
  sed -n "${n}p" "$STATE/answers"
else
  exit "$(cat "$STATE/create")"
fi
"""

    def open_pr(self, name, answers, create):
        publish = load(name)[SPLIT[name][1]]
        (script,) = [s["run"] for s in publish["steps"] if "own_pr()" in s.get("run", "")]
        # From the helper to the end of the outer `if`, whose opening line is left out.
        block = script[script.index("own_pr() {"):].rstrip()
        self.assertTrue(block.endswith("fi"))
        block = block[:-2]
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            (state / "gh").write_text(self.STUB)
            (state / "gh").chmod(0o755)
            (state / "answers").write_text("\n".join(answers) + "\n")
            (state / "create").write_text(str(create))
            (state / "calls").write_text("")
            run = subprocess.run(["bash", "-c", "set -euo pipefail\nbranch=b short=s PR_NUMBER=1\n" + block],
                                 env={**os.environ, "PATH": f"{tmp}:{os.environ['PATH']}", "STATE": tmp},
                                 capture_output=True, text=True, check=False)
            return run, (state / "calls").read_text().split()

    def test_outcomes(self):
        cases = {  # (list answers, create exit code) -> (exit code, gh calls)
            "opens one": ([""], 0, 0, ["list", "create"]),
            "already open": (["7"], 0, 0, ["list"]),
            "lost a race": (["", "7"], 1, 0, ["list", "create", "list"]),
            "create failed": (["", ""], 1, 1, ["list", "create", "list"]),
        }
        for name in ("coverage-delta-review", "flaky-test-quarantine", "test-gap-hunter"):
            for case, (answers, create, code, calls) in cases.items():
                with self.subTest(workflow=name, case=case):
                    run, seen = self.open_pr(name, answers, create)
                    self.assertEqual((run.returncode, seen), (code, calls), run.stderr)


if __name__ == "__main__":
    unittest.main()
