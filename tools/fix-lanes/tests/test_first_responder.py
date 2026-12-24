"""Tests for tools/fix-lanes/first_responder.py (stdlib unittest only)."""

import importlib.util
import json
import subprocess
import unittest
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "first_responder_under_test", Path(__file__).resolve().parent.parent / "first_responder.py")
F = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(F)


def raw(klass="flake", action="rerun"):
    return json.dumps({"class": klass, "diagnosis": "d", "evidence_lines": ["e"], "action": action})


class FakeGh:
    def __init__(self, failing=()):
        self.failing = failing
        self.calls = []

    def __call__(self, argv):
        self.calls.append(argv[1:3])
        rc = 1 if argv[1:3] in self.failing else 0
        return subprocess.CompletedProcess(argv, rc, "", "boom" if rc else "")


class ValidateTests(unittest.TestCase):
    def test_first_attempt_flake_reruns(self):
        self.assertEqual(F.validate(raw(), 1)["action"], "rerun")

    def test_a_rerun_run_is_never_rerun_again(self):
        self.assertEqual(F.validate(raw(), 2)["action"], "report")

    def test_only_flakes_rerun(self):
        self.assertEqual(F.validate(raw("real"), 1)["action"], "report")


class DisposeTests(unittest.TestCase):
    def dispose(self, verdict, gh, pr_number=0):
        return F.dispose(verdict, repo="o/r", run_id="9", run_attempt=1, pr_number=pr_number, run=gh)

    def test_session_lane_creates_the_label_before_the_issue(self):
        gh = FakeGh()
        _, failures = self.dispose(F.validate(raw("real", "session-lane"), 1), gh)
        self.assertEqual(gh.calls, [["label", "create"], ["issue", "create"]])
        self.assertEqual(failures, [])

    def test_a_lost_handoff_is_reported_as_a_failure(self):
        gh = FakeGh(failing=[["issue", "create"]])
        outcome, failures = self.dispose(F.validate(raw("real", "session-lane"), 1), gh)
        self.assertEqual(len(failures), 1)
        self.assertNotIn("diagnosis_comment", outcome)

    def test_a_failed_pr_comment_is_reported(self):
        gh = FakeGh(failing=[["pr", "comment"]])
        _, failures = self.dispose(F.validate(raw("real", "report"), 1), gh, pr_number=3)
        self.assertEqual(len(failures), 1)


if __name__ == "__main__":
    unittest.main()
