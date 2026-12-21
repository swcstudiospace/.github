"""Tests for tools/detection-pipeline/gh_issue.py (stdlib unittest only)."""

import importlib.util
import json
import unittest
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "gh_issue_under_test", Path(__file__).resolve().parent.parent / "gh_issue.py")
G = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(G)

MARKER = "<!-- deadman:inbox -->"


class FakeGh:
    """Records every `gh` call; serves `issue list` from `self.issues`."""

    def __init__(self, issues=()):
        self.issues = list(issues)
        self.calls = []

    def __call__(self, argv):
        self.calls.append(argv)
        if argv[:2] == ["issue", "list"]:
            return json.dumps(self.issues)
        if argv[:2] == ["issue", "create"]:
            return "https://github.com/o/r/issues/41\n"
        return ""

    def verbs(self):
        return [" ".join(call[:2]) for call in self.calls]


class UpsertTests(unittest.TestCase):
    def test_creates_when_no_open_issue_carries_the_marker(self):
        gh = FakeGh([{"number": 7, "body": "<!-- deadman:disk --> other subject"}])
        number = G.upsert("o/r", MARKER, "Inbox stale", f"{MARKER}\nstale", "deadman", run=gh)
        self.assertEqual(number, 41)
        self.assertEqual(gh.verbs(), ["label create", "issue list", "issue create"])

    def test_edits_the_open_issue_instead_of_filing_a_second(self):
        gh = FakeGh([{"number": 9, "body": f"{MARKER} newer"}, {"number": 4, "body": f"{MARKER} older"}])
        number = G.upsert("o/r", MARKER, "Inbox stale", f"{MARKER}\nstill stale", "deadman", run=gh)
        self.assertEqual(number, 4)
        self.assertEqual(gh.verbs(), ["label create", "issue list", "issue edit"])
        self.assertEqual(gh.calls[-1][:3], ["issue", "edit", "4"])

    def test_refuses_a_body_the_next_run_could_not_find(self):
        gh = FakeGh()
        with self.assertRaises(ValueError):
            G.upsert("o/r", MARKER, "Inbox stale", "no marker here", "deadman", run=gh)
        self.assertEqual(gh.calls, [])

    def test_find_open_ignores_an_issue_with_no_body(self):
        self.assertIsNone(G.find_open("o/r", MARKER, "deadman", run=FakeGh([{"number": 3, "body": None}])))


if __name__ == "__main__":
    unittest.main()
