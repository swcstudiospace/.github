"""Tests for the PR review escalation continuum (tools/review-escalation).

The fixtures under fixtures/ are REAL GitHub API captures (trimmed to the
fields the engine reads), taken 2026-12-30:

  * pr551 - agent-substrate PR #551: the silent-round specimen. Two failed
    "Ultrathink Muse Review" check runs on the head, and the only bot
    comment is the KB-pack note (no verdict marker). Merged unreviewed.
  * pr600 - agent-substrate PR #600: a second, live silent specimen
    (completed review checks, zero verdict comments).
  * pr678 - agent-substrate PR #678: the converged specimen. Its living
    verdict comment records two continuum rounds and a 5/5 incumbent
    score with outcome "passed".

The non-convergence case is derived from pr678's real verdict body with
only the incumbent score and outcome flipped below the gate (the round
history is the real one) - labelled DERIVED wherever it is used. The
genuine live specimen is produced by the W5 acceptance run and its
capture replaces the derived body when it lands.
"""

from __future__ import annotations

import json
import sys
import unittest
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import escalation

FIXTURES = Path(__file__).resolve().parent / "fixtures"
NOW = datetime(2026, 12, 30, 0, 0, tzinfo=UTC)


def load(name: str) -> list[dict[str, object]]:
    data = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("check_runs"), list):
        return list(data["check_runs"])
    if isinstance(data, list):
        return list(data)
    raise AssertionError(f"unexpected fixture shape: {name}")


def review_check(status: str, conclusion: str | None, started: str, completed: str | None) -> dict[str, object]:
    return {
        "name": escalation.REVIEW_CHECK_NAME,
        "status": status,
        "conclusion": conclusion,
        "started_at": started,
        "completed_at": completed,
    }


class VerdictParsingTests(unittest.TestCase):
    def test_pr678_verdict_parses(self) -> None:
        verdict = escalation.find_verdict(load("pr678-comments.json"))
        if verdict is None:
            self.fail("pr678 fixture must contain a verdict comment")
        self.assertEqual(verdict.score, 5.0)
        self.assertEqual(verdict.rounds_total, 2)
        self.assertEqual(len(verdict.rounds), 2)
        self.assertEqual(verdict.rounds[0].state, "held")
        self.assertEqual(verdict.rounds[0].score, 2.0)
        self.assertTrue(verdict.outcome_passed)

    def test_pr551_has_no_verdict(self) -> None:
        self.assertIsNone(escalation.find_verdict(load("pr551-comments.json")))


class ClassificationTests(unittest.TestCase):
    def test_pr551_is_silent(self) -> None:
        result = escalation.classify(
            "faad88a3c80e6992b219b167debba3f9e3ffabe6",
            False,
            load("pr551-comments.json"),
            load("pr551-check-runs.json"),
            NOW,
        )
        self.assertEqual(result.kind, "silent")
        due, level, seat = escalation.escalation_due(result, "faad88a3c80e6992b219b167debba3f9e3ffabe6")
        self.assertTrue(due)
        self.assertEqual(level, 1)
        self.assertIn("Sonnet", seat)

    def test_pr600_is_silent(self) -> None:
        result = escalation.classify(
            "c1e2ed22",
            False,
            load("pr600-comments.json"),
            load("pr600-check-runs.json"),
            NOW,
        )
        self.assertEqual(result.kind, "silent")

    def test_pr678_is_converged(self) -> None:
        result = escalation.classify(
            "7e7742f1",
            False,
            load("pr678-comments.json"),
            load("pr678-check-runs.json"),
            NOW,
        )
        self.assertEqual(result.kind, "converged")
        due, _, _ = escalation.escalation_due(result, "7e7742f1")
        self.assertFalse(due)

    def test_derived_non_converged(self) -> None:
        # DERIVED from pr678's real verdict body: incumbent score and
        # outcome flipped below the gate; the round history is real.
        comments = load("pr678-comments.json")
        for comment in comments:
            body = str(comment.get("body") or "")
            if escalation.VERDICT_MARKER in body:
                body = body.replace("**Score:** 5/5", "**Score:** 3/5")
                body = body.replace(
                    "**Outcome:** passed - GitHub auto-merge is armed; the PR merges when its checks conclude.",
                    "**Outcome:** not merged - fixer stopped below the gate.",
                )
                comment["body"] = body
        result = escalation.classify("7e7742f1", False, comments, load("pr678-check-runs.json"), NOW)
        self.assertEqual(result.kind, "non_converged")
        due, level, _ = escalation.escalation_due(result, "7e7742f1")
        self.assertTrue(due)
        self.assertEqual(level, 1)

        # A receipt at the current round count suppresses re-escalation.
        comments.append(
            {
                "user": {"login": "SomeRandmGuyy"},
                "body": "<!-- muse-review-escalation-receipt condition=non_converged "
                "head=7e7742f1 level=1 rounds=2 -->",
                "created_at": "2026-12-29T17:00:00Z",
                "updated_at": "2026-12-29T17:00:00Z",
            }
        )
        result2 = escalation.classify("7e7742f1", False, comments, load("pr678-check-runs.json"), NOW)
        due2, _, _ = escalation.escalation_due(result2, "7e7742f1")
        self.assertFalse(due2)

    def test_silent_receipt_is_once_per_head(self) -> None:
        comments = load("pr551-comments.json")
        comments.append(
            {
                "user": {"login": "SomeRandmGuyy"},
                "body": "<!-- muse-review-escalation-receipt condition=silent "
                "head=faad88a3c80e6992b219b167debba3f9e3ffabe6 level=1 rounds=0 -->",
                "created_at": "2026-12-29T17:00:00Z",
                "updated_at": "2026-12-29T17:00:00Z",
            }
        )
        result = escalation.classify(
            "faad88a3c80e6992b219b167debba3f9e3ffabe6",
            False,
            comments,
            load("pr551-check-runs.json"),
            NOW,
        )
        self.assertEqual(result.kind, "silent")
        due, _, _ = escalation.escalation_due(result, "faad88a3c80e6992b219b167debba3f9e3ffabe6")
        self.assertFalse(due)

    def test_in_flight(self) -> None:
        checks = [review_check("in_progress", None, "2026-12-29T15:00:00Z", None)]
        result = escalation.classify("abc123", False, [], checks, NOW)
        self.assertEqual(result.kind, "in_flight")

    def test_awaiting_approval(self) -> None:
        checks = [review_check("completed", "action_required", "2026-12-29T15:00:00Z", "2026-12-29T15:00:05Z")]
        result = escalation.classify("abc123", False, [], checks, NOW)
        self.assertEqual(result.kind, "awaiting_approval")

    def test_grace_window_holds_silence(self) -> None:
        checks = [review_check("completed", "failure", "2026-12-29T23:59:00Z", "2026-12-29T23:59:50Z")]
        result = escalation.classify("abc123", False, [], checks, NOW)
        self.assertEqual(result.kind, "in_flight")


class ReceiptRenderTests(unittest.TestCase):
    def test_receipt_carries_marker_history_and_seat(self) -> None:
        result = escalation.classify(
            "faad88a3c80e6992b219b167debba3f9e3ffabe6",
            False,
            load("pr551-comments.json"),
            load("pr551-check-runs.json"),
            NOW,
        )
        due, level, seat = escalation.escalation_due(result, "faad88a3c80e6992b219b167debba3f9e3ffabe6")
        self.assertTrue(due)
        body = escalation.render_receipt(
            "swcstudiospace/agent-substrate",
            551,
            "specimen",
            "faad88a3c80e6992b219b167debba3f9e3ffabe6",
            result,
            level,
            seat,
            NOW,
        )
        self.assertIn("condition=silent", body)
        self.assertIn("head=faad88a3c80e6992b219b167debba3f9e3ffabe6", body)
        self.assertIn("Sonnet", body)
        self.assertIn("Ultrathink Muse Review", body)


if __name__ == "__main__":
    unittest.main()
