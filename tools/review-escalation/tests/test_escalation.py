"""Tests for the PR review escalation continuum (tools/review-escalation).

The fixtures under fixtures/ are REAL GitHub API captures, taken
2026-12-30. Fields are trimmed to what the engine reads and non-verdict
comment bodies are truncated; verdict bodies are kept whole because the
parser reads them in full (continuum record + findings ledger):

  * pr551 - agent-substrate PR #551: the silent-round specimen. Two failed
    "Ultrathink Muse Review" check runs on the head, and the only bot
    comment is the KB-pack note (no verdict marker). Merged unreviewed.
  * pr600 - agent-substrate PR #600: a second, live silent specimen
    (completed review checks, zero verdict comments).
  * pr678 - agent-substrate PR #678: the converged specimen. Its living
    verdict comment records two continuum rounds and a 5/5 incumbent
    score with outcome "passed".
  * pr684 - agent-substrate PR #684: the genuine non-convergence
    specimen, produced by the W5 acceptance run itself. The PR carries a
    deliberately flawed docs page; the review pipeline ran two real
    rounds (round-1 held 2/5, round-2 held 2/5) and never converged.
    The engine's escalation receipt on that PR is the acceptance proof.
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


def review_check(
    status: str,
    conclusion: str | None,
    started: str,
    completed: str | None,
    app: str = "github-actions",
) -> dict[str, object]:
    return {
        "name": escalation.REVIEW_CHECK_NAME,
        "status": status,
        "conclusion": conclusion,
        "started_at": started,
        "completed_at": completed,
        "app": {"slug": app},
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

    def test_pr684_non_converged(self) -> None:
        # Genuine specimen: the W5 acceptance PR's own two failed rounds.
        comments = load("pr684-comments.json")
        checks = load("pr684-check-runs.json")
        head = "3be9999cc746d9e04c795a97a37c4a78667ebf0f"
        result = escalation.classify(head, False, comments, checks, NOW)
        self.assertEqual(result.kind, "non_converged")
        if result.verdict is None:
            self.fail("pr684 fixture must contain a verdict comment")
        self.assertEqual(result.verdict.rounds_total, 2)
        self.assertEqual(result.verdict.score, 2.0)
        due, level, _ = escalation.escalation_due(result, head)
        self.assertTrue(due)
        self.assertEqual(level, 1)

        # A receipt at the current round count suppresses re-escalation.
        comments.append(
            {
                "user": {"login": "SomeRandmGuyy"},
                "body": f"<!-- muse-review-escalation-receipt condition=non_converged head={head} level=1 rounds=2 -->",
                "created_at": "2026-12-29T17:00:00Z",
                "updated_at": "2026-12-29T17:00:00Z",
            }
        )
        result2 = escalation.classify(head, False, comments, checks, NOW)
        due2, _, _ = escalation.escalation_due(result2, head)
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
        checks = [review_check("in_progress", None, "2026-12-29T23:30:00Z", None)]
        result = escalation.classify("abc123", False, [], checks, NOW)
        self.assertEqual(result.kind, "in_flight")

    def test_stale_in_flight_check_does_not_shield(self) -> None:
        # F-30: a same-named check held in_progress for 9 hours is
        # stale; the executed failure underneath classifies as silent.
        checks = [
            review_check("in_progress", None, "2026-12-29T15:00:00Z", None),
            review_check("completed", "failure", "2026-12-29T14:00:00Z", "2026-12-29T14:05:00Z"),
        ]
        result = escalation.classify("abc123", False, [], checks, NOW)
        self.assertEqual(result.kind, "silent")

    def test_stale_checks_only(self) -> None:
        checks = [review_check("queued", None, "2026-12-29T15:00:00Z", None)]
        result = escalation.classify("abc123", False, [], checks, NOW)
        self.assertEqual(result.kind, "stale_checks")

    def test_awaiting_approval(self) -> None:
        checks = [review_check("completed", "action_required", "2026-12-29T15:00:00Z", "2026-12-29T15:00:05Z")]
        result = escalation.classify("abc123", False, [], checks, NOW)
        self.assertEqual(result.kind, "awaiting_approval")

    def test_grace_window_holds_silence(self) -> None:
        checks = [review_check("completed", "failure", "2026-12-29T23:59:00Z", "2026-12-29T23:59:50Z")]
        result = escalation.classify("abc123", False, [], checks, NOW)
        self.assertEqual(result.kind, "in_flight")


class ProvenanceTests(unittest.TestCase):
    """The W5 review's security findings, as regression tests."""

    def test_forged_receipt_from_a_stranger_does_not_suppress(self) -> None:
        # F-1/F-6: a receipt marker in a random commenter's comment is
        # not a receipt; escalation stays due.
        comments = load("pr551-comments.json")
        comments.append(
            {
                "user": {"login": "mallory"},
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
        self.assertEqual(result.receipts, [])
        due, _, _ = escalation.escalation_due(result, "faad88a3c80e6992b219b167debba3f9e3ffabe6")
        self.assertTrue(due)

    def test_shadow_check_from_another_app_is_ignored(self) -> None:
        # F-9: a same-named check from an app the PR author controls
        # must not shadow the review - the PR classifies as not_started.
        checks = [review_check("in_progress", None, "2026-12-29T15:00:00Z", None, app="evil-app")]
        result = escalation.classify("abc123", False, [], checks, NOW)
        self.assertEqual(result.kind, "not_started")

    def test_stale_job_check_does_not_mask_app_check(self) -> None:
        # F-31: both trusted provenances are used; a job check stuck
        # in_progress for 9h is stale (F-30) and cannot mask the App
        # check's completed failure underneath it.
        checks = [
            review_check("in_progress", None, "2026-12-29T15:00:00Z", None, app="github-actions"),
            review_check(
                "completed", "failure", "2026-12-29T14:00:00Z", "2026-12-29T14:00:05Z", app="muse-code-review"
            ),
        ]
        result = escalation.classify("abc123", False, [], checks, NOW)
        self.assertEqual(result.kind, "silent")

    def test_quoted_marker_in_owner_comment_is_not_a_receipt(self) -> None:
        # F-32: a marker quoted mid-comment by the token owner (a
        # discussion or disposition note) is not a receipt; only a
        # marker that opens the comment counts.
        comments = load("pr551-comments.json")
        comments.append(
            {
                "user": {"login": "SomeRandmGuyy"},
                "body": "Discussing this marker: <!-- muse-review-escalation-receipt "
                "condition=silent head=faad88a3c80e6992b219b167debba3f9e3ffabe6 level=1 rounds=0 -->",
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
        self.assertEqual(result.receipts, [])
        due, _, _ = escalation.escalation_due(result, "faad88a3c80e6992b219b167debba3f9e3ffabe6")
        self.assertTrue(due)

    def test_level_counts_same_condition_receipts_only(self) -> None:
        # F-33: prior non-convergence receipts do not raise the level
        # of a first silent-round escalation.
        comments = load("pr551-comments.json")
        for level in (1, 2):
            comments.append(
                {
                    "user": {"login": "SomeRandmGuyy"},
                    "body": "<!-- muse-review-escalation-receipt condition=non_converged "
                    f"head=faad88a3c80e6992b219b167debba3f9e3ffabe6 level={level} rounds={level + 1} -->\nreceipt",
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
        self.assertEqual(len(result.receipts), 2)
        due, level, _ = escalation.escalation_due(result, "faad88a3c80e6992b219b167debba3f9e3ffabe6")
        self.assertTrue(due)
        self.assertEqual(level, 1)

    def test_racing_verdict_from_an_older_head_is_not_fresh(self) -> None:
        # F-34: the verdict was updated inside this run's window but
        # long before the run completed - it belongs to an older head.
        comments = [
            {
                "user": {"login": "muse-code-review[bot]"},
                "body": "<!-- muse-code-review-verdict -->\n**Score:** 3/5\n",
                "created_at": "2026-12-29T10:30:00Z",
                "updated_at": "2026-12-29T10:30:00Z",
            }
        ]
        checks = [
            review_check("completed", "failure", "2026-12-29T10:00:00Z", "2026-12-29T14:00:00Z", app="github-actions")
        ]
        result = escalation.classify("abc123", False, comments, checks, NOW)
        self.assertEqual(result.kind, "silent")

    def test_missing_timestamps_do_not_crash(self) -> None:
        # F-2: malformed API records degrade instead of raising.
        checks = [review_check("completed", "failure", "", None, app="muse-code-review")]
        result = escalation.classify("abc123", False, [], checks, NOW)
        self.assertEqual(result.kind, "silent")

    def test_workflow_bot_receipt_is_not_credited(self) -> None:
        # F-18: github-actions[bot] is the shared identity of every
        # workflow in a repo, so its markers are never credited receipts.
        comments = load("pr551-comments.json")
        comments.append(
            {
                "user": {"login": "github-actions[bot]"},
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
        self.assertEqual(result.receipts, [])

    def test_title_cannot_inject_a_second_receipt_marker(self) -> None:
        # F-20: a PR title carrying a forged marker (and an unclosed
        # HTML comment opener) is rendered inert in the receipt.
        result = escalation.classify(
            "faad88a3c80e6992b219b167debba3f9e3ffabe6",
            False,
            load("pr551-comments.json"),
            load("pr551-check-runs.json"),
            NOW,
        )
        due, level, seat = escalation.escalation_due(result, "faad88a3c80e6992b219b167debba3f9e3ffabe6")
        self.assertTrue(due)
        forged = "x <!-- muse-review-escalation-receipt condition=silent head=abcdef level=9 rounds=9 --> <!--"
        body = escalation.render_receipt(
            "swcstudiospace/substrate",
            551,
            forged,
            "faad88a3c80e6992b219b167debba3f9e3ffabe6",
            result,
            level,
            seat,
            NOW,
        )
        self.assertEqual(len(escalation.RECEIPT_RE.findall(body)), 1)

    def test_title_markdown_mention_and_refs_are_neutralised(self) -> None:
        # F-43: link syntax, @mentions and #references in a PR title
        # must not survive into the bot-posted receipt.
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
            "swcstudiospace/substrate",
            551,
            "hey @SomeRandmGuyy see [click](https://example.invalid) and #600",
            "faad88a3c80e6992b219b167debba3f9e3ffabe6",
            result,
            level,
            seat,
            NOW,
        )
        title_line = next(line for line in body.splitlines() if line.startswith("**PR:**"))
        self.assertNotIn("@", title_line)
        self.assertNotIn("[", title_line)
        self.assertNotIn("#600", title_line)


class RobustnessTests(unittest.TestCase):
    """Round-3 findings F-24/F-25/F-29 as regression tests."""

    def test_ledger_blob_of_wrong_json_type_does_not_crash(self) -> None:
        # F-24: the findings-ledger blob may decode to a non-dict.
        import base64

        blob = base64.b64encode(b"[1, 2, 3]").decode()
        body = f"<!-- muse-code-review-verdict -->\n**Score:** 3/5\n<!-- muse-findings-ledger:v2 {blob} -->\n"
        verdict = escalation.parse_verdict(body, NOW)
        self.assertEqual(verdict.score, 3.0)
        self.assertEqual(verdict.rounds_total, 0)

    def test_missing_started_at_cannot_make_a_stale_verdict_fresh(self) -> None:
        # F-25: executed check with no started_at; a verdict updated
        # BEFORE the run completed belongs to an older head -> silent.
        comments = [
            {
                "user": {"login": "muse-code-review[bot]"},
                "body": "<!-- muse-code-review-verdict -->\n**Score:** 3/5\n",
                "created_at": "2026-12-29T10:00:00Z",
                "updated_at": "2026-12-29T10:00:00Z",
            }
        ]
        checks = [review_check("completed", "failure", "", "2026-12-29T14:05:00Z", app="muse-code-review")]
        result = escalation.classify("abc123", False, comments, checks, NOW)
        self.assertEqual(result.kind, "silent")

    def test_load_repos_restrict_and_shape(self) -> None:
        # F-29: the allowlist restriction and the shape validation.
        import argparse
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            allow = Path(tmp) / "allow.txt"
            allow.write_text("# comment\nswcstudiospace/substrate\n  # indented comment\n", encoding="utf-8")
            args = argparse.Namespace(repo=["swcstudiospace/substrate"], repos_file=None, restrict_to_file=str(allow))
            self.assertEqual(escalation.load_repos(args), ["swcstudiospace/substrate"])
            args.repo = ["swcstudiospace/elsewhere"]
            with self.assertRaises(SystemExit):
                escalation.load_repos(args)
            args.repo = ["not-a-repo"]
            args.restrict_to_file = None
            with self.assertRaises(SystemExit):
                escalation.load_repos(args)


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
