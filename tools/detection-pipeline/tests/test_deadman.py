"""Tests for tools/detection-pipeline/deadman.py (stdlib unittest only)."""

import contextlib
import importlib.util
import io
import json
import subprocess
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

PATH = Path(__file__).resolve().parent.parent / "deadman.py"
spec = importlib.util.spec_from_file_location("deadman_under_test", PATH)
D = importlib.util.module_from_spec(spec)
spec.loader.exec_module(D)

NOW = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
LATER = NOW + timedelta(minutes=15)
PRODUCER = "detections-journal-producer.service"


def show(minutes_ago, result="success"):
    stamp = int((NOW - timedelta(minutes=minutes_ago)).timestamp())
    return f"Result={result}\nExecMainExitTimestamp=@{stamp}\n"


def running(started_minutes_ago):
    stamp = int((NOW - timedelta(minutes=started_minutes_ago)).timestamp())
    return f"ActiveState=activating\nResult=success\nExecMainStartTimestamp=@{stamp}\nExecMainExitTimestamp=@0\n"


def event(source, minutes_ago):
    return {"source": source, "timestamp": D.rfc3339(NOW - timedelta(minutes=minutes_ago)),
            "event_id": f"{source}:{minutes_ago}"}


def no_gh(argv):
    raise AssertionError(f"gh must not be called here: {argv}")


def gh_missing(argv):
    raise FileNotFoundError(2, "No such file or directory", "gh")


def only_the_producer_is_stale(unit):
    return show(600) if unit == PRODUCER else show(10)


class FakeGh:
    """An in-memory GitHub: records every `gh` call and keeps the issues they create."""

    def __init__(self):
        self.calls = []
        self.issues = {}

    def __call__(self, argv):
        self.calls.append(argv)
        verb = argv[:2]
        if verb == ["issue", "list"]:
            return json.dumps([{"number": n, "body": i["body"]} for n, i in self.issues.items() if i["open"]])
        if verb == ["issue", "create"]:
            number = 41 + len(self.issues)
            title, body = argv[argv.index("--title") + 1], argv[argv.index("--body") + 1]
            self.issues[number] = {"title": title, "body": body, "open": True, "comments": []}
            return f"https://github.com/o/r/issues/{number}\n"
        if verb == ["issue", "edit"]:
            self.issues[int(argv[2])]["body"] = argv[argv.index("--body") + 1]
        if verb == ["issue", "close"]:
            issue = self.issues[int(argv[2])]
            issue["open"] = False
            issue["comments"].append(argv[argv.index("--comment") + 1])
        return ""


class PureCheckTests(unittest.TestCase):
    def test_evaluator_recent_success_is_ok(self):
        self.assertTrue(D.check_last_run(show(30), NOW, 150)[0])

    def test_evaluator_stale_failed_and_never_run_are_all_failures(self):
        self.assertFalse(D.check_last_run(show(400), NOW, 150)[0])
        ok, detail = D.check_last_run(show(5, result="exit-code"), NOW, 150)
        self.assertFalse(ok)
        self.assertIn("exit-code", detail)
        self.assertFalse(D.check_last_run("Result=success\nExecMainExitTimestamp=@0\n", NOW, 150)[0])
        self.assertFalse(D.check_last_run("", NOW, 150)[0])

    def test_a_run_in_progress_is_healthy_until_it_outlives_the_limit(self):
        self.assertTrue(D.check_last_run(running(2), NOW, 150)[0])
        self.assertFalse(D.check_last_run(running(400), NOW, 150)[0])

    def test_each_source_is_held_to_its_own_limit(self):
        limits = {"journald": 45, "github_actions": 10080}
        newest = {"journald": NOW - timedelta(hours=3), "github_actions": NOW - timedelta(days=3)}
        ok, detail = D.check_inbox(newest, limits, NOW)
        self.assertFalse(ok)
        self.assertIn("journald", detail)
        self.assertNotIn("github_actions", detail)
        newest["journald"] = NOW - timedelta(minutes=5)
        self.assertTrue(D.check_inbox(newest, limits, NOW)[0])

    def test_a_missing_inbox_or_a_source_that_never_wrote_is_a_failure(self):
        self.assertFalse(D.check_inbox(None, {"journald": 45}, NOW)[0])
        self.assertFalse(D.check_inbox({"github_actions": NOW}, {"journald": 45}, NOW)[0])

    def test_an_inbox_record_holding_a_unicode_line_separator_still_counts(self):
        record = {"source": "journald", "timestamp": "2026-12-19T11:58:00Z", "message": "a\u2028b\u0085c"}
        fresh = json.dumps(record, ensure_ascii=False)
        older = json.dumps({"source": "journald", "timestamp": "2026-12-19T08:00:00Z"})
        inbox = io.BytesIO(f"{older}\nnot json\n\n{fresh}\n".encode())
        self.assertEqual(D.newest_event_per_source(inbox), {"journald": datetime(2026, 12, 19, 11, 58, tzinfo=UTC)})

    def test_verdict_growth_is_bounded_and_a_replaced_file_is_a_rotation(self):
        self.assertTrue(D.check_verdicts(None, (500, 7), 200)[0][0])  # first run: baseline
        self.assertTrue(D.check_verdicts((100, 7), (150, 7), 200)[0][0])
        self.assertFalse(D.check_verdicts((100, 7), (400, 7), 200)[0][0])  # dedup regression shape
        result, baseline = D.check_verdicts((400, 7), (10, 8), 200)
        self.assertTrue(result[0])
        self.assertEqual(baseline, (10, 8))

    def test_verdicts_truncated_in_place_or_deleted_fail_and_keep_the_baseline(self):
        for current in (None, (10, 7)):
            result, baseline = D.check_verdicts((400, 7), current, 200)
            self.assertFalse(result[0])
            self.assertEqual(baseline, (400, 7))

    def test_health_requires_200_and_ok_true(self):
        self.assertTrue(D.check_health(200, '{"ok":true}')[0])
        self.assertFalse(D.check_health(200, '{"ok":false}')[0])
        self.assertFalse(D.check_health(200, "<html>")[0])
        self.assertFalse(D.check_health(502, "")[0])
        self.assertFalse(D.check_health(0, "connection refused")[0])

    def test_disk_threshold_is_inclusive(self):
        self.assertTrue(D.check_disk(95, 97)[0])
        self.assertFalse(D.check_disk(97, 97)[0])


class MainCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.verdicts = self.dir / "verdicts.jsonl"
        self.verdicts.write_text("{}\n" * 3)
        self.systemctl = mock.Mock(return_value=show(10))

    def run_main(self, *extra, now=NOW, run=no_gh):
        argv = ["--verdicts", str(self.verdicts), "--state-file", str(self.dir / "state.json"),
                "--status-file", str(self.dir / "status.json"), "--disk-max-percent", "101", *extra]
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(D, "systemctl_show", self.systemctl), \
                mock.patch.object(D.socket, "gethostname", return_value="vps1"), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = D.main(argv, now=now, run=run)
        return rc, out.getvalue(), err.getvalue()

    def write_inbox(self, *events):
        inbox = self.dir / "events.jsonl"
        inbox.write_text("".join(json.dumps(e) + "\n" for e in events))
        return str(inbox)

    def status(self):
        return json.loads((self.dir / "status.json").read_text())

    def history(self):
        return [json.loads(line) for line in (self.dir / "deadman-history.jsonl").read_text().splitlines()]


class MainTests(MainCase):
    def test_healthy_run_exits_zero_and_writes_a_status_file(self):
        rc, _, _ = self.run_main()
        self.assertEqual(rc, 0)
        self.assertTrue(self.status()["ok"])
        self.assertEqual(sorted(self.status()["checks"]), ["disk", "evaluator", "verdicts"])

    def test_a_stale_evaluator_exits_nonzero_and_names_the_check(self):
        self.systemctl.return_value = show(600)
        rc, out, _ = self.run_main()
        self.assertEqual(rc, 1)
        self.assertIn("FAIL evaluator", out)
        self.assertFalse(self.status()["ok"])

    def test_a_check_that_cannot_run_fails_and_the_status_file_says_so(self):
        self.run_main()
        self.systemctl.side_effect = subprocess.TimeoutExpired("systemctl", 30)
        rc, out, _ = self.run_main(now=LATER)
        self.assertEqual(rc, 1)
        self.assertIn("FAIL evaluator", out)
        self.assertFalse(self.status()["ok"])
        self.assertFalse(self.status()["checks"]["evaluator"]["ok"])

    def test_the_status_file_remembers_the_last_failure_after_recovery(self):
        self.systemctl.return_value = show(600)
        self.run_main()
        self.systemctl.return_value = show(10)
        rc, _, _ = self.run_main(now=LATER)
        self.assertEqual(rc, 0)
        self.assertEqual(self.status()["last_failure"], {"at": "2026-12-19T12:00:00Z", "failing": ["evaluator"]})

    def test_a_producer_unit_that_stopped_running_fails_under_its_own_name(self):
        self.systemctl.side_effect = only_the_producer_is_stale
        rc, out, _ = self.run_main("--producer-unit", f"{PRODUCER}=20")
        self.assertEqual(rc, 1)
        self.assertIn("FAIL detections-journal-producer:", out)
        self.assertIn("OK   evaluator", out)

    def test_a_dead_journal_producer_fails_the_inbox_check_although_another_producer_just_wrote(self):
        inbox = self.write_inbox(event("journald", 180), event("github_actions", 2))
        rc, out, _ = self.run_main("--inbox", inbox)
        self.assertEqual(rc, 1)
        self.assertIn("FAIL inbox: journald", out)
        inbox = self.write_inbox(event("journald", 3), event("github_actions", 2))
        rc, _, _ = self.run_main("--inbox", inbox)
        self.assertEqual(rc, 0)

    def test_verdict_flood_between_runs_is_caught_on_the_second_run(self):
        self.run_main()
        self.verdicts.write_text("{}\n" * 1000)
        rc, out, _ = self.run_main("--max-verdict-delta", "200")
        self.assertEqual(rc, 1)
        self.assertIn("FAIL verdicts", out)

    def test_a_truncated_verdicts_file_fails_until_an_operator_rebaselines(self):
        self.run_main()
        self.verdicts.write_text("")
        for _ in range(2):
            rc, out, _ = self.run_main()
            self.assertEqual(rc, 1)
            self.assertIn("FAIL verdicts", out)
        rc, _, _ = self.run_main("--rebaseline-verdicts")
        self.assertEqual(rc, 0)
        rc, _, _ = self.run_main()
        self.assertEqual(rc, 0)

    def test_a_deleted_verdicts_file_fails(self):
        self.run_main()
        self.verdicts.unlink()
        rc, out, _ = self.run_main()
        self.assertEqual(rc, 1)
        self.assertIn("FAIL verdicts", out)


class HistoryTests(MainCase):
    def test_each_run_appends_one_line_naming_the_failing_checks(self):
        self.run_main()
        self.systemctl.return_value = show(600)
        self.run_main(now=LATER)
        self.assertEqual(self.history(), [
            {"ts": "2026-12-19T12:00:00Z", "failing": []},
            {"ts": "2026-12-19T12:15:00Z", "failing": ["evaluator"]},
        ])

    def test_runs_older_than_90_days_are_trimmed(self):
        expired = {"ts": D.rfc3339(NOW - timedelta(days=91)), "failing": ["disk"]}
        recent = {"ts": D.rfc3339(NOW - timedelta(days=89)), "failing": ["inbox"]}
        (self.dir / "deadman-history.jsonl").write_text(json.dumps(expired) + "\n" + json.dumps(recent) + "\n")
        self.run_main()
        self.assertEqual(self.history(), [recent, {"ts": "2026-12-19T12:00:00Z", "failing": []}])


class NotifierTests(MainCase):
    def test_a_failing_check_gets_one_issue_and_is_not_reported_again_while_unchanged(self):
        gh = FakeGh()
        self.systemctl.return_value = show(600)
        self.run_main("--notify-repo", "o/r", run=gh)
        calls = len(gh.calls)
        rc, _, _ = self.run_main("--notify-repo", "o/r", now=LATER, run=gh)
        self.assertEqual(rc, 1)
        self.assertEqual(len(gh.calls), calls)
        (issue,) = gh.issues.values()
        self.assertEqual(issue["title"], "Dead-man: evaluator failing on vps1")
        self.assertIn("<!-- deadman:evaluator -->", issue["body"])
        self.assertIn("last successful run finished", issue["body"])
        self.assertIn("First failed: 2026-12-19T12:00:00Z", issue["body"])

    def test_a_changed_failure_message_updates_the_same_issue(self):
        gh = FakeGh()
        self.systemctl.return_value = show(600)
        self.run_main("--notify-repo", "o/r", run=gh)
        self.systemctl.return_value = show(5, result="exit-code")
        self.run_main("--notify-repo", "o/r", now=LATER, run=gh)
        (issue,) = gh.issues.values()
        self.assertTrue(issue["open"])
        self.assertIn("exit-code", issue["body"])
        self.assertIn("First failed: 2026-12-19T12:00:00Z", issue["body"])

    def test_recovery_closes_the_issue_with_the_recovery_time(self):
        gh = FakeGh()
        self.systemctl.return_value = show(600)
        self.run_main("--notify-repo", "o/r", run=gh)
        self.systemctl.return_value = show(10)
        rc, _, _ = self.run_main("--notify-repo", "o/r", now=LATER, run=gh)
        self.assertEqual(rc, 0)
        (issue,) = gh.issues.values()
        self.assertFalse(issue["open"])
        self.assertEqual(len(issue["comments"]), 1)
        self.assertIn("2026-12-19T12:15:00Z", issue["comments"][0])
        self.assertNotIn("\n", issue["comments"][0])
        calls = len(gh.calls)
        self.run_main("--notify-repo", "o/r", now=LATER + timedelta(minutes=15), run=gh)
        self.assertEqual(len(gh.calls), calls)

    def test_a_notifier_failure_is_logged_and_changes_neither_the_exit_code_nor_the_history(self):
        self.systemctl.return_value = show(600)
        rc, _, err = self.run_main("--notify-repo", "o/r", run=gh_missing)
        self.assertEqual(rc, 1)
        self.assertIn("notify evaluator", err)
        self.assertEqual(self.history(), [{"ts": "2026-12-19T12:00:00Z", "failing": ["evaluator"]}])
        gh = FakeGh()
        self.run_main("--notify-repo", "o/r", now=LATER, run=gh)
        (issue,) = gh.issues.values()
        self.assertIn("First failed: 2026-12-19T12:00:00Z", issue["body"])

    def test_a_recovery_that_could_not_be_reported_exits_zero_and_is_retried(self):
        gh = FakeGh()
        self.systemctl.return_value = show(600)
        self.run_main("--notify-repo", "o/r", run=gh)
        self.systemctl.return_value = show(10)
        rc, _, err = self.run_main("--notify-repo", "o/r", now=LATER, run=gh_missing)
        self.assertEqual(rc, 0)
        self.assertIn("notify evaluator", err)
        self.assertEqual([entry["failing"] for entry in self.history()], [["evaluator"], []])
        self.run_main("--notify-repo", "o/r", now=LATER + timedelta(minutes=15), run=gh)
        (issue,) = gh.issues.values()
        self.assertFalse(issue["open"])


if __name__ == "__main__":
    unittest.main()
