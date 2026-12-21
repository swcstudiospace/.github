"""Tests for tools/detection-pipeline/deadman.py (stdlib unittest only)."""

import contextlib
import http.client
import importlib.util
import io
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

PATH = Path(__file__).resolve().parent.parent / "deadman.py"
spec = importlib.util.spec_from_file_location("deadman_under_test", PATH)
D = importlib.util.module_from_spec(spec)
spec.loader.exec_module(D)

NOW = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)


def show(minutes_ago, result="success"):
    stamp = int((NOW - timedelta(minutes=minutes_ago)).timestamp())
    return f"Result={result}\nExecMainExitTimestamp=@{stamp}\n"


class PureCheckTests(unittest.TestCase):
    def test_evaluator_recent_success_is_ok(self):
        self.assertTrue(D.check_evaluator(show(30), NOW, 150)[0])

    def test_evaluator_stale_failed_and_never_run_are_all_failures(self):
        self.assertFalse(D.check_evaluator(show(400), NOW, 150)[0])
        ok, detail = D.check_evaluator(show(5, result="exit-code"), NOW, 150)
        self.assertFalse(ok)
        self.assertIn("exit-code", detail)
        self.assertFalse(D.check_evaluator("Result=success\nExecMainExitTimestamp=@0\n", NOW, 150)[0])
        self.assertFalse(D.check_evaluator("", NOW, 150)[0])

    def test_a_missing_or_idle_inbox_is_a_failure(self):
        self.assertFalse(D.check_inbox(None, NOW, 45)[0])
        self.assertFalse(D.check_inbox((NOW - timedelta(hours=3)).timestamp(), NOW, 45)[0])
        self.assertTrue(D.check_inbox((NOW - timedelta(minutes=5)).timestamp(), NOW, 45)[0])

    def test_verdict_growth(self):
        self.assertTrue(D.check_verdict_growth(None, 500, 200)[0])  # first run: baseline
        self.assertTrue(D.check_verdict_growth(100, 150, 200)[0])
        self.assertFalse(D.check_verdict_growth(100, 400, 200)[0])  # dedup regression shape
        self.assertTrue(D.check_verdict_growth(400, 10, 200)[0])  # rotated

    def test_health_requires_200_and_ok_true(self):
        self.assertTrue(D.check_health(200, '{"ok":true}')[0])
        self.assertFalse(D.check_health(200, '{"ok":false}')[0])
        self.assertFalse(D.check_health(200, "<html>")[0])
        self.assertFalse(D.check_health(502, "")[0])
        self.assertFalse(D.check_health(0, "connection refused")[0])

    def test_disk_threshold_is_inclusive(self):
        self.assertTrue(D.check_disk(95, 97)[0])
        self.assertFalse(D.check_disk(97, 97)[0])


class MainTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.verdicts = self.dir / "verdicts.jsonl"
        self.verdicts.write_text("{}\n" * 3)

    def run_main(self, evaluator_show, extra=(), producer_shows=None, run_side_effect=None):
        argv = ["--verdicts", str(self.verdicts), "--state-file", str(self.dir / "state.json"),
                "--status-file", str(self.dir / "status.json"), *extra]

        def fake_run(cmd, **kwargs):
            unit = cmd[2] if len(cmd) > 2 else ""
            if producer_shows is not None and unit in producer_shows:
                return mock.Mock(stdout=producer_shows[unit])
            return mock.Mock(stdout=evaluator_show)

        buf = io.StringIO()
        with mock.patch.object(D.subprocess, "run", side_effect=run_side_effect or fake_run), \
                mock.patch.object(D, "datetime", wraps=datetime) as dt, contextlib.redirect_stdout(buf):
            dt.now.return_value = NOW
            dt.fromtimestamp = datetime.fromtimestamp
            rc = D.main(argv)
        return rc, buf.getvalue()

    def test_healthy_run_exits_zero_and_writes_a_status_file(self):
        rc, out = self.run_main(show(10), ["--disk-max-percent", "101"])
        self.assertEqual(rc, 0)
        status = json.loads((self.dir / "status.json").read_text())
        self.assertTrue(status["ok"])
        self.assertEqual(sorted(status["checks"]), ["disk", "evaluator", "verdicts"])

    def test_a_stale_evaluator_exits_nonzero_and_names_the_check(self):
        rc, out = self.run_main(show(600), ["--disk-max-percent", "101"])
        self.assertEqual(rc, 1)
        self.assertIn("FAIL evaluator", out)
        self.assertFalse(json.loads((self.dir / "status.json").read_text())["ok"])

    def test_verdict_flood_between_runs_is_caught_on_the_second_run(self):
        self.run_main(show(10), ["--disk-max-percent", "101"])
        self.verdicts.write_text("{}\n" * 1000)
        rc, out = self.run_main(show(10), ["--disk-max-percent", "101", "--max-verdict-delta", "200"])
        self.assertEqual(rc, 1)
        self.assertIn("FAIL verdicts", out)

    JOURNAL = "detections-journal-producer.service"
    ACTIONS = "detections-actions-producer.service"

    def run_with_inbox(self, producer_shows):
        return self.run_main(show(10), ["--disk-max-percent", "101", "--inbox", str(self.dir / "events.jsonl")],
                             producer_shows=producer_shows)

    def test_inbox_healthy_default_producers_pass(self):
        rc, out = self.run_with_inbox({self.JOURNAL: show(5), self.ACTIONS: show(5)})
        self.assertEqual(rc, 0)
        self.assertIn("OK  inbox", out)
        status = json.loads((self.dir / "status.json").read_text())
        self.assertTrue(status["checks"]["inbox"]["ok"])
        self.assertIn(self.JOURNAL, status["checks"]["inbox"]["detail"])
        self.assertIn(self.ACTIONS, status["checks"]["inbox"]["detail"])

    def test_inbox_stale_actions_producer_fails(self):
        rc, out = self.run_with_inbox({self.JOURNAL: show(5), self.ACTIONS: show(600)})
        self.assertEqual(rc, 1)
        self.assertIn("FAIL inbox", out)
        status = json.loads((self.dir / "status.json").read_text())
        self.assertFalse(status["checks"]["inbox"]["ok"])
        self.assertIn(self.ACTIONS, status["checks"]["inbox"]["detail"])

    def test_inbox_failed_actions_producer_fails(self):
        rc, out = self.run_with_inbox({self.JOURNAL: show(5), self.ACTIONS: show(5, result="exit-code")})
        self.assertEqual(rc, 1)
        self.assertIn("FAIL inbox", out)
        status = json.loads((self.dir / "status.json").read_text())
        self.assertFalse(status["checks"]["inbox"]["ok"])
        self.assertIn("exit-code", status["checks"]["inbox"]["detail"])

    def test_inbox_never_run_actions_producer_fails(self):
        rc, out = self.run_with_inbox({self.JOURNAL: show(5), self.ACTIONS: "Result=success\nExecMainExitTimestamp=@0\n"})
        self.assertEqual(rc, 1)
        self.assertIn("FAIL inbox", out)
        self.assertFalse(json.loads((self.dir / "status.json").read_text())["checks"]["inbox"]["ok"])

    def test_evaluator_systemctl_timeout_fails_closed_and_writes_status(self):
        boom = D.subprocess.TimeoutExpired(cmd="systemctl show", timeout=30)
        rc, out = self.run_main(show(10), ["--disk-max-percent", "101"], run_side_effect=boom)
        self.assertEqual(rc, 1)
        self.assertIn("FAIL evaluator", out)
        status = json.loads((self.dir / "status.json").read_text())
        self.assertFalse(status["ok"])
        self.assertFalse(status["checks"]["evaluator"]["ok"])

    def test_malformed_previous_verdict_lines_fall_back_to_baseline_and_repair_state(self):
        for bad in ("many", ["x"], {"lines": 3}, True, 1.5):
            with self.subTest(bad=bad):
                (self.dir / "state.json").write_text(json.dumps({"verdict_lines": bad}))
                rc, out = self.run_main(show(10), ["--disk-max-percent", "101"])
                self.assertEqual(rc, 0)
                self.assertIn("OK  verdicts", out)
                self.assertIn("baseline", out)
                self.assertEqual(json.loads((self.dir / "state.json").read_text())["verdict_lines"], 3)


    def test_sandchest_invalid_url_is_a_fail_not_a_crash(self):
        with mock.patch.object(D.urllib.request, "urlopen",
                               side_effect=ValueError("unknown url type: '://bad'")):
            rc, out = self.run_main(show(10), ["--disk-max-percent", "101",
                                              "--sandchest-url", "://bad"])
        self.assertEqual(rc, 1)
        self.assertIn("FAIL sandchest", out)
        status = json.loads((self.dir / "status.json").read_text())
        self.assertFalse(status["checks"]["sandchest"]["ok"])

    def test_sandchest_incomplete_read_is_a_fail_not_a_crash(self):
        with mock.patch.object(D.urllib.request, "urlopen",
                               side_effect=http.client.IncompleteRead(b"{}", 10)):
            rc, out = self.run_main(show(10), ["--disk-max-percent", "101",
                                              "--sandchest-url", "https://example.invalid/health"])
        self.assertEqual(rc, 1)
        self.assertIn("FAIL sandchest", out)
        status = json.loads((self.dir / "status.json").read_text())
        self.assertFalse(status["checks"]["sandchest"]["ok"])


class AtomicWriteTests(unittest.TestCase):
    def test_creates_missing_parent_and_fsyncs(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "new" / "dir" / "status.json"
            with mock.patch.object(D.os, "fsync") as fsync:
                D.atomic_write(target, "ok\n")
            self.assertEqual(target.read_text(), "ok\n")
            fsync.assert_called_once()

    def test_failure_unlinks_temp_and_keeps_existing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "status.json"
            target.write_text("old\n")
            with mock.patch.object(D.os, "replace", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    D.atomic_write(target, "new\n")
            self.assertEqual(target.read_text(), "old\n")
            self.assertEqual(sorted(p.name for p in Path(tmp).iterdir()), ["status.json"])


if __name__ == "__main__":
    unittest.main()
