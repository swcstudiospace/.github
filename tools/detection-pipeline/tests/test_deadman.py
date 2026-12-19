"""Tests for tools/detection-pipeline/deadman.py (stdlib unittest only)."""

import contextlib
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

    def run_main(self, evaluator_show, extra=()):
        argv = ["--verdicts", str(self.verdicts), "--state-file", str(self.dir / "state.json"),
                "--status-file", str(self.dir / "status.json"), *extra]
        completed = mock.Mock(stdout=evaluator_show)
        buf = io.StringIO()
        with mock.patch.object(D.subprocess, "run", return_value=completed), \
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


if __name__ == "__main__":
    unittest.main()
