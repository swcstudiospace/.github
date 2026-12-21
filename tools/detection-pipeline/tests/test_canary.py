"""Tests for tools/detection-pipeline/canary.py (stdlib unittest only)."""

import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

PATH = Path(__file__).resolve().parent.parent / "canary.py"
spec = importlib.util.spec_from_file_location("canary_under_test", PATH)
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)

NOW = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
RULE = (
    "title: Fixture rule\nid: {id}\nstatus: test\nlogsource:\n    product: {product}\n"
    "detection:\n    selection:\n        - 'rm /var/log/syslog'\n    condition: selection\nlevel: high\n"
)
SYSLOG_FIXTURE = {"message": "sudo: COMMAND=/bin/rm -f /var/log/syslog", "host": "vps"}


def write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")


def failed_password(minute):
    return {"message": "Failed password for root from 203.0.113.9 port 51000 ssh2", "source_ip": "203.0.113.9",
            "timestamp": f"2026-12-13T00:0{minute}:00Z"}


def make_corpus(root):
    write(root / "rules/linux/lnx_clear_syslog.yml", RULE.format(id="sig-syslog", product="linux"))
    write(root / "rules/github/github_new_org_member.yml", RULE.format(id="sig-member", product="github"))
    write(root / "packs/linux/linux_sshd_brute_force_burst.json", {"id": "pack-ssh", "logsource": {"product": "linux"}})
    write(root / "deploy/bindings.json", {"bindings": [
        {"target": "vps-evaluator", "mode": "shadow", "backends": ["sqlite"], "id": "sig-syslog"},
        {"target": "vps-evaluator", "mode": "shadow", "backends": ["sqlite"], "id": "sig-member"},
    ]})
    write(root / "deploy/pack-bindings.json", {"bindings": [
        {"id": "pack-ssh", "stem": "linux_sshd_brute_force_burst", "target": "vps-evaluator", "mode": "shadow"},
    ]})
    write(root / "tests/lnx_clear_syslog/positive/001.json", SYSLOG_FIXTURE)
    write(root / "tests/lnx_clear_syslog/negative/001.json", {"message": "logrotate: rotated /var/log/syslog.1"})
    write(root / "tests/linux_sshd_brute_force_burst/positive/001.json", [failed_password(i) for i in range(3)])
    write(root / "tests/linux_sshd_brute_force_burst/positive/002.json", [failed_password(i) for i in range(3, 5)])


class CanaryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.corpus = self.dir / "detections"
        self.inbox = self.dir / "state" / "events.jsonl"
        make_corpus(self.corpus)

    def run_canary(self, now=NOW):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = C.run(self.corpus, self.inbox, now)
        return rc, buf.getvalue()

    def written(self, rule_id=""):
        events = [json.loads(line) for line in self.inbox.read_text().splitlines()]
        return [event for event in events if event["event_id"].startswith(f"canary:{rule_id}")]

    def test_a_canary_keeps_what_the_rule_matches_and_is_marked_as_a_canary(self):
        rc, _ = self.run_canary()
        self.assertEqual(rc, 0)
        self.assertEqual(self.written("sig-syslog:"), [{
            **SYSLOG_FIXTURE, "timestamp": "2026-12-19T12:00:00.000000Z",
            "event_id": "canary:sig-syslog:20261219T120000Z:1", "canary": True,
        }])

    def test_every_fixture_event_of_an_aggregate_pack_is_replayed_inside_one_window(self):
        self.run_canary()
        burst = self.written("pack-ssh:")
        self.assertEqual([event["event_id"].rsplit(":", 1)[1] for event in burst], ["1", "2", "3", "4", "5"])
        self.assertEqual({event["timestamp"] for event in burst}, {"2026-12-19T12:00:00.000000Z"})
        self.assertEqual({event["source_ip"] for event in burst}, {"203.0.113.9"})

    def test_two_runs_write_distinct_events_so_each_run_can_fire(self):
        self.run_canary(NOW)
        self.run_canary(NOW + timedelta(days=1))
        ids = [event["event_id"] for event in self.written()]
        self.assertEqual(len(ids), 12)
        self.assertEqual(len(set(ids)), 12)

    def test_a_binding_without_a_positive_fixture_is_skipped_and_named(self):
        rc, out = self.run_canary()
        self.assertEqual(rc, 0)
        self.assertIn("SKIP github_new_org_member: no positive fixture", out)
        self.assertEqual(self.written("sig-member:"), [])

    def test_an_unreadable_fixture_fails_the_run_without_blocking_the_other_canaries(self):
        write(self.corpus / "tests/github_new_org_member/positive/001.json", "{not json")
        rc, out = self.run_canary()
        self.assertEqual(rc, 1)
        self.assertIn("FAIL github_new_org_member: 001.json", out)
        self.assertEqual(len(self.written()), 6)

    def test_the_evaluators_verdict_on_a_canary_is_canary_evidence_for_the_soak_report(self):
        self.run_canary()
        single = self.written("sig-syslog:")[0]
        burst_ids = [event["event_id"] for event in self.written("pack-ssh:")]
        verdicts = [
            {"verdict_key": "a", "rule_id": "sig-syslog", "mode": "shadow", "event": single},
            {"verdict_key": "b", "rule_id": "pack-ssh", "mode": "shadow", "source": "pack", "event": {"burst": {
                "group": {"source_ip": "203.0.113.9"}, "window_start": NOW.isoformat(),
                "window_end": NOW.isoformat(), "count": 5, "event_ids": burst_ids}}},
        ]
        canary_rules, real = C.soak_report.verdict_evidence(verdicts, NOW - timedelta(days=14), NOW)
        self.assertEqual(canary_rules, {"sig-syslog", "pack-ssh"})
        self.assertEqual(real, {})
        volume = C.soak_report.event_volume(self.written(), NOW - timedelta(days=14), NOW)
        self.assertEqual(sum(volume.values()), 0)

    def test_a_corpus_without_bindings_is_an_error_and_writes_nothing(self):
        empty = self.dir / "empty"
        empty.mkdir()
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = C.main(["--corpus", str(empty), "--inbox", str(self.inbox)])
        self.assertEqual(rc, 2)
        self.assertFalse(self.inbox.exists())


if __name__ == "__main__":
    unittest.main()
