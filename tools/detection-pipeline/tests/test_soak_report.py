"""Tests for tools/detection-pipeline/soak_report.py (stdlib unittest only)."""

import contextlib
import importlib.util
import io
import json
import re
import subprocess
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

PATH = Path(__file__).resolve().parent.parent / "soak_report.py"
spec = importlib.util.spec_from_file_location("soak_report_under_test", PATH)
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)

NOW = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
START = NOW - timedelta(days=14)
HOUR = timedelta(hours=1)
LINUX = S.Binding("sig-linux", "lnx_clear_syslog", "sigma", "shadow", "linux")
STACK = S.Binding("pack-stack", "stack_ci_failure_burst", "pack", "shadow", "stack")
RULE = (
    "title: Syslog cleared\nid: {id}\nstatus: test\nlogsource:\n    product: {product}\n"
    "detection:\n    selection:\n        - 'rm /var/log/syslog'\n    condition: selection\nlevel: high\n"
)


def ts(moment):
    return S.inbox_mod.iso(moment)


def event(source, moment, event_id, **extra):
    return {"timestamp": ts(moment), "event_id": event_id, "source": source, **extra}


def real_events(count, source="journald"):
    return [event(source, NOW - (i + 1) * HOUR, f"{source}:{i}") for i in range(count)]


def verdict(rule_id, matched, key="k"):
    return {"verdict_key": key, "rule_id": rule_id, "rule": "t", "target": "vps-evaluator", "mode": "shadow",
            "event": matched}


def canary_verdict(rule_id, moment=NOW - HOUR):
    return verdict(rule_id, {"timestamp": ts(moment), "event_id": f"canary:{rule_id}:20261219T110000Z:1",
                             "canary": True, "message": "replayed fixture"})


def runs(first, count, failing=None):
    """One dead-man history line per hour from `first`; `failing` maps a run's index to its failed checks."""
    return [{"ts": ts(first + i * HOUR), "failing": (failing or {}).get(i, [])} for i in range(count)]


def healthy():
    return runs(START, 14 * 24)


def report(bindings, events=(), verdicts=(), history=None, **overrides):
    settings = {"now": NOW, "window_days": 14, "min_events": 3, "source_min_events": {}, "host": "vps"}
    settings.update(overrides)
    return S.build_report(bindings, events, verdicts, healthy() if history is None else history, **settings)


def write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")


def make_corpus(root):
    write(root / "rules/linux/lnx_clear_syslog.yml", RULE.format(id="sig-linux", product="linux"))
    write(root / "packs/stack/stack_ci_failure_burst.json", {"id": "pack-stack", "logsource": {"product": "stack"}})
    write(root / "packs/schema/pack.schema.json", {"$id": "pack.schema.json"})
    write(root / "deploy/bindings.json", {"bindings": [
        {"target": "vps-evaluator", "mode": "shadow", "backends": ["sqlite"], "id": "sig-linux"},
        {"target": "vps-evaluator", "mode": "shadow", "backends": ["sqlite"], "id": "sig-unknown"},
    ]})
    write(root / "deploy/pack-bindings.json", {"bindings": [
        {"id": "pack-stack", "stem": "stack_ci_failure_burst", "target": "vps-evaluator", "mode": "shadow"},
    ]})


def published_json(body):
    return json.loads(re.search(r"```json\n(.*?)\n```", body, re.S).group(1))


class VolumeTests(unittest.TestCase):
    def test_canary_events_do_not_count_as_real_volume(self):
        events = [
            event("journald", NOW - HOUR, "journal:1"),
            event("journald", NOW - 2 * HOUR, "journal:2"),
            event("journald", NOW - 3 * HOUR, "canary:sig-linux:20261219T090000Z:1", canary=True),
            event("journald", NOW - 4 * HOUR, "canary:sig-linux:20261219T080000Z:1"),
            event("github_actions", NOW - HOUR, "actions:o/r:1:1"),
        ]
        self.assertEqual(dict(S.event_volume(events, START, NOW)), {"journald": 2, "github_actions": 1})

    def test_only_events_dated_inside_the_window_count(self):
        events = [
            event("journald", START, "journal:at-start"),
            event("journald", START - timedelta(seconds=1), "journal:before-start"),
            event("journald", NOW + timedelta(seconds=1), "journal:after-now"),
            {"source": "journald", "message": "undated sample"},
        ]
        self.assertEqual(dict(S.event_volume(events, START, NOW)), {"journald": 1})


class HealthTests(unittest.TestCase):
    def setUp(self):
        self.start = NOW - 10 * HOUR

    def ratio(self, history):
        return S.health_ratio(S.health_samples(history), self.start, NOW)

    def test_ratio_is_the_share_of_the_window_the_inbox_check_was_green(self):
        self.assertEqual(self.ratio(runs(self.start, 10)), 1.0)
        self.assertEqual(self.ratio(runs(self.start, 10, {3: ["inbox", "disk"], 5: ["disk"]})), 0.9)

    def test_the_window_before_the_first_dead_man_run_is_not_healthy(self):
        self.assertEqual(self.ratio(runs(self.start + 5 * HOUR, 5)), 0.5)

    def test_a_dead_man_that_stopped_running_stops_vouching_for_the_inbox(self):
        # Four green hourly runs, then silence: 3 h between runs plus a 2 h hold after the last one.
        self.assertEqual(self.ratio(runs(self.start, 4)), 0.5)

    def test_no_usable_history_is_zero_health(self):
        self.assertEqual(self.ratio([]), 0.0)
        self.assertEqual(self.ratio([{"failing": []}, {"ts": "not a time", "failing": []}]), 0.0)


class VerdictTests(unittest.TestCase):
    def test_real_verdicts_in_the_window_are_listed_oldest_first_without_event_content(self):
        verdicts = [
            verdict("sig-linux", event("journald", NOW - 2 * HOUR, "journal:a", message="token=hunter2"), "ka"),
            verdict("sig-linux", event("journald", NOW - 5 * HOUR, "journal:b"), "kb"),
            verdict("sig-linux", event("journald", START - HOUR, "journal:c"), "kc"),
            verdict("sig-linux", {"message": "undated sample"}, "kd"),
        ]
        canary_rules, real = S.verdict_evidence(verdicts, START, NOW)
        self.assertEqual(canary_rules, set())
        self.assertEqual(real, {"sig-linux": [
            {"verdict_key": "kb", "at": ts(NOW - 5 * HOUR), "event_id": "journal:b", "count": 1},
            {"verdict_key": "ka", "at": ts(NOW - 2 * HOUR), "event_id": "journal:a", "count": 1},
        ]})

    def test_a_verdict_on_a_canary_event_is_canary_evidence_and_not_a_verdict_to_review(self):
        canary_rules, real = S.verdict_evidence([canary_verdict("sig-linux")], START, NOW)
        self.assertEqual((canary_rules, real), ({"sig-linux"}, {}))

    def test_a_canary_verdict_older_than_the_window_is_not_evidence(self):
        stale = canary_verdict("sig-linux", START - timedelta(seconds=1))
        self.assertEqual(S.verdict_evidence([stale], START, NOW), (set(), {}))

    def test_a_burst_verdict_is_dated_by_its_last_event_and_is_a_canary_when_a_canary_event_is_in_it(self):
        def burst(end, ids):
            return {"burst": {"group": {"repo": "detections"}, "window_start": (end - HOUR).isoformat(),
                              "window_end": end.isoformat(), "count": 5, "event_ids": ids}}

        verdicts = [
            verdict("pack-stack", burst(NOW - HOUR, ["actions:o/r:1:1", "canary:pack-stack:20261219T100000Z:1"]), "k1"),
            verdict("pack-stack", burst(NOW - 3 * HOUR, ["actions:o/r:2:1", "actions:o/r:3:1"]), "k2"),
            verdict("pack-stack", burst(START - HOUR, ["actions:o/r:4:1"]), "k3"),
        ]
        canary_rules, real = S.verdict_evidence(verdicts, START, NOW)
        self.assertEqual(canary_rules, {"pack-stack"})
        self.assertEqual(real, {"pack-stack": [
            {"verdict_key": "k2", "at": ts(NOW - 3 * HOUR), "event_id": "actions:o/r:2:1", "count": 5},
        ]})


class ReportTests(unittest.TestCase):
    def test_a_binding_with_volume_health_and_a_canary_is_ready(self):
        result = report([LINUX], real_events(3), [canary_verdict("sig-linux")])
        self.assertEqual(result, {
            "generated_at": "2026-12-19T12:00:00.000000Z", "window_days": 14, "host": "vps",
            "bindings": [{
                "id": "sig-linux", "stem": "lnx_clear_syslog", "kind": "sigma", "mode": "shadow",
                "source": "journald", "events_in_window": 3, "verdicts_in_window": [], "verdict_count": 0,
                "canary_seen": True, "producer_health_ratio": 1.0, "ready": True, "reasons": [],
            }],
        })

    def test_too_little_real_traffic_is_the_named_reason(self):
        entry = report([LINUX], real_events(2), [canary_verdict("sig-linux")])["bindings"][0]
        self.assertFalse(entry["ready"])
        self.assertEqual(entry["reasons"], ["2 real events from journald in the window, 3 needed"])

    def test_an_unhealthy_producer_is_the_named_reason(self):
        history = runs(START, 14 * 24, {i: ["inbox"] for i in range(40)})
        entry = report([LINUX], real_events(3), [canary_verdict("sig-linux")], history)["bindings"][0]
        self.assertFalse(entry["ready"])
        self.assertEqual(entry["producer_health_ratio"], 0.881)
        self.assertEqual(len(entry["reasons"]), 1)
        self.assertIn("producer health 88.1%", entry["reasons"][0])

    def test_a_missing_canary_is_the_named_reason(self):
        entry = report([LINUX], real_events(3))["bindings"][0]
        self.assertFalse(entry["canary_seen"])
        self.assertFalse(entry["ready"])
        self.assertEqual(entry["reasons"], ["no canary verdict in the window"])

    def test_real_verdicts_are_reported_for_review_without_blocking_readiness(self):
        verdicts = [canary_verdict("sig-linux"), verdict("sig-linux", event("journald", NOW - HOUR, "journal:x"), "kx")]
        entry = report([LINUX], real_events(3), verdicts)["bindings"][0]
        self.assertTrue(entry["ready"])
        self.assertEqual(entry["verdict_count"], 1)
        self.assertEqual([listed["verdict_key"] for listed in entry["verdicts_in_window"]], ["kx"])

    def test_a_product_without_a_source_and_a_binding_without_a_rule_are_never_ready(self):
        solana = S.Binding("pack-sol", "web3_wallet_transfer_burst", "pack", "shadow", "solana")
        gone = S.Binding("sig-gone", None, "sigma", "shadow", "")
        verdicts = [canary_verdict("pack-sol"), canary_verdict("sig-gone")]
        unmapped, missing = report([solana, gone], real_events(3), verdicts)["bindings"]
        self.assertEqual((unmapped["ready"], unmapped["source"], unmapped["events_in_window"]), (False, None, 0))
        self.assertEqual(unmapped["reasons"], ["no event source is mapped for logsource.product 'solana'"])
        self.assertEqual((missing["ready"], missing["stem"]), (False, None))
        self.assertEqual(missing["reasons"], ["the bound rule or pack is not in the corpus"])

    def test_a_source_can_have_its_own_volume_threshold(self):
        events = real_events(3) + real_events(1, "github_actions")
        verdicts = [canary_verdict("sig-linux"), canary_verdict("pack-stack")]
        one_bar = report([LINUX, STACK], events, verdicts)["bindings"]
        self.assertEqual([entry["ready"] for entry in one_bar], [True, False])
        own_bar = report([LINUX, STACK], events, verdicts, source_min_events={"github_actions": 1})["bindings"]
        self.assertEqual([entry["ready"] for entry in own_bar], [True, True])


class HostFileTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.corpus = self.dir / "detections"
        make_corpus(self.corpus)

    def test_bindings_are_joined_to_their_rule_or_pack_by_id(self):
        self.assertEqual(S.load_bindings(self.corpus), [
            S.Binding("sig-linux", "lnx_clear_syslog", "sigma", "shadow", "linux"),
            S.Binding("sig-unknown", None, "sigma", "shadow", ""),
            S.Binding("pack-stack", "stack_ci_failure_burst", "pack", "shadow", "stack"),
        ])

    def test_an_event_holding_a_unicode_line_separator_is_one_event_and_a_torn_line_is_passed_over(self):
        inbox = self.dir / "events.jsonl"
        lines = [json.dumps(event("journald", NOW - HOUR, "journal:1", message="a\u2028b"), ensure_ascii=False),
                 '{"timestamp": "2026-12-19T11:0', json.dumps(event("journald", NOW - HOUR, "journal:2"))]
        inbox.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
        self.assertEqual([record["event_id"] for record in S.read_jsonl(inbox)], ["journal:1", "journal:2"])
        self.assertEqual(list(S.read_jsonl(self.dir / "absent.jsonl")), [])

    def test_the_report_is_computed_from_the_inbox_verdict_and_history_files(self):
        def jsonl(name, records):
            path = self.dir / name
            path.write_text("".join(json.dumps(record) + "\n" for record in records), encoding="utf-8")
            return path

        inbox = jsonl("events.jsonl", real_events(4) + real_events(2, "github_actions")
                      + [event("journald", NOW - HOUR, "canary:sig-linux:20261219T110000Z:1", canary=True)])
        verdicts = jsonl("verdicts.jsonl", [canary_verdict("sig-linux")])
        history = jsonl("deadman-history.jsonl", healthy())
        result = S.build_report(
            S.load_bindings(self.corpus), S.read_jsonl(inbox), S.read_jsonl(verdicts), S.read_jsonl(history),
            now=NOW, window_days=14, min_events=3, source_min_events={}, host="vps")
        by_id = {entry["id"]: entry for entry in result["bindings"]}
        self.assertEqual((by_id["sig-linux"]["events_in_window"], by_id["sig-linux"]["ready"]), (4, True))
        self.assertEqual((by_id["pack-stack"]["events_in_window"], by_id["pack-stack"]["ready"]), (2, False))
        self.assertEqual(len(by_id["pack-stack"]["reasons"]), 2)
        self.assertFalse(by_id["sig-unknown"]["ready"])


class IssueBodyTests(unittest.TestCase):
    def test_body_carries_the_marker_a_row_per_binding_and_the_report_as_json(self):
        result = report([LINUX, STACK], real_events(3), [canary_verdict("sig-linux")])
        body = S.issue_body(result)
        self.assertTrue(body.startswith("<!-- detection-soak-report -->\n"))
        self.assertIn("| lnx_clear_syslog | sigma | shadow | journald | 3 | 0 | yes | 100.0% | yes |", body)
        self.assertIn("| stack_ci_failure_burst | pack | shadow | github_actions | 0 | 0 | no | 100.0% | no |", body)
        self.assertEqual(published_json(body), result)

    def test_an_oversized_report_keeps_the_newest_verdicts_and_the_full_count(self):
        verdicts = [verdict("sig-linux", event("journald", NOW - timedelta(minutes=i + 1), f"journal:{i}"), f"k{i}")
                    for i in range(2000)]
        result = report([LINUX], real_events(3), verdicts)
        body = S.issue_body(result)
        self.assertLessEqual(len(body), S.ISSUE_BODY_LIMIT)
        entry = published_json(body)["bindings"][0]
        kept = entry["verdicts_in_window"]
        self.assertEqual(entry["verdict_count"], 2000)
        self.assertTrue(0 < len(kept) < 2000)
        self.assertEqual(kept, result["bindings"][0]["verdicts_in_window"][-len(kept):])


class MainTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.corpus = self.dir / "detections"
        self.out = self.dir / "state" / "soak-report.json"

    def run_main(self, upsert, *extra):
        argv = ["--corpus", str(self.corpus), "--inbox", str(self.dir / "events.jsonl"),
                "--verdicts", str(self.dir / "verdicts.jsonl"),
                "--deadman-history", str(self.dir / "deadman-history.jsonl"), "--out", str(self.out), *extra]
        buf = io.StringIO()
        with mock.patch.object(S.gh_issue, "upsert", upsert), contextlib.redirect_stdout(buf):
            rc = S.main(argv)
        return rc, buf.getvalue()

    def test_the_report_is_published_as_the_one_marked_issue(self):
        make_corpus(self.corpus)
        upsert = mock.Mock(return_value=7)
        rc, _ = self.run_main(upsert, "--publish-repo", "o/detections")
        self.assertEqual(rc, 0)
        repo, marker, title, body, label = upsert.call_args.args
        self.assertEqual((repo, marker, title, label),
                         ("o/detections", "<!-- detection-soak-report -->", "Detection soak report", "soak-report"))
        self.assertIn(marker, body)
        self.assertEqual(published_json(body), json.loads(self.out.read_text()))

    def test_a_publish_failure_exits_nonzero_after_the_report_file_is_written(self):
        make_corpus(self.corpus)
        failure = subprocess.CalledProcessError(1, ["gh", "issue", "create"], stderr="HTTP 403: not accessible\n")
        rc, out = self.run_main(mock.Mock(side_effect=failure), "--publish-repo", "o/detections")
        self.assertEqual(rc, 1)
        self.assertIn("HTTP 403", out)
        self.assertEqual(len(json.loads(self.out.read_text())["bindings"]), 3)

    def test_a_corpus_without_bindings_is_an_error_not_an_empty_report(self):
        self.corpus.mkdir()
        upsert = mock.Mock()
        rc, _out = self.run_main(upsert, "--publish-repo", "o/detections")
        self.assertEqual(rc, 2)
        self.assertFalse(self.out.exists())
        upsert.assert_not_called()


if __name__ == "__main__":
    unittest.main()
