"""Tests for tools/detection-pipeline/producers (stdlib unittest only)."""

import contextlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

PRODUCERS = Path(__file__).resolve().parent.parent / "producers"
sys.path.insert(0, str(PRODUCERS))


def load(name):
    spec = importlib.util.spec_from_file_location(name, PRODUCERS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


inbox = load("inbox")
journal = load("journal_producer")
actions = load("actions_producer")

NOW = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)


def stamped(event_id, hours_ago, **extra):
    return {"event_id": event_id, "timestamp": inbox.iso(NOW - timedelta(hours=hours_ago)), **extra}


def jentry(cursor="c1", ident="sshd", message="x", micros=1797681600123456, **extra):
    entry = {"__CURSOR": cursor, "SYSLOG_IDENTIFIER": ident, "MESSAGE": message,
             "__REALTIME_TIMESTAMP": str(micros), "_HOSTNAME": "vps", "_PID": "812"}
    entry.update(extra)
    return entry


def quiet(fn, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()) as buf:
        result = fn(*args, **kwargs)
    return result, buf.getvalue()


class TmpCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.inbox = self.dir / "events.jsonl"

    def lines(self):
        return [json.loads(line) for line in self.inbox.read_text().splitlines()]


class InboxTests(TmpCase):
    def test_appends_new_events_and_skips_ones_already_present(self):
        self.assertEqual(inbox.append_events(self.inbox, [stamped("a", 1)], now=NOW), (1, 0))
        self.assertEqual(inbox.append_events(self.inbox, [stamped("a", 1), stamped("b", 1)], now=NOW), (1, 0))
        self.assertEqual([e["event_id"] for e in self.lines()], ["a", "b"])

    def test_same_event_id_twice_in_one_batch_is_written_once(self):
        inbox.append_events(self.inbox, [stamped("a", 1), stamped("a", 1)], now=NOW)
        self.assertEqual(len(self.lines()), 1)

    def test_expired_events_are_trimmed_but_undated_and_malformed_lines_survive(self):
        self.inbox.write_text(
            json.dumps(stamped("old", 200)) + "\n"
            + json.dumps({"message": "undated sample"}) + "\n"
            + "not json\n"
            + json.dumps(stamped("recent", 2)) + "\n"
        )
        appended, trimmed = inbox.append_events(self.inbox, [stamped("new", 0)], retain_hours=168, now=NOW)
        self.assertEqual((appended, trimmed), (1, 1))
        text = self.inbox.read_text().splitlines()
        self.assertEqual(len(text), 4)
        self.assertNotIn("old", self.inbox.read_text())
        self.assertIn("not json", text)
        self.assertEqual([json.loads(t).get("event_id") for t in text if t.startswith("{")], [None, "recent", "new"])

    def test_nothing_new_leaves_the_file_byte_identical(self):
        inbox.append_events(self.inbox, [stamped("a", 1)], now=NOW)
        before = self.inbox.read_bytes()
        self.assertEqual(inbox.append_events(self.inbox, [stamped("a", 1)], now=NOW), (0, 0))
        self.assertEqual(self.inbox.read_bytes(), before)

    def test_unicode_line_separators_survive_append_and_trim_rewrite(self):
        for sep in (" ", " ", ""):
            with self.subTest(sep=repr(sep)):
                inbox_path = self.dir / f"inbox-{ord(sep)}.jsonl"
                msg = f"a{sep}b"
                # Legacy/raw line already in the inbox must not be split on read.
                inbox_path.write_text(
                    json.dumps(stamped("old", 500)) + "\n"
                    + json.dumps(stamped("raw", 1, message=msg), ensure_ascii=False) + "\n",
                    encoding="utf-8",
                )
                appended, trimmed = inbox.append_events(
                    inbox_path, [stamped("fresh", 1, message=msg)], now=NOW)
                self.assertEqual((appended, trimmed), (1, 1))
                lines = [ln for ln in inbox_path.read_text(encoding="utf-8").split("\n") if ln.strip()]
                self.assertEqual(len(lines), 2)
                events = [json.loads(ln) for ln in lines]
                self.assertEqual([e["message"] for e in events], [msg, msg])
                self.assertNotIn(sep, inbox_path.read_text(encoding="utf-8").split("\n")[1])

    def test_event_without_event_id_is_appended_not_fatal(self):
        appended, trimmed = inbox.append_events(
            self.inbox, [{"message": "undated legacy"}, stamped("a", 1)], now=NOW)
        self.assertEqual((appended, trimmed), (2, 0))
        events = self.lines()
        self.assertEqual(events[0], {"message": "undated legacy"})
        self.assertEqual(events[1]["event_id"], "a")

    def test_non_utf8_line_does_not_poison_the_inbox(self):
        self.inbox.write_bytes(b"\xff\xfe not utf8\n" + (json.dumps(stamped("a", 1)) + "\n").encode())
        appended, trimmed = inbox.append_events(self.inbox, [stamped("b", 1)], now=NOW)
        self.assertEqual((appended, trimmed), (1, 0))
        text = self.inbox.read_text(encoding="utf-8", errors="replace")
        self.assertIn("not utf8", text)
        self.assertIn('"b"', text)

    def test_fresh_append_rewrites_atomically_not_in_place(self):
        with mock.patch.object(inbox, "atomic_write", wraps=inbox.atomic_write) as spy:
            inbox.append_events(self.inbox, [stamped("a", 1)], now=NOW)
        spy.assert_called_once()

    def test_trim_rewrite_leaves_no_temp_files_behind(self):
        self.inbox.write_text(json.dumps(stamped("old", 500)) + "\n")
        inbox.append_events(self.inbox, [], retain_hours=1, now=NOW)
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()), ["events.jsonl", "events.jsonl.lock"])


class JournalConvertTests(unittest.TestCase):
    def test_failed_password_becomes_an_event_the_brute_force_pack_can_group(self):
        event = journal.convert(jentry(message="Failed password for root from 203.0.113.9 port 4242 ssh2"))
        self.assertEqual(event["message"], "sshd[812]: Failed password for root from 203.0.113.9 port 4242 ssh2")
        self.assertEqual(event["source_ip"], "203.0.113.9")
        self.assertEqual(event["host"], "vps")
        self.assertEqual(event["timestamp"], "2026-12-19T12:00:00.123456Z")
        self.assertTrue(event["event_id"].startswith("journal:"))

    def test_distinct_cursors_give_distinct_event_ids_for_identical_text(self):
        a, b = journal.convert(jentry(cursor="c1")), journal.convert(jentry(cursor="c2"))
        self.assertNotEqual(a["event_id"], b["event_id"])

    def test_out_of_scope_identifiers_and_incomplete_entries_are_dropped(self):
        self.assertIsNone(journal.convert(jentry(ident="dockerd")))
        self.assertIsNone(journal.convert({k: v for k, v in jentry().items() if k != "__CURSOR"}))
        self.assertIsNone(journal.convert(jentry(**{"__REALTIME_TIMESTAMP": "soon"})))
        self.assertIsNone(journal.convert(jentry(MESSAGE=None)))

    def test_systemd_keeps_only_what_a_rule_consumes(self):
        self.assertIsNone(journal.convert(jentry(ident="systemd", message="Started cron.service.")))
        # a crash-looping unit's per-restart failure narration is flood, not signal
        self.assertIsNone(journal.convert(jentry(ident="systemd", message="x.service: Main process exited, code=exited, status=203/EXEC")))
        self.assertIsNone(journal.convert(jentry(ident="systemd", message="x.service: Failed with result 'exit-code'.")))
        kept = journal.convert(jentry(ident="systemd", message="hermes-bridge.service: Start request repeated too quickly."))
        self.assertIn("Start request repeated too quickly", kept["message"])

    def test_byte_array_message_is_decoded(self):
        event = journal.convert(jentry(MESSAGE=list("Accepted publickey".encode())))
        self.assertIn("Accepted publickey", event["message"])

    def test_ipv6_source_is_extracted(self):
        event = journal.convert(jentry(message="Failed password for x from 2001:db8::1 port 22 ssh2"))
        self.assertEqual(event["source_ip"], "2001:db8::1")

    def test_collect_is_bounded_and_returns_the_last_consumed_cursor(self):
        lines = [json.dumps(jentry(cursor=f"c{i}", message="Failed password for a from 1.2.3.4 port 1")) for i in range(10)]
        events, cursor, scanned = journal.collect(iter(lines), max_scan=4)
        self.assertEqual((len(events), cursor, scanned), (4, "c3", 4))

    def test_collect_advances_the_cursor_past_filtered_entries(self):
        lines = [json.dumps(jentry(cursor="c1", ident="dockerd")), "garbage", json.dumps(jentry(cursor="c2", ident="dockerd"))]
        events, cursor, scanned = journal.collect(iter(lines))
        self.assertEqual((events, cursor, scanned), ([], "c2", 3))

    def test_collect_bounds_malformed_and_non_dict_lines(self):
        lines = ["garbage", "[]", '"text"'] + [json.dumps(jentry(cursor="c9"))] * 3
        events, cursor, scanned = journal.collect(iter(lines), max_scan=3)
        self.assertEqual((events, cursor, scanned), ([], None, 3))

    def test_out_of_range_timestamp_is_dropped_not_fatal(self):
        self.assertIsNone(journal.convert(jentry(micros=999999999999999999999)))
        lines = [json.dumps(jentry(cursor="c1", micros=999999999999999999999)),
                 json.dumps(jentry(cursor="c2", message="Failed password for a from 1.2.3.4 port 1"))]
        events, cursor, scanned = journal.collect(iter(lines))
        self.assertEqual((len(events), cursor, scanned), (1, "c2", 2))


class JournalMainTests(TmpCase):
    def run_main(self, entries):
        # Stamp "now": a fixed date would age out of the retention window.
        fresh = int(datetime.now(timezone.utc).timestamp() * 1_000_000)
        entries = [{**e, "__REALTIME_TIMESTAMP": str(fresh)} for e in entries]
        feed = self.dir / "feed.jsonl"
        feed.write_text("".join(json.dumps(e) + "\n" for e in entries))
        return quiet(journal.main, ["--inbox", str(self.inbox), "--cursor-file", str(self.dir / "cur"),
                                    "--input", str(feed)])

    def test_replay_writes_events_then_the_cursor_and_a_rerun_appends_nothing(self):
        entries = [jentry(cursor="c1", message="Failed password for a from 1.2.3.4 port 1"),
                   jentry(cursor="c2", message="Accepted publickey for ove from 1.2.3.5 port 2")]
        rc, out = self.run_main(entries)
        self.assertEqual(rc, 0)
        self.assertIn("appended=2 trimmed=0", out)
        self.assertEqual((self.dir / "cur").read_text().strip(), "c2")
        rc, out = self.run_main(entries)
        self.assertIn("appended=0", out)
        self.assertEqual(len(self.lines()), 2)

    def run_journalctl(self, entries, code, extra=()):
        fresh = int(datetime.now(timezone.utc).timestamp() * 1_000_000)
        entries = [{**e, "__REALTIME_TIMESTAMP": str(fresh)} for e in entries]
        proc = mock.Mock()
        proc.stdout = io.StringIO("".join(json.dumps(e) + "\n" for e in entries))
        proc.stderr = io.StringIO("boom")
        proc.wait.return_value = code
        with mock.patch.object(journal, "journal_lines", return_value=proc):
            rc_out = quiet(journal.main, ["--inbox", str(self.inbox), "--cursor-file", str(self.dir / "cur"), *extra])
        return rc_out, proc

    def test_partial_journalctl_failure_ingests_but_returns_1(self):
        (rc, out), _ = self.run_journalctl(
            [jentry(cursor="c1", message="Failed password for a from 1.2.3.4 port 1")], code=1)
        self.assertEqual(rc, 1)
        self.assertIn("::error::journalctl exited 1: boom", out)
        self.assertEqual(len(self.lines()), 1)
        self.assertFalse((self.dir / "cur").exists())  # cursor must not skip unemitted entries

    def test_collect_failure_terminates_and_waits_for_journalctl(self):
        proc = mock.Mock()
        proc.stdout = io.StringIO("")
        proc.stderr = io.StringIO("")
        proc.wait.return_value = -15
        with mock.patch.object(journal, "journal_lines", return_value=proc), \
                mock.patch.object(journal, "collect", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                journal.main(["--inbox", str(self.inbox), "--cursor-file", str(self.dir / "cur")])
        proc.terminate.assert_called_once()
        proc.wait.assert_called_once()

    def test_max_scan_termination_is_tolerated(self):
        entries = [jentry(cursor=f"c{i}", message="Failed password for a from 1.2.3.4 port 1") for i in range(3)]
        (rc, out), proc = self.run_journalctl(entries, code=-15, extra=["--max-scan", "2"])
        self.assertEqual(rc, 0)
        proc.terminate.assert_called_once()
        self.assertEqual(len(self.lines()), 2)

    def test_cursor_does_not_advance_when_the_inbox_write_fails(self):
        with mock.patch.object(journal.inbox_mod, "append_events", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.run_main([jentry(cursor="c9", message="Failed password for a from 1.2.3.4 port 1")])
        self.assertFalse((self.dir / "cur").exists())


class ActionsTests(TmpCase):
    def run_main(self, by_repo):
        feed = self.dir / "runs.json"
        feed.write_text(json.dumps(by_repo))
        return quiet(actions.main, ["--inbox", str(self.inbox), "--input", str(feed)])

    RUN = {"databaseId": 7, "workflowName": "Muse Review", "conclusion": "failure", "status": "completed",
           "headBranch": "docs/x", "headSha": "abc", "event": "pull_request", "attempt": 2,
           "updatedAt": "2026-12-19T16:25:10Z", "url": "https://example.invalid/r/7"}

    def test_completed_failure_becomes_an_estate_signal_event(self):
        event = actions.convert(self.RUN, "swcstudiospace/.github")
        self.assertEqual(event["workflow"], "Muse Review")
        self.assertEqual((event["org"], event["repo"], event["conclusion"]), ("swcstudiospace", ".github", "failure"))
        self.assertEqual(event["event_id"], "actions:swcstudiospace/.github:7:2")
        self.assertEqual(event["timestamp"], "2026-12-19T16:25:10.000000Z")

    def test_null_branch_is_omitted_from_event_and_message(self):
        event = actions.convert({**self.RUN, "headBranch": None}, "swcstudiospace/.github")
        self.assertNotIn("branch", event)
        self.assertEqual(event["message"], "Muse Review failure on swcstudiospace/.github")

    def test_unfinished_and_undated_runs_are_not_events(self):
        self.assertIsNone(actions.convert({**self.RUN, "status": "in_progress", "conclusion": ""}, "o/r"))
        self.assertIsNone(actions.convert({**self.RUN, "updatedAt": "never"}, "o/r"))
        self.assertIsNone(actions.convert({**self.RUN, "databaseId": None}, "o/r"))

    def test_replay_is_idempotent(self):
        run = {**self.RUN, "updatedAt": inbox.iso(datetime.now(timezone.utc))}  # inside retention whenever this runs
        rc, out = self.run_main({"o/r": [run]})
        self.assertIn("appended=1", out)
        rc, out = self.run_main({"o/r": [run]})
        self.assertIn("appended=0", out)
        self.assertEqual(len(self.lines()), 1)

    def test_one_unreachable_repo_is_reported_but_the_others_are_still_ingested(self):
        fresh = {**self.RUN, "updatedAt": inbox.iso(datetime.now(timezone.utc))}

        def fetch(repo, limit):
            if repo == "o/bad":
                raise RuntimeError("gh run list -R o/bad exited 1: boom")
            return [fresh]

        with mock.patch.object(actions, "fetch", fetch):
            rc, out = quiet(actions.main, ["--inbox", str(self.inbox), "--repos", "o/bad,o/good"])
        self.assertEqual(rc, 1)
        self.assertIn("::error::gh run list -R o/bad", out)
        self.assertEqual(len(self.lines()), 1)

    def test_no_repos_is_a_usage_error(self):
        rc, out = quiet(actions.main, ["--inbox", str(self.inbox)])
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
