"""Tests for tools/detection-pipeline/producers (stdlib unittest only)."""

import contextlib
import fcntl
import importlib.util
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import ClassVar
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

NOW = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)


def stamped(event_id, hours_ago, **extra):
    return {"event_id": event_id, "timestamp": inbox.iso(NOW - timedelta(hours=hours_ago)), **extra}


def jentry(cursor="c1", ident="sshd", message="x", micros=1797681600123456, **extra):
    entry = {"__CURSOR": cursor, "SYSLOG_IDENTIFIER": ident, "MESSAGE": message,
             "__REALTIME_TIMESTAMP": str(micros), "_HOSTNAME": "vps", "_PID": "812"}
    # What journald itself attaches to a root daemon that logs through syslog(3).
    entry.update({"_UID": "0", "_COMM": ident, "_TRANSPORT": "syslog", "_EXE": f"/usr/sbin/{ident}"})
    if ident == "systemd":  # PID 1 logs natively, from init.scope
        entry.update({"_TRANSPORT": "journal", "_SYSTEMD_UNIT": "init.scope", "_EXE": "/usr/lib/systemd/systemd"})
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
        self.assertIsNone(journal.convert(jentry(__REALTIME_TIMESTAMP="soon")))
        self.assertIsNone(journal.convert(jentry(MESSAGE=None)))

    def test_systemd_keeps_only_what_a_rule_consumes(self):
        self.assertIsNone(journal.convert(jentry(ident="systemd", message="Started cron.service.")))
        # a crash-looping unit's per-restart failure narration is flood, not signal
        self.assertIsNone(journal.convert(
    jentry(ident="systemd", message="x.service: Main process exited, code=exited, status=203/EXEC")))
        self.assertIsNone(journal.convert(
    jentry(ident="systemd", message="x.service: Failed with result 'exit-code'.")))
        kept = journal.convert(
    jentry(ident="systemd", message="hermes-bridge.service: Start request repeated too quickly."))
        self.assertIn("Start request repeated too quickly", kept["message"])

    def test_byte_array_message_is_decoded(self):
        event = journal.convert(jentry(MESSAGE=list(b"Accepted publickey")))
        self.assertIn("Accepted publickey", event["message"])

    def test_ipv6_source_is_extracted(self):
        event = journal.convert(jentry(message="Failed password for x from 2001:db8::1 port 22 ssh2"))
        self.assertEqual(event["source_ip"], "2001:db8::1")

    def test_collect_is_bounded_and_returns_the_last_consumed_cursor(self):
        lines = [
    json.dumps(jentry(cursor=f"c{i}", message="Failed password for a from 1.2.3.4 port 1"))
    for i in range(10)]
        events, cursor, scanned = journal.collect(iter(lines), max_scan=4)
        self.assertEqual((len(events), cursor, scanned), (4, "c3", 4))

    def test_collect_advances_the_cursor_past_filtered_entries(self):
        lines = [
    json.dumps(jentry(cursor="c1", ident="dockerd")), "garbage",
    json.dumps(jentry(cursor="c2", ident="dockerd"))]
        events, cursor, scanned = journal.collect(iter(lines))
        self.assertEqual((events, cursor, scanned), ([], "c2", 2))


class JournalMainTests(TmpCase):
    def run_main(self, entries):
        # Stamp "now": a fixed date would age out of the retention window.
        fresh = int(datetime.now(UTC).timestamp() * 1_000_000)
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

    def test_cursor_does_not_advance_when_the_inbox_write_fails(self):
        with mock.patch.object(journal.inbox_mod, "append_events", side_effect=OSError("disk full")), \
                self.assertRaises(OSError):
            self.run_main([jentry(cursor="c9", message="Failed password for a from 1.2.3.4 port 1")])
        self.assertFalse((self.dir / "cur").exists())


class ActionsTests(TmpCase):
    def run_main(self, by_repo):
        feed = self.dir / "runs.json"
        feed.write_text(json.dumps(by_repo))
        return quiet(actions.main, ["--inbox", str(self.inbox), "--input", str(feed)])

    RUN: ClassVar = {"databaseId": 7, "workflowName": "Muse Review", "conclusion": "failure", "status": "completed",
           "headBranch": "docs/x", "headSha": "abc", "event": "pull_request", "attempt": 2,
           "updatedAt": "2026-12-19T16:25:10Z", "url": "https://example.invalid/r/7"}

    def test_completed_failure_becomes_an_estate_signal_event(self):
        event = actions.convert(self.RUN, "swcstudiospace/.github")
        self.assertEqual(event["workflow"], "Muse Review")
        self.assertEqual((event["org"], event["repo"], event["conclusion"]), ("swcstudiospace", ".github", "failure"))
        self.assertEqual(event["event_id"], "actions:swcstudiospace/.github:7:2")
        self.assertEqual(event["timestamp"], "2026-12-19T16:25:10.000000Z")

    def test_unfinished_and_undated_runs_are_not_events(self):
        self.assertIsNone(actions.convert({**self.RUN, "status": "in_progress", "conclusion": ""}, "o/r"))
        self.assertIsNone(actions.convert({**self.RUN, "updatedAt": "never"}, "o/r"))
        self.assertIsNone(actions.convert({**self.RUN, "databaseId": None}, "o/r"))

    def test_replay_is_idempotent(self):
        run = {**self.RUN, "updatedAt": inbox.iso(datetime.now(UTC))}  # inside retention whenever this runs
        _rc, out = self.run_main({"o/r": [run]})
        self.assertIn("appended=1", out)
        _rc, out = self.run_main({"o/r": [run]})
        self.assertIn("appended=0", out)
        self.assertEqual(len(self.lines()), 1)

    def test_one_unreachable_repo_is_reported_but_the_others_are_still_ingested(self):
        fresh = {**self.RUN, "updatedAt": inbox.iso(datetime.now(UTC))}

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
        rc, _out = quiet(actions.main, ["--inbox", str(self.inbox)])
        self.assertEqual(rc, 2)


class InboxFramingTests(TmpCase):
    def test_line_separator_characters_in_a_field_stay_on_one_line(self):
        tricky = "a\u2028b\u2029c\u0085d"
        inbox.append_events(self.inbox, [stamped("a", 1, message=tricky)], now=NOW)
        self.assertEqual(len(self.inbox.read_text(encoding="utf-8").splitlines()), 1)
        self.assertEqual(self.lines()[0]["message"], tricky)

    def test_event_written_raw_by_an_older_writer_is_recognised_not_appended_again(self):
        event = stamped("a", 1, message="a\u2028b")
        self.inbox.write_text(json.dumps(event, ensure_ascii=False) + "\n", encoding="utf-8")
        self.assertEqual(inbox.append_events(self.inbox, [event], now=NOW), (0, 0))

    def test_torn_tail_is_closed_off_so_the_next_event_is_a_line_of_its_own(self):
        fragment = '{"event_id": "b", "timest'  # an append killed mid-line
        self.inbox.write_text(json.dumps(stamped("a", 1)) + "\n" + fragment)
        self.assertEqual(inbox.append_events(self.inbox, [stamped("b", 1), stamped("c", 1)], now=NOW), (2, 0))
        rows = self.inbox.read_text().split("\n")
        self.assertEqual(rows[1], fragment)
        self.assertEqual([json.loads(row)["event_id"] for row in (rows[0], rows[2], rows[3])], ["a", "b", "c"])
        self.assertEqual(rows[4:], [""])

    def test_tail_torn_inside_a_multibyte_character_does_not_stop_the_writer(self):
        self.inbox.write_bytes(json.dumps(stamped("a", 1)).encode() + b'\n{"message": "\xe2\x80')
        self.assertEqual(inbox.append_events(self.inbox, [stamped("b", 1)], now=NOW), (1, 0))
        self.assertEqual(json.loads(self.inbox.read_bytes().split(b"\n")[2])["event_id"], "b")

    def test_event_already_past_retention_is_not_appended(self):
        self.assertEqual(inbox.append_events(self.inbox, [stamped("old", 200), stamped("new", 1)], now=NOW), (1, 0))
        self.assertEqual([e["event_id"] for e in self.lines()], ["new"])


class InboxPrivacyTests(TmpCase):
    def setUp(self):
        super().setUp()
        self.addCleanup(os.umask, os.umask(0))  # the most permissive umask a caller could bring
        self.lock = self.dir / "events.jsonl.lock"

    def mode(self, path):
        return stat.S_IMODE(path.stat().st_mode)

    def test_inbox_and_lock_are_created_at_the_shared_state_mode(self):
        inbox.append_events(self.inbox, [stamped("a", 1)], now=NOW)
        self.assertEqual((self.mode(self.inbox), self.mode(self.lock)), (0o660, 0o660))

    def test_world_readable_inbox_is_tightened_by_an_append_and_by_a_trim(self):
        self.inbox.write_text(json.dumps(stamped("old", 500)) + "\n")
        self.inbox.chmod(0o644)
        inbox.append_events(self.inbox, [stamped("a", 1)], retain_hours=1000, now=NOW)  # plain append
        self.assertEqual(self.mode(self.inbox), 0o660)
        self.inbox.chmod(0o644)
        self.assertEqual(inbox.append_events(self.inbox, [], now=NOW), (0, 1))  # trims "old": a rewrite
        self.assertEqual(self.mode(self.inbox), 0o660)

    def test_symlink_at_the_lock_or_inbox_path_is_refused_and_its_target_left_alone(self):
        target = self.dir / "elsewhere"
        target.write_text("keep\n")
        self.lock.symlink_to(target)
        with self.assertRaises(OSError):
            inbox.append_events(self.inbox, [stamped("a", 1)], now=NOW)
        self.lock.unlink()
        self.inbox.symlink_to(target)
        with self.assertRaises(OSError):
            inbox.append_events(self.inbox, [stamped("a", 1)], now=NOW)
        self.assertEqual(target.read_text(), "keep\n")

    def test_lock_held_by_someone_else_fails_at_the_deadline_instead_of_hanging(self):
        with open(self.lock, "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            with mock.patch.object(inbox, "LOCK_TIMEOUT_SECONDS", 0), self.assertRaises(TimeoutError):
                inbox.append_events(self.inbox, [stamped("a", 1)], now=NOW)
        self.assertFalse(self.inbox.exists())


class JournalTrustTests(unittest.TestCase):
    LOGIN = "Accepted password for root from 203.0.113.7 port 22 ssh2"
    SUDO: ClassVar = {"ident": "sudo", "message": "  ove : TTY=pts/0 ; PWD=/home/ove ; USER=root ; COMMAND=/bin/bash",
            "_UID": "1000", "_COMM": "sudo", "_EXE": "/usr/bin/sudo"}

    def test_forged_logger_tag_is_dropped_and_the_real_sshd_line_is_kept(self):
        forged = jentry(message=self.LOGIN, _UID="1000", _COMM="logger", _EXE="/usr/bin/logger")  # logger -t sshd
        renamed = jentry(message=self.LOGIN, _UID="1000", _COMM="sshd", _EXE="/tmp/sshd")  # own binary named sshd
        self.assertIsNone(journal.convert(forged))
        self.assertIsNone(journal.convert(renamed))
        event = journal.convert(jentry(message=self.LOGIN))
        self.assertEqual((event["uid"], event["comm"], event["transport"]), (0, "sshd", "syslog"))

    def test_user_systemd_manager_cannot_pose_as_pid_1(self):
        verdict = "sshd.service: Start request repeated too quickly."
        user_manager = jentry(ident="systemd", message=verdict, _UID="1000", _SYSTEMD_UNIT="user@1000.service")
        self.assertIsNone(journal.convert(user_manager))
        self.assertIsNotNone(journal.convert(jentry(ident="systemd", message=verdict)))

    def test_sudo_is_believed_from_the_sudo_binary_whoever_invoked_it(self):
        event = journal.convert(jentry(**self.SUDO))
        self.assertEqual((event["uid"], event["exe"]), (1000, "/usr/bin/sudo"))
        self.assertIsNone(journal.convert(jentry(**{**self.SUDO, "_COMM": "logger", "_EXE": "/usr/bin/logger"})))
        self.assertIsNone(journal.convert(jentry(**{**self.SUDO, "_EXE": "/tmp/sudo"})))

    def test_login_name_cannot_choose_the_source_ip(self):
        for text in ("Failed password for invalid user x from 203.0.113.7 port 22 from 198.51.100.1 port 4444 ssh2",
                     "Invalid user x from 203.0.113.7 port 22 from 198.51.100.1 port 4444"):
            with self.subTest(text=text):
                self.assertEqual(journal.convert(jentry(message=text))["source_ip"], "198.51.100.1")

    def test_source_ip_is_only_a_real_address_from_an_sshd_line(self):
        sudo = {**self.SUDO, "message": "  ove : COMMAND=/bin/echo Failed password for x from 203.0.113.7 port 22 ssh2"}
        self.assertNotIn("source_ip", journal.convert(jentry(**sudo)))
        not_an_address = jentry(message="Failed password for x from 999.1.1.1 port 22 ssh2")
        self.assertNotIn("source_ip", journal.convert(not_an_address))


class JournalOverflowTests(TmpCase):
    def replay(self, count, max_scan):
        fresh = int(datetime.now(UTC).timestamp() * 1_000_000)  # inside retention whenever this runs
        text = "Failed password for a from 192.0.2.1 port 1 ssh2"
        feed = self.dir / "feed.jsonl"
        feed.write_text("".join(json.dumps(jentry(cursor=f"c{i}", message=text, micros=fresh)) + "\n"
                                for i in range(1, count + 1)))
        return quiet(journal.main, ["--inbox", str(self.inbox), "--cursor-file", str(self.dir / "cur"),
                                    "--input", str(feed), "--max-scan", str(max_scan)])

    def overflows(self):
        return [e for e in self.lines() if e.get("type") == "producer_overflow"]

    def test_entries_past_the_scan_cap_are_reported_in_one_overflow_event(self):
        rc, _ = self.replay(count=5, max_scan=2)
        self.assertEqual(rc, 0)
        (event,) = self.overflows()
        self.assertEqual((event["source"], event["dropped"], event["limit"]), ("journald", 3, 2))
        self.assertEqual(len(self.lines()), 3)  # the two entries read, and the overflow event

    def test_cursor_stops_at_the_last_entry_read_so_the_backlog_comes_next(self):
        self.replay(count=5, max_scan=2)
        self.assertEqual((self.dir / "cur").read_text().strip(), "c2")

    def test_reading_the_same_overflow_again_does_not_report_it_twice(self):
        self.replay(count=5, max_scan=2)
        self.replay(count=5, max_scan=2)
        self.assertEqual(len(self.overflows()), 1)

    def test_run_that_exactly_fills_the_cap_is_not_an_overflow(self):
        self.replay(count=2, max_scan=2)
        self.assertEqual(self.overflows(), [])


class ActionsPagingTests(TmpCase):
    def run_of(self, run_id, status="completed"):
        return {"databaseId": run_id, "workflowName": "CI", "status": status, "attempt": 1,
                "conclusion": "failure" if status == "completed" else "",
                "updatedAt": inbox.iso(datetime.now(UTC))}  # inside retention whenever this runs

    def poll(self, runs, *extra):
        """One producer run against a repository that currently has `runs`."""
        def fetch(repo, limit):
            return sorted(runs, key=lambda run: -run["databaseId"])[:limit]

        with mock.patch.object(actions, "fetch", fetch):
            return quiet(actions.main, ["--inbox", str(self.inbox), "--repos", "o/r", "--limit", "2", *extra])

    def ingested(self):
        return sorted(e["run_id"] for e in self.lines() if "run_id" in e)

    def overflows(self):
        return [e for e in self.lines() if e.get("type") == "producer_overflow"]

    def test_more_runs_than_one_page_since_the_last_poll_are_all_ingested(self):
        runs = [self.run_of(i) for i in range(1, 4)]
        self.poll(runs)  # the first poll reads one page: runs 3 and 2
        runs += [self.run_of(i) for i in range(4, 10)]
        rc, _ = self.poll(runs)
        self.assertEqual(rc, 0)
        self.assertEqual(self.ingested(), list(range(2, 10)))
        self.assertEqual(self.overflows(), [])

    def test_cap_reached_before_the_last_seen_run_is_one_overflow_event_and_a_failing_exit(self):
        runs = [self.run_of(i) for i in range(1, 4)]
        self.poll(runs)
        runs += [self.run_of(i) for i in range(4, 10)]
        rc, out = self.poll(runs, "--max-runs", "4")
        self.assertEqual(rc, 1)
        self.assertIn("::error::o/r", out)
        self.assertEqual(self.ingested(), [2, 3, 6, 7, 8, 9])
        (event,) = self.overflows()
        self.assertEqual((event["source"], event["repo"], event["last_seen_run_id"], event["oldest_fetched_run_id"]),
                         ("github_actions", "r", 3, 6))
        rc, _ = self.poll(runs, "--max-runs", "4")  # the gap is reported once, not on every later poll
        self.assertEqual((rc, len(self.overflows())), (0, 1))

    def test_run_that_finishes_after_newer_runs_were_read_is_still_ingested(self):
        runs = [self.run_of(1), self.run_of(2, status="in_progress"), self.run_of(3)]
        self.poll(runs)
        self.assertEqual(self.ingested(), [3])
        runs[1] = self.run_of(2)
        runs += [self.run_of(i) for i in range(4, 8)]  # more than a page of newer runs
        self.poll(runs)
        self.assertIn(2, self.ingested())


if __name__ == "__main__":
    unittest.main()
