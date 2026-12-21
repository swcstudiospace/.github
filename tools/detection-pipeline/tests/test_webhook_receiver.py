"""Tests for tools/detection-pipeline/producers/webhook_receiver.py (stdlib unittest only)."""

import hashlib
import hmac
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

PRODUCERS = Path(__file__).resolve().parent.parent / "producers"
sys.path.insert(0, str(PRODUCERS))


def load(name):
    spec = importlib.util.spec_from_file_location(name, PRODUCERS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


webhook = load("webhook_receiver")

SECRET = b"s3cret-for-tests"
NOW = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
PAYLOAD = {
    "action": "deleted",
    "organization": {"login": "acme"},
    "repository": {"full_name": "acme/api", "private": True},
    "sender": {"login": "mallory", "id": 7},
}


def sign(body: bytes, secret: bytes = SECRET) -> str:
    return "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()


def convert(payload, event="repository"):
    return webhook.convert(event, "d-1", payload, NOW)


class ReceiverCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.inbox = self.dir / "events.jsonl"
        self.state = self.dir / "github-webhook.deliveries"
        self.receiver = self.build()

    def build(self):
        return webhook.Receiver(SECRET, self.inbox, webhook.DeliveryLog(self.state))

    def post(self, body: bytes, event="repository", delivery="d-1", headers=None):
        """Deliver `body` correctly signed; `headers` overrides a header, None removes it."""
        sent = {
            "Content-Type": "application/json",
            "Content-Length": str(len(body)),
            "X-GitHub-Event": event,
            "X-GitHub-Delivery": delivery,
            "X-Hub-Signature-256": sign(body),
        }
        sent.update(headers or {})
        sent = {name: value for name, value in sent.items() if value is not None}
        return self.receiver.handle("/github", sent, io.BytesIO(body).read, NOW)

    def deliver(self, payload, **kwargs):
        return self.post(json.dumps(payload).encode(), **kwargs)

    def lines(self):
        if not self.inbox.exists():
            return []
        return [json.loads(line) for line in self.inbox.read_text().splitlines()]


class SignatureTests(unittest.TestCase):
    def test_only_the_hmac_of_the_exact_body_under_the_secret_verifies(self):
        body = b'{"action":"created"}'
        self.assertTrue(webhook.verify_signature(SECRET, body, sign(body)))
        self.assertFalse(webhook.verify_signature(SECRET, body + b" ", sign(body)))
        self.assertFalse(webhook.verify_signature(b"another-secret", body, sign(body)))

    def test_absent_or_malformed_signature_header_never_verifies(self):
        body = b"{}"
        digest = sign(body).removeprefix("sha256=")
        for header in (None, "", digest, "sha1=" + digest, "sha256=not-hex", "sha256=\u00e9"):
            with self.subTest(header=header):
                self.assertFalse(webhook.verify_signature(SECRET, body, header))


class DeliveryTests(ReceiverCase):
    def test_valid_signature_writes_one_event_with_the_contract_keys(self):
        reply = self.deliver(PAYLOAD, event="repository", delivery="72d3162e-cc78-11e3-81ab-4c9367dc0958")
        self.assertEqual((reply.status, reply.outcome), (200, "written"))
        self.assertEqual(self.lines(), [{
            "source": "github_webhook",
            "event": "repository",
            "action": "deleted",
            "org": "acme",
            "repo": "acme/api",
            "actor": "mallory",
            "timestamp": "2026-12-19T12:00:00.000000Z",
            "event_id": "github:72d3162e-cc78-11e3-81ab-4c9367dc0958",
            "organization.login": "acme",
            "repository.full_name": "acme/api",
            "repository.private": True,
            "sender.login": "mallory",
            "sender.id": 7,
        }])

    def test_wrong_signature_is_refused_and_writes_nothing(self):
        body = json.dumps(PAYLOAD).encode()
        reply = self.post(body, headers={"X-Hub-Signature-256": sign(body, b"not-the-secret")})
        self.assertEqual(reply.status, 401)
        self.assertEqual(self.lines(), [])

    def test_missing_signature_is_refused_and_writes_nothing(self):
        reply = self.deliver(PAYLOAD, headers={"X-Hub-Signature-256": None})
        self.assertEqual(reply.status, 401)
        self.assertEqual(self.lines(), [])

    def test_replayed_delivery_answers_200_and_writes_nothing(self):
        self.deliver(PAYLOAD, delivery="d-7")
        reply = self.deliver(PAYLOAD, delivery="d-7")
        self.assertEqual((reply.status, reply.outcome), (200, "replayed"))
        self.assertEqual(len(self.lines()), 1)

    def test_replay_is_refused_after_a_restart_even_when_the_event_has_left_the_inbox(self):
        self.deliver(PAYLOAD, delivery="d-7")
        self.inbox.unlink()
        self.receiver = self.build()
        reply = self.deliver(PAYLOAD, delivery="d-7")
        self.assertEqual((reply.status, reply.outcome), (200, "replayed"))
        self.assertFalse(self.inbox.exists())

    def test_ping_answers_200_and_writes_nothing(self):
        reply = self.deliver({"zen": "Keep it logically awesome.", "hook_id": 1}, event="ping")
        self.assertEqual(reply.status, 200)
        self.assertEqual(self.lines(), [])

    def test_event_outside_the_allowlist_answers_202_and_writes_nothing(self):
        reply = self.deliver(PAYLOAD, event="issues")
        self.assertEqual(reply.status, 202)
        self.assertEqual(self.lines(), [])

    def test_signed_body_that_is_not_a_json_object_is_refused_and_writes_nothing(self):
        for body in (b"not json", b"[1, 2]"):
            with self.subTest(body=body):
                self.assertEqual(self.post(body).status, 400)
        self.assertEqual(self.lines(), [])

    def test_body_over_the_cap_is_refused_without_being_read(self):
        def read(_size):
            self.fail("an oversized body must not be read")

        headers = {"Content-Type": "application/json", "Content-Length": str(webhook.MAX_BODY + 1)}
        self.assertEqual(self.receiver.handle("/github", headers, read, NOW).status, 413)
        self.assertEqual(self.lines(), [])

    def test_content_type_other_than_json_is_refused(self):
        reply = self.deliver(PAYLOAD, headers={"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(reply.status, 415)
        self.assertEqual(self.lines(), [])

    def test_any_path_but_github_is_not_found(self):
        body = json.dumps(PAYLOAD).encode()
        headers = {"Content-Type": "application/json", "Content-Length": str(len(body)),
                   "X-GitHub-Event": "repository", "X-GitHub-Delivery": "d-1", "X-Hub-Signature-256": sign(body)}
        self.assertEqual(self.receiver.handle("/github/extra", headers, io.BytesIO(body).read, NOW).status, 404)
        self.assertEqual(self.lines(), [])

    def test_lower_case_header_names_are_accepted(self):
        body = json.dumps(PAYLOAD).encode()
        headers = {"content-type": "application/json", "content-length": str(len(body)),
                   "x-github-event": "repository", "x-github-delivery": "d-1", "x-hub-signature-256": sign(body)}
        self.assertEqual(self.receiver.handle("/github", headers, io.BytesIO(body).read, NOW).status, 200)
        self.assertEqual(len(self.lines()), 1)


class DeliveryLogTests(ReceiverCase):
    def test_only_the_newest_ids_are_remembered_and_the_state_file_stays_bounded(self):
        log = webhook.DeliveryLog(self.state, limit=3)
        for number in range(10):
            log.add(f"d-{number}")
        self.assertNotIn("d-6", log)
        self.assertIn("d-7", log)
        self.assertLessEqual(len(self.state.read_text().split()), 6)
        reloaded = webhook.DeliveryLog(self.state, limit=3)
        self.assertEqual([f"d-{n}" in reloaded for n in (6, 7, 8, 9)], [False, True, True, True])


class ConvertTests(unittest.TestCase):
    def test_flattening_stops_at_depth_four_and_skips_arrays_and_nulls(self):
        event = convert({"a": {"b": {"c": {"d": 1, "e": {"f": 2}}}}, "topics": ["x"], "homepage": None})
        self.assertEqual(event["a.b.c.d"], 1)
        self.assertEqual([key for key in event if key.startswith(("a.b.c.e", "topics", "homepage"))], [])

    def test_key_cap_keeps_200_payload_keys_shallowest_first(self):
        event = convert({"nested": {"leaf": 1}, **{f"k{i}": i for i in range(250)}})
        self.assertEqual(sum(key.startswith("k") for key in event), 200)
        self.assertNotIn("nested.leaf", event)

    def test_nothing_under_hook_config_is_written(self):
        event = convert({"hook": {"id": 7, "config": {"secret": "s", "url": "https://example.test"}},
                         "hook.config.secret": "s"}, event="organization")
        self.assertEqual(event["hook.id"], 7)
        self.assertEqual([key for key in event if key.startswith("hook.config")], [])

    def test_payload_keys_never_overwrite_the_derived_keys(self):
        forged = dict.fromkeys(("source", "event", "org", "repo", "actor", "timestamp", "event_id"), "forged")
        event = convert({**forged, "action": 7}, event="member")
        self.assertEqual(event, {
            "source": "github_webhook", "event": "member", "action": "", "org": "", "repo": "", "actor": "",
            "timestamp": "2026-12-19T12:00:00.000000Z", "event_id": "github:d-1",
        })

    def test_strings_are_truncated_to_512_characters(self):
        self.assertEqual(len(convert({"description": "x" * 600})["description"]), 512)

    def test_push_carries_ref_and_the_distinct_changed_paths_of_all_commits(self):
        event = convert({
            "ref": "refs/heads/main",
            "changed_paths": "forged",
            "commits": [
                {"added": ["a.py"], "modified": [".github/workflows/ci.yml"], "removed": []},
                {"added": [], "modified": ["a.py"], "removed": ["old.txt"]},
            ],
        }, event="push")
        self.assertEqual(event["ref"], "refs/heads/main")
        self.assertEqual(event["changed_paths"], "a.py\n.github/workflows/ci.yml\nold.txt")

    def test_push_changed_paths_stop_at_200_paths(self):
        event = convert({"ref": "refs/heads/main", "commits": [{"added": [f"f{i}" for i in range(300)]}]},
                        event="push")
        paths = event["changed_paths"].split("\n")
        self.assertEqual((len(paths), paths[-1]), (200, "f199"))

    def test_events_other_than_push_have_no_changed_paths(self):
        self.assertNotIn("changed_paths", convert({"commits": [{"added": ["a.py"]}]}))


if __name__ == "__main__":
    unittest.main()
