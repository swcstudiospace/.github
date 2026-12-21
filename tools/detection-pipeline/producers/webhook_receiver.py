#!/usr/bin/env python3
"""GitHub organisation webhook -> evaluator inbox receiver (the GitHub-admin event source).

Listens on 127.0.0.1 behind nginx (deploy/nginx/detections-webhook.conf) and
accepts only `POST /github`. A delivery is written only when its
`X-Hub-Signature-256` is the HMAC-SHA256 of the raw body under the shared
secret, its event name is in ALLOWED_EVENTS and its delivery id has not been
written before. Each written delivery becomes ONE flat event
(docs/dac/event-schema.md) appended through inbox.append_events.

  webhook_receiver.py --port 8791 --secret-file /etc/detections-evaluator/github-webhook.secret \
      --inbox /var/lib/detections-evaluator/events.jsonl \
      --state-file /var/lib/detections-evaluator/github-webhook.deliveries

The secret, the signature and the body are never logged. The one line per
request is `status= outcome= event= delivery=`; the last two are filled in
only once the signature verified and both matched their expected shape.
Stdlib only.
"""

import argparse
import hashlib
import hmac
import json
import math
import re
import signal
import sys
import threading
from collections import deque
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import inbox as inbox_mod

SOURCE = "github_webhook"
ALLOWED_EVENTS = frozenset({
    "branch_protection_rule", "repository_ruleset", "repository", "deploy_key",
    "organization", "member", "membership", "team", "push", "public",
    "security_and_analysis", "secret_scanning_alert", "workflow_job", "workflow_run",
    "org_block", "repository_advisory",
})
MAX_BODY = 1024 * 1024
MAX_DEPTH = 4
MAX_KEYS = 200
MAX_STRING = 512
MAX_PATHS = 200
EXCLUDED_SUBTREE = "hook.config"  # the webhook's own URL and secret settings
REMEMBERED_DELIVERIES = 5000
EVENT_NAME = re.compile(r"[a-z_]{1,64}")
DELIVERY_ID = re.compile(r"[0-9A-Za-z-]{1,64}")

Scalar = str | int | float | bool


class Reply(NamedTuple):
    status: int
    outcome: str
    event: str = ""
    delivery: str = ""


def verify_signature(secret: bytes, body: bytes, header: str | None) -> bool:
    """True when `header` is `sha256=<hex HMAC-SHA256 of body under secret>`."""
    scheme, _, supplied = (header or "").partition("=")
    if scheme != "sha256":
        return False
    try:
        digest = bytes.fromhex(supplied)
    except ValueError:
        return False
    return hmac.compare_digest(hmac.new(secret, body, hashlib.sha256).digest(), digest)


def text(value: Any) -> str:
    return value[:MAX_STRING] if isinstance(value, str) else ""


def dig(payload: Mapping[str, Any], outer: str, inner: str) -> Any:
    node = payload.get(outer)
    return node.get(inner) if isinstance(node, dict) else None


def flatten(payload: Mapping[str, Any]) -> dict[str, Scalar]:
    """Scalar leaves keyed by dotted path, shallowest first so the key cap drops the deepest detail."""
    flat: dict[str, Scalar] = {}
    level: list[tuple[str, Mapping[str, Any]]] = [("", payload)]
    for _ in range(MAX_DEPTH):
        deeper: list[tuple[str, Mapping[str, Any]]] = []
        for prefix, node in level:
            for name, value in node.items():
                path = prefix + name
                if path == EXCLUDED_SUBTREE or path.startswith(EXCLUDED_SUBTREE + ".") or path in flat:
                    continue
                if isinstance(value, dict):
                    deeper.append((path + ".", value))
                elif isinstance(value, str):
                    flat[path] = value[:MAX_STRING]
                elif isinstance(value, (bool, int)) or (isinstance(value, float) and math.isfinite(value)):
                    flat[path] = value
                if len(flat) == MAX_KEYS:
                    return flat
        level = deeper
    return flat


def changed_paths(payload: Mapping[str, Any]) -> list[str]:
    """Distinct added, modified and removed paths of a push, in commit order, at most MAX_PATHS."""
    paths: dict[str, None] = {}
    commits = payload.get("commits")
    for commit in commits if isinstance(commits, list) else []:
        if not isinstance(commit, dict):
            continue
        for kind in ("added", "modified", "removed"):
            names = commit.get(kind)
            for name in names if isinstance(names, list) else []:
                if isinstance(name, str):
                    paths.setdefault(name)
                    if len(paths) == MAX_PATHS:
                        return list(paths)
    return list(paths)


def convert(event_name: str, delivery_id: str, payload: Mapping[str, Any], received: datetime) -> dict[str, Any]:
    """One verified delivery -> the flat inbox event. Derived keys win over flattened payload keys."""
    event: dict[str, Any] = {
        "source": SOURCE,
        "event": event_name,
        "action": text(payload.get("action")),
        "org": text(dig(payload, "organization", "login")),
        "repo": text(dig(payload, "repository", "full_name")),
        "actor": text(dig(payload, "sender", "login")),
        "timestamp": inbox_mod.iso(received),
        "event_id": f"github:{delivery_id}",
    }
    if event_name == "push":
        event["ref"] = text(payload.get("ref"))
        event["changed_paths"] = "\n".join(changed_paths(payload))
    for key, value in flatten(payload).items():
        event.setdefault(key, value)
    return event


class DeliveryLog:
    """The last `limit` written delivery ids, persisted so a restart still refuses a replay.

    The state file is append-only until it holds twice the limit, then it is
    rewritten to the remembered ids, so it never grows past 2 * limit lines.
    """

    def __init__(self, path: Path, limit: int = REMEMBERED_DELIVERIES) -> None:
        self.path = path
        self.limit = limit
        stored = path.read_text(encoding="utf-8").split() if path.exists() else []
        self.order: deque[str] = deque(stored[-limit:])
        self.ids = set(self.order)
        self.on_disk = len(stored)

    def __contains__(self, delivery_id: str) -> bool:
        return delivery_id in self.ids

    def add(self, delivery_id: str) -> None:
        if len(self.order) == self.limit:
            self.ids.discard(self.order.popleft())
        self.order.append(delivery_id)
        self.ids.add(delivery_id)
        if self.on_disk >= 2 * self.limit:
            inbox_mod.atomic_write(self.path, "".join(f"{known}\n" for known in self.order))
            self.on_disk = len(self.order)
        else:
            with open(self.path, "a", encoding="utf-8") as out:
                out.write(delivery_id + "\n")
            self.on_disk += 1


class Receiver:
    """Decides what one request does. No socket: `read` is whatever yields the body bytes."""

    def __init__(self, secret: bytes, inbox: Path, deliveries: DeliveryLog, retain_hours: float = 168) -> None:
        self.secret = secret
        self.inbox = inbox
        self.deliveries = deliveries
        self.retain_hours = retain_hours

    def handle(self, path: str, headers: Mapping[str, str], read: Callable[[int], bytes],
               now: datetime | None = None) -> Reply:
        if path != "/github":
            return Reply(404, "not_found")
        lowered = {name.lower(): value for name, value in headers.items()}
        declared = lowered.get("content-length", "").strip()
        if not (declared.isascii() and declared.isdigit()):
            return Reply(411, "length_required")
        # A longer digit string is over the cap whatever it says; int() is never fed an unbounded header.
        length = int(declared) if len(declared) <= len(str(MAX_BODY)) else MAX_BODY + 1
        if length > MAX_BODY:
            return Reply(413, "body_too_large")
        if lowered.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            return Reply(415, "unsupported_media_type")
        body = read(length)
        if len(body) != length:
            return Reply(400, "truncated_body")
        if not verify_signature(self.secret, body, lowered.get("x-hub-signature-256")):
            return Reply(401, "bad_signature")
        event_name = lowered.get("x-github-event", "")
        delivery = lowered.get("x-github-delivery", "")
        if not EVENT_NAME.fullmatch(event_name) or not DELIVERY_ID.fullmatch(delivery):
            return Reply(400, "bad_headers")
        if event_name == "ping":
            return Reply(200, "pong", event_name, delivery)
        if event_name not in ALLOWED_EVENTS:
            return Reply(202, "ignored", event_name, delivery)
        if delivery in self.deliveries:
            return Reply(200, "replayed", event_name, delivery)
        try:
            payload = json.loads(body)
        except (ValueError, RecursionError):
            return Reply(400, "invalid_json", event_name, delivery)
        if not isinstance(payload, dict):
            return Reply(400, "invalid_json", event_name, delivery)
        received = now or datetime.now(UTC)
        event = convert(event_name, delivery, payload, received)
        appended, _ = inbox_mod.append_events(self.inbox, [event], self.retain_hours, received)
        self.deliveries.add(delivery)
        return Reply(200, "written" if appended else "replayed", event_name, delivery)


def make_handler(receiver: Receiver) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "detections-webhook"
        sys_version = ""
        timeout = 15  # a stalled connection must not hold the single thread

        def do_POST(self) -> None:
            try:
                reply = receiver.handle(self.path, dict(self.headers.items()), self.rfile.read)
            except OSError as exc:  # inbox or state file not writable, or the body never arrived
                print(f"::error::{type(exc).__name__}: {exc}", flush=True)
                reply = Reply(500, "internal_error")
            body = (reply.outcome + "\n").encode()
            self.send_response(reply.status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            print(f"status={reply.status} outcome={reply.outcome} "
                  f"event={reply.event or '-'} delivery={reply.delivery or '-'}", flush=True)

        def log_request(self, code: int | str = "-", size: int | str = "-") -> None:
            """Replaced by the outcome line in do_POST."""

    return Handler


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--port", type=int, required=True, help="TCP port on 127.0.0.1")
    ap.add_argument("--secret-file", type=Path, required=True, help="file holding the webhook secret")
    ap.add_argument("--inbox", type=Path, required=True)
    ap.add_argument("--state-file", type=Path, required=True, help="bounded list of written delivery ids")
    ap.add_argument("--retain-hours", type=float, default=168)
    args = ap.parse_args(argv)
    try:
        secret = args.secret_file.read_bytes().strip()
    except OSError as exc:
        print(f"::error::cannot read --secret-file: {type(exc).__name__}: {exc}")
        return 2
    if not secret:
        print(f"::error::{args.secret_file} is empty: an empty secret would verify forged deliveries")
        return 2
    receiver = Receiver(secret, args.inbox, DeliveryLog(args.state_file), args.retain_hours)
    with HTTPServer(("127.0.0.1", args.port), make_handler(receiver)) as server:
        # Finish the delivery in hand before stopping; shutdown() has to come from another thread.
        signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=server.shutdown).start())
        print(f"listening on 127.0.0.1:{args.port}", flush=True)
        server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
