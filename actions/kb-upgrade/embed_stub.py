#!/usr/bin/env python3
"""TEST-ONLY embed stub for the kb-upgrade adoption test.

*** NOT A PRODUCTION EMBEDDING ENDPOINT. ***
This server exists so the kb-upgrade trigger/storage/pointer mechanics
can be proven end to end in a scratch repository (kb-adoption-scratch)
without a runner-reachable production embedding path (SPE-48135). Its
vectors are DETERMINISTIC PSEUDO-EMBEDDINGS derived from the SHA-256 of
the input text: stable across runs (so equivalence checks behave), but
semantically meaningless. kb_upgrade.py refuses to start it unless the
target repository name contains "scratch" (KB_STUB_FORBIDDEN), and
production configuration never points at it: production resolves the
endpoint from the env var named by config/tools/kb.json
(literals.embedUrlEnv) and fails visibly with KB_EMBED_UNREACHABLE when
that endpoint is unset or unreachable.

Shape: POST /v1/embeddings {"input": str | [str, ...]} ->
{"data": [{"embedding": [384 floats], "index": i}, ...],
 "model": "TEST-ONLY-STUB"}
GET /health -> {"ok": true, "stub": true}
384 dimensions matches BAAI/bge-small-en-v1.5, the production model.

Usage: embed_stub.py [--host 127.0.0.1] [--port 0]
Prints "KB_EMBED_STUB_PORT <port>" on stdout once listening.
Stdlib only.
"""
import hashlib
import json
import math
import struct
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DIMENSIONS = 384
MODEL_NAME = "TEST-ONLY-STUB"


def vector_for(text):
    """Deterministic pseudo-embedding: SHA-256 expansion, L2-normalised."""
    raw = b""
    counter = 0
    while len(raw) < DIMENSIONS * 4:
        raw += hashlib.sha256(f"{counter}:{text}".encode("utf-8")).digest()
        counter += 1
    values = []
    for i in range(DIMENSIONS):
        (word,) = struct.unpack_from(">I", raw, i * 4)
        values.append(word / 0x80000000 - 1.0)
    norm = math.sqrt(sum(v * v for v in values)) or 1.0
    return [v / norm for v in values]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep the run log clean
        pass

    def _send_json(self, code, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/health", "/info"):
            self._send_json(200, {"ok": True, "stub": True, "model": MODEL_NAME})
        else:
            self._send_json(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/v1/embeddings":
            self._send_json(404, {"error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
            payload = json.loads(self.rfile.read(length) or b"{}")
            inputs = payload.get("input")
            if isinstance(inputs, str):
                inputs = [inputs]
            if not isinstance(inputs, list) or not all(
                    isinstance(t, str) for t in inputs):
                raise ValueError("input must be a string or list of strings")
        except (ValueError, json.JSONDecodeError) as exc:
            self._send_json(400, {"error": f"bad request: {exc}"})
            return
        data = [{"embedding": vector_for(text), "index": i}
                for i, text in enumerate(inputs)]
        self._send_json(200, {"data": data, "model": MODEL_NAME})


def main(argv):
    host, port = "127.0.0.1", 0
    args = list(argv)
    while args:
        flag = args.pop(0)
        if flag == "--host":
            host = args.pop(0)
        elif flag == "--port":
            port = int(args.pop(0))
        else:
            print(f"embed_stub: unknown argument {flag!r}", file=sys.stderr)
            return 2
    server = ThreadingHTTPServer((host, port), Handler)
    print(f"KB_EMBED_STUB_PORT {server.server_address[1]}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
