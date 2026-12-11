#!/usr/bin/env python3
"""Tests for the Substrate snapshot generator + validator (W3b).

Covers: positive generation from fixture sources, allowlist
rejection, credential-shaped rejection, hash tamper detection,
staleness failure, and consumer-shape compatibility with the
PR #506 boot pipeline consumer (ultrathink src/ship/boot/pipeline.ts
+ fixtures/substrate-snapshot.json on wave3/boot-pipeline).

The consumer's field expectations, extracted from that code:
  - snapshot.repo (string) must equal the reviewed repo, else throw;
  - snapshot.generatedAt (string) must Date.parse, else throw;
  - age = floor((now - generatedAt)/1000) must be <=
    tools.substrate.maxAgeSeconds, else throw (stale);
  - the extract embeds decisions / conventions /
    priorReviewOutcomes verbatim (each defaulting to [] when absent).
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ACTION = Path(__file__).resolve().parents[1]
FIXTURES = ACTION / "fixtures" / "sources"
REPO = "acme/widgets"
STAMP = "2026-12-11T00:00:00Z"


def run(script, *args):
    return subprocess.run(
        [sys.executable, str(ACTION / script), *args],
        capture_output=True, text=True)


def generate(sources, stamp=STAMP):
    out = Path(tempfile.mkdtemp()) / "snapshot.json"
    res = run("generate.py", "--repo", REPO, "--sources", str(sources),
              "--out", str(out), "--generated-at", stamp)
    return res, out


def validate(path, now=None, max_age=86400):
    args = ["--snapshot", str(path), "--repo", REPO,
            "--max-age-seconds", str(max_age)]
    if now:
        args += ["--now", now]
    return run("validate.py", *args)


def make_sources(files):
    d = Path(tempfile.mkdtemp())
    for name, text in files.items():
        (d / name).write_text(text, encoding="utf-8")
    return d


class SnapshotTests(unittest.TestCase):
    def test_positive_generation_and_validation(self):
        res, out = generate(FIXTURES)
        self.assertEqual(res.returncode, 0, res.stderr)
        snap = json.loads(out.read_text())
        self.assertEqual(snap["decisions"][0]["content"],
                         "Use bun test for the ship suites")
        self.assertEqual(snap["conventions"][0]["content"],
                         "Tabs, SPDX header on every source file")
        self.assertEqual(snap["priorReviewOutcomes"][0]["pr"], 41)
        v = validate(out, now="2026-12-11T01:00:00Z")
        self.assertEqual(v.returncode, 0, v.stderr)

    def test_consumer_shape_compatibility(self):
        """Assertions mirroring PR #506 pipeline.ts stage 5 exactly."""
        res, out = generate(FIXTURES)
        self.assertEqual(res.returncode, 0, res.stderr)
        snap = json.loads(out.read_text())
        # repo: string equality against the reviewed repo
        self.assertIsInstance(snap["repo"], str)
        self.assertEqual(snap["repo"], REPO)
        # generatedAt: string that parses as a date
        self.assertIsInstance(snap["generatedAt"], str)
        from datetime import datetime
        parsed = datetime.fromisoformat(
            snap["generatedAt"].replace("Z", "+00:00"))
        self.assertIsNotNone(parsed)
        # the three arrays the consumer stringifies into the extract
        for field in ("decisions", "conventions", "priorReviewOutcomes"):
            self.assertIsInstance(snap[field], list, field)
        # consumer age arithmetic: ageSeconds <= maxAgeSeconds passes
        age = int((datetime.fromisoformat("2026-12-11T01:00:00+00:00")
                   - parsed).total_seconds())
        self.assertLessEqual(age, 86400)
        # contentHash is additive: the consumer ignores unknown keys
        self.assertEqual(len(snap["contentHash"]), 64)

    def test_allowlist_rejection(self):
        src = make_sources({"bad.json": json.dumps(
            [{"type": "chat-log", "content": "hello",
              "source": "x"}])})
        res, _ = generate(src)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("chat-log", res.stderr)
        self.assertIn("allowlist", res.stderr)

    def test_credential_shaped_rejection(self):
        src = make_sources({"leak.json": json.dumps(
            [{"type": "decision",
              "content": "deploy with token ghp_0123456789abcdef",
              "source": "x"}])})
        res, _ = generate(src)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("credential-shaped", res.stderr)
        self.assertIn("leak.json", res.stderr)

    def test_hash_tamper_detection(self):
        res, out = generate(FIXTURES)
        self.assertEqual(res.returncode, 0, res.stderr)
        snap = json.loads(out.read_text())
        snap["decisions"][0]["content"] = "tampered decision"
        out.write_text(json.dumps(snap), encoding="utf-8")
        v = validate(out, now="2026-12-11T01:00:00Z")
        self.assertNotEqual(v.returncode, 0)
        self.assertIn("contentHash mismatch", v.stderr)

    def test_staleness_fails_loudly(self):
        res, out = generate(FIXTURES)
        self.assertEqual(res.returncode, 0, res.stderr)
        v = validate(out, now="2026-12-13T00:00:01Z")
        self.assertNotEqual(v.returncode, 0)
        self.assertIn("STALE", v.stderr)
        self.assertIn("age 172801s", v.stderr)

    def test_repo_mismatch_rejected(self):
        res, out = generate(FIXTURES)
        self.assertEqual(res.returncode, 0, res.stderr)
        v = run("validate.py", "--snapshot", str(out),
                "--repo", "acme/other", "--max-age-seconds", "86400",
                "--now", "2026-12-11T01:00:00Z")
        self.assertNotEqual(v.returncode, 0)
        self.assertIn("repo mismatch", v.stderr)


if __name__ == "__main__":
    unittest.main()
