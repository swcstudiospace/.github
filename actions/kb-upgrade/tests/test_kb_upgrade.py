#!/usr/bin/env python3
"""Tests for the kb-upgrade orchestrator + TEST-ONLY embed stub.

Run: python3 -m unittest discover -s actions/kb-upgrade/tests -v
     (or python3 actions/kb-upgrade/tests/test_kb_upgrade.py)
Stdlib only; git tests build a real temp repository.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ACTION = HERE.parent
sys.path.insert(0, str(ACTION))
import kb_upgrade as kb  # noqa: E402
import embed_stub  # noqa: E402

REPO_ROOT = ACTION.parent.parent
REAL_CONFIG = REPO_ROOT / "config" / "tools" / "kb.json"


def write_config(tmp, mutate=None):
    fragment = json.loads(REAL_CONFIG.read_text())
    if mutate:
        mutate(fragment)
    path = Path(tmp) / "kb.json"
    path.write_text(json.dumps(fragment))
    return path


class ConfigTests(unittest.TestCase):
    def test_real_config_loads(self):
        upgrade, literals = kb.load_upgrade_config(REAL_CONFIG)
        self.assertEqual(upgrade["participation"], "on-merge-to-main")
        self.assertEqual(upgrade["releaseTag"], "kb-generations")
        self.assertEqual(upgrade["retainedGenerations"], 5)
        self.assertEqual(upgrade["oversizeFraction"], 0.35)
        self.assertEqual(
            upgrade["reconciliation"]["maxMergesBetweenReconciliations"], 50)
        self.assertEqual(literals["embedUrlEnv"],
                         "ULTRATHINK_SUBSTRATE_EMBED_URL")
        self.assertEqual(len(upgrade["updaterRef"]), 40)

    def test_missing_upgrade_object_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_config(tmp, lambda f: f["literals"].pop("upgrade"))
            with self.assertRaises(kb.KbError) as ctx:
                kb.load_upgrade_config(path)
            self.assertEqual(ctx.exception.code, "KB_CONFIG_MISSING_KEY")
            self.assertIn("literals.upgrade", ctx.exception.message)

    def test_missing_nested_key_names_the_key(self):
        def mutate(fragment):
            del fragment["literals"]["upgrade"]["reconciliation"][
                "maxDaysBetweenReconciliations"]
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(kb.KbError) as ctx:
                kb.load_upgrade_config(write_config(tmp, mutate))
            self.assertIn("maxDaysBetweenReconciliations",
                          ctx.exception.message)

    def test_bad_participation_fails_closed(self):
        def mutate(fragment):
            fragment["literals"]["upgrade"]["participation"] = "sometimes"
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(kb.KbError) as ctx:
                kb.load_upgrade_config(write_config(tmp, mutate))
            self.assertEqual(ctx.exception.code, "KB_CONFIG_BAD_VALUE")

    def test_secret_shaped_value_refused(self):
        def mutate(fragment):
            fragment["literals"]["upgrade"]["releaseTag"] = "ghp_leaked"
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(kb.KbError) as ctx:
                kb.load_upgrade_config(write_config(tmp, mutate))
            self.assertEqual(ctx.exception.code, "KB_CONFIG_SECRET_SHAPED")

    def test_missing_file_fails_closed(self):
        with self.assertRaises(kb.KbError) as ctx:
            kb.load_upgrade_config("/nonexistent/kb.json")
        self.assertEqual(ctx.exception.code, "KB_CONFIG_MISSING")


class ChangedSetTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmp.name) / "repo"
        self.repo.mkdir()
        self.git("init", "-b", "main")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "KB Test")
        (self.repo / "a.txt").write_text("one\n")
        (self.repo / "gone.txt").write_text("bye\n")
        self.git("add", "-A")
        self.git("commit", "-m", "base")
        self.base = self.git("rev-parse", "HEAD").stdout.strip()
        (self.repo / "a.txt").write_text("one\ntwo\n")
        (self.repo / "b.txt").write_text("new\n")
        self.git("mv", "gone.txt", "moved.txt")
        self.git("add", "-A")
        self.git("commit", "-m", "head")
        self.head = self.git("rev-parse", "HEAD").stdout.strip()

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *argv):
        return subprocess.run(["git", "-C", str(self.repo), *argv],
                              capture_output=True, text=True, check=True)

    def test_git_changed_set(self):
        entries = kb.git_changed_set(self.repo, self.base, self.head)
        by_path = {e["path"]: e for e in entries}
        self.assertEqual(by_path["a.txt"]["status"], "M")
        self.assertEqual(by_path["b.txt"]["status"], "A")
        self.assertEqual(by_path["moved.txt"]["status"], "R")
        self.assertEqual(by_path["moved.txt"]["oldPath"], "gone.txt")

    def test_cross_check_match_and_mismatch(self):
        git_set = kb.git_changed_set(self.repo, self.base, self.head)
        same = kb.cross_check(git_set, list(git_set))
        self.assertTrue(same["match"])
        shrunk = [e for e in git_set if e["path"] != "b.txt"]
        diff = kb.cross_check(git_set, shrunk)
        self.assertFalse(diff["match"])
        self.assertEqual(diff["trusted"], "git")
        self.assertTrue(any("b.txt" in item for item in diff["onlyInGit"]))


class PublishPlanTests(unittest.TestCase):
    def test_new_assets_upload(self):
        plan = kb.plan_publish({"gen-1.db": "a" * 64}, {})
        self.assertEqual(plan, {"gen-1.db": "upload"})

    def test_same_hash_skips(self):
        plan = kb.plan_publish({"gen-1.db": "a" * 64},
                               {"gen-1.db": "a" * 64})
        self.assertEqual(plan["gen-1.db"], "skip")

    def test_different_hash_refused_as_immutable(self):
        with self.assertRaises(kb.KbError) as ctx:
            kb.plan_publish({"gen-1.db": "a" * 64},
                            {"gen-1.db": "b" * 64})
        self.assertEqual(ctx.exception.code, "KB_ASSET_IMMUTABLE")


class HistoryTests(unittest.TestCase):
    def test_failure_entry_is_a_skipped_generation_with_reason(self):
        history = kb.empty_history("org/repo")
        entry = kb.attempt_entry(
            "failed", "b" * 40, "c" * 40, stage="embed",
            error_code="KB_EMBED_UNREACHABLE", error="unset env")
        kb.append_history_entry(history, entry)
        (saved,) = history["entries"]
        self.assertEqual(saved["outcome"], "failed")
        self.assertIsNone(saved["generation"])
        self.assertEqual(saved["errorCode"], "KB_EMBED_UNREACHABLE")
        self.assertEqual(saved["stage"], "embed")


class RestoreStoreTests(unittest.TestCase):
    def test_no_pointer_in_release_wipes_stale_cache_state(self):
        upgrade, _ = kb.load_upgrade_config(REAL_CONFIG)

        class FailedRun:
            returncode = 1
            stdout = ""
            stderr = "no release"

        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "kb-store"
            (store / "generations").mkdir(parents=True)
            (store / "generations.json").write_text("{}")
            (store / "generations" / "gen-0.db").write_text("stale")
            pointer, _ = kb.restore_store(
                "org/repo", upgrade, store, run=lambda *a, **k: FailedRun())
            self.assertIsNone(pointer)
            self.assertFalse((store / "generations.json").exists())
            self.assertFalse((store / "generations" / "gen-0.db").exists())


class EmbedGuardTests(unittest.TestCase):
    def setUp(self):
        _, self.literals = kb.load_upgrade_config(REAL_CONFIG)

    def test_unset_endpoint_is_named_unreachable(self):
        with self.assertRaises(kb.KbError) as ctx:
            kb.resolve_embed({}, self.literals, "org/real-repo", [])
        self.assertEqual(ctx.exception.code, "KB_EMBED_UNREACHABLE")
        self.assertIn("SPE-48135", ctx.exception.message)
        self.assertIn("ULTRATHINK_SUBSTRATE_EMBED_URL",
                      ctx.exception.message)

    def test_stub_forbidden_outside_scratch_repos(self):
        env = {"KB_UPGRADE_EMBED_STUB": "1"}
        with self.assertRaises(kb.KbError) as ctx:
            kb.resolve_embed(env, self.literals, "org/real-repo", [])
        self.assertEqual(ctx.exception.code, "KB_STUB_FORBIDDEN")

    def test_wrong_base_detection(self):
        self.assertTrue(kb.is_wrong_base(
            "kb generation apply refused (wrong base): current …"))
        self.assertFalse(kb.is_wrong_base("some other failure"))


class StubTests(unittest.TestCase):
    def setUp(self):
        _, self.literals = kb.load_upgrade_config(REAL_CONFIG)

    def test_vector_deterministic_and_384(self):
        v1 = embed_stub.vector_for("hello kb")
        v2 = embed_stub.vector_for("hello kb")
        v3 = embed_stub.vector_for("different text")
        self.assertEqual(v1, v2)
        self.assertNotEqual(v1, v3)
        self.assertEqual(len(v1), 384)

    def test_stub_http_round_trip(self):
        holder = []
        try:
            url, mode = kb.resolve_embed(
                {"KB_UPGRADE_EMBED_STUB": "1"}, self.literals,
                "org/kb-adoption-scratch", holder)
            self.assertEqual(mode, "test-stub")
            body = json.dumps({"input": ["alpha", "beta"]}).encode()
            request = urllib.request.Request(url, data=body, method="POST")
            request.add_header("Content-Type", "application/json")
            with urllib.request.urlopen(request, timeout=10) as response:
                payload = json.loads(response.read())
            self.assertEqual(len(payload["data"]), 2)
            self.assertEqual(len(payload["data"][0]["embedding"]), 384)
            self.assertEqual(payload["model"], "TEST-ONLY-STUB")
        finally:
            for proc in holder:
                proc.terminate()


if __name__ == "__main__":
    unittest.main()
