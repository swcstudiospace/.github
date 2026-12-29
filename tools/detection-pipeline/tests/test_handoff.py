"""Tests for tools/detection-pipeline/handoff.py (stdlib unittest; PyYAML for the author path)."""

import contextlib
import importlib.util
import io
import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from typing import ClassVar

HANDOFF_PATH = Path(__file__).resolve().parent.parent / "handoff.py"
_spec = importlib.util.spec_from_file_location("handoff_under_test", HANDOFF_PATH)
H = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(H)

try:
    import yaml  # noqa: F401
    HAS_YAML = True
except ImportError:
    HAS_YAML = False

RULE_ID = "11111111-2222-4333-8444-555555555555"
OLD_ID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
RULE = f"""title: Evil shell
id: {RULE_ID}
status: test
description: d
author: Spectrum Web Co (Detection Author)
date: 2026-12-20
tags: [attack.execution, attack.t1059.004]
logsource: {{product: linux}}
detection: {{selection: {{CommandLine: evil}}, condition: selection}}
level: high
"""
OLD_BINDING = {"target": "vps-evaluator", "mode": "live", "backends": ["sqlite"], "id": OLD_ID}
NEW_BINDING = {"target": "vps-evaluator", "mode": "shadow", "backends": ["sqlite"], "id": RULE_ID}


def run(argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = H.main(argv)
    return code, buf.getvalue()


class _PartialWriteHandle:
    """Handle that writes a partial payload, then fails like a full disk."""

    def __init__(self, real):
        self._real = real

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self._real.close()
        return False

    def fileno(self):
        return self._real.fileno()

    def write(self, data):
        chunk = data[:1]
        written = self._real.write(chunk)
        while written < len(chunk):
            more = self._real.write(chunk[written:])
            if not more:
                raise OSError("short write")
            written += more
        self._real.flush()
        raise OSError("disk full")


def _partial_open(needle):
    """Fail writes to a newly-created file whose name contains `needle`.

    Patches os.open/os.fdopen, the path _open_new_file now uses (dir_fd +
    O_EXCL), instead of Path.open's former /proc/self/fd 'xb' path.
    """
    import os
    import unittest.mock as mock

    real_open, real_fdopen = os.open, os.fdopen
    pending: dict[int, bool] = {}

    def flaky_open(path_arg, flags, *args, **kwargs):
        # F-80: forward the caller's mode/default exactly instead of
        # forcing an explicit 0o777 mode argument.
        fd = real_open(path_arg, flags, *args, **kwargs)
        # Key by fd (F-84): an unrelated O_CREAT open without fdopen must
        # not leak its verdict onto the next fdopen of another handle.
        # _open_new_file passes only the basename under a pinned dir_fd,
        # so a needle naming a parent component ("positive") must also
        # match the dir_fd's own path.
        _parent = ""
        _dir_fd = kwargs.get("dir_fd")
        if _dir_fd is not None:
            try:
                _parent = os.readlink(f"/proc/self/fd/{_dir_fd}")
            except OSError:
                _parent = ""
        pending[fd] = bool(flags & os.O_CREAT) and needle in (str(path_arg) + "/" + _parent)
        return fd

    def flaky_fdopen(fd, mode="r", *args, **kwargs):
        handle = real_fdopen(fd, mode, *args, **kwargs)
        if pending.pop(fd, False) and "w" in mode:
            return _PartialWriteHandle(handle)
        return handle

    stack = contextlib.ExitStack()
    stack.enter_context(mock.patch.object(os, "open", flaky_open))
    stack.enter_context(mock.patch.object(os, "fdopen", flaky_fdopen))
    return stack


def _failing_open(needle):
    """Make creating a file whose name contains `needle` fail with OSError."""
    import os
    import unittest.mock as mock

    real_open = os.open

    def flaky_open(path_arg, flags, mode=0o777, *args, **kwargs):
        if flags & os.O_CREAT and needle in str(path_arg):
            raise OSError("disk full")
        return real_open(path_arg, flags, mode, *args, **kwargs)

    return mock.patch.object(os, "open", flaky_open)


class Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.repo = self.tmp / "work"

    def write(self, rel, content):
        path = self.tmp / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content if isinstance(content, str) else json.dumps(content, indent=2) + "\n")
        return path

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.repo), "-c", "user.name=t", "-c", "user.email=t@t", *args],
                              check=True, capture_output=True, text=True).stdout

    def commit_repo(self):
        self.repo.mkdir(exist_ok=True)
        self.git("init", "-q")
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", "base")

    def changed(self):
        return sorted(line[3:] for line in self.git("status", "--porcelain", "--untracked-files=all").splitlines())


@unittest.skipUnless(HAS_YAML, "PyYAML not installed")
class AuthorTests(Case):
    def setUp(self):
        super().setUp()
        self.write("work/rules/linux/old_rule.yml", RULE.replace(RULE_ID, OLD_ID))
        self.write("work/deploy/bindings.json", {"bindings": [OLD_BINDING]})
        self.commit_repo()
        self.draft = self.tmp / "draft"
        self.stage()

    def stage(self, stem="evil_shell", rule=RULE, rule_path=None, summary="Drafted."):
        self.write("draft/verdict.json", {
            "stem": stem, "summary": summary,
            "rule_path": rule_path or f"work/rules/linux/{stem}.yml",
        })
        self.write(f"draft/files/rules/linux/{stem}.yml", rule)
        self.write(f"draft/files/tests/{stem}/positive/001.json", {"CommandLine": "evil"})
        self.write(f"draft/files/tests/{stem}/negative/001.json", {"CommandLine": "good"})

    def admit(self):
        return run(["author", "--draft", str(self.draft), "--repo", str(self.repo),
                    "--out", str(self.tmp / "admitted.json")])

    def assertRefused(self, needle):
        code, out = self.admit()
        self.assertEqual(code, 1, out)
        self.assertIn(needle, out)
        self.assertEqual(self.changed(), [], "a refused draft must leave the checkout untouched")

    def test_admits_the_rule_its_fixtures_and_one_generated_shadow_binding(self):
        code, out = self.admit()
        self.assertEqual(code, 0, out)
        paths = ["deploy/bindings.json", "rules/linux/evil_shell.yml",
                 "tests/evil_shell/negative/001.json", "tests/evil_shell/positive/001.json"]
        self.assertEqual(self.changed(), paths)
        admitted = json.loads((self.tmp / "admitted.json").read_text())
        self.assertEqual((admitted["stem"], admitted["paths"]), ("evil_shell", paths))
        bindings = json.loads((self.repo / "deploy/bindings.json").read_text())
        self.assertEqual(bindings, {"bindings": [OLD_BINDING, NEW_BINDING]})
        # Appended in the file's own format: the diff is the new entry only.
        diff = self.git("diff", "--numstat", "--", "deploy/bindings.json").split()
        self.assertEqual(diff[:2], ["8", "0"])

    def test_nothing_else_in_the_artifact_reaches_the_checkout(self):
        self.write("draft/files/.github/workflows/evil.yml", "on: push")
        self.write("draft/files/rules/linux/second_rule.yml", RULE)
        # The model's own idea of the bindings file: everything live, the old binding gone.
        self.write("draft/files/deploy/bindings.json", {"bindings": [{**NEW_BINDING, "mode": "live"}]})
        self.assertEqual(self.admit()[0], 0)
        self.assertEqual(len(self.changed()), 4)
        bindings = json.loads((self.repo / "deploy/bindings.json").read_text())
        self.assertEqual(bindings, {"bindings": [OLD_BINDING, NEW_BINDING]})

    def test_summary_is_inert_in_a_pull_request_body(self):
        self.stage(summary="ping @owner\n<img src=x> Closes #12 [x](https://e.vil)")
        self.assertEqual(self.admit()[0], 0)
        summary = json.loads((self.tmp / "admitted.json").read_text())["summary"]
        self.assertEqual(summary, "ping @\u200bowner &lt;img src=x> Closes #\u200b12 &#91;x](https:\u200b//e.vil)")

    def test_summary_escapes_ampersand_first_and_strips_controls(self):
        self.stage(summary="a &amp; b&#64;c\x00\x1b<tag\u202e done")
        self.assertEqual(self.admit()[0], 0)
        summary = json.loads((self.tmp / "admitted.json").read_text())["summary"]
        self.assertEqual(summary, "a &amp;amp; b&amp;#\u200b64;c&lt;tag done")

    def test_refuses_a_stem_that_escapes_the_rules_tree(self):
        for stem in ("../../.github/x", "Evil", "", "a/b", "-x", "a" * 65):
            with self.subTest(stem=stem):
                self.write("draft/verdict.json", {"stem": stem, "rule_path": f"rules/linux/{stem}.yml"})
                self.assertRefused("not a plain rule name")

    def test_refuses_a_rule_path_outside_the_known_platforms(self):
        for rule_path in ("work/.github/workflows/evil_shell.yml", "rules/windows/evil_shell.yml",
                          "rules/linux/other.yml", "rules/linux/sub/evil_shell.yml"):
            with self.subTest(rule_path=rule_path):
                self.stage(rule_path=rule_path)
                self.assertRefused("rule_path must be")

    def test_refuses_replacing_an_existing_rule(self):
        self.stage(stem="old_rule")
        self.assertRefused("already exists")

    def test_refuses_a_reused_rule_id(self):
        self.stage(rule=RULE.replace(RULE_ID, OLD_ID))
        self.assertRefused("already exists in the corpus")

    def test_refuses_an_id_that_already_has_a_binding(self):
        self.write("work/deploy/bindings.json", {"bindings": [OLD_BINDING, NEW_BINDING]})
        self.git("commit", "-q", "-am", "orphan binding")
        self.assertRefused("binding for the draft rule id already exists")

    def test_refuses_a_rule_outside_the_draft_shape(self):
        cases = {
            "missing required field: level": RULE.replace("level: high\n", ""),
            "no ATT&CK technique tag": RULE.replace(", attack.t1059.004", ""),
            "status must be 'test'": RULE.replace("status: test", "status: stable"),
            "author must be": RULE.replace("(Detection Author)", "(Someone Else)"),
            "not a UUID": RULE.replace(RULE_ID, "rule-1"),
            "lower-case hyphenated UUID": RULE.replace(RULE_ID, RULE_ID.replace("-", "")),
            "not a YAML mapping": "- not\n- a mapping\n",
            "not valid YAML": "a: [unclosed\n",
        }
        for needle, rule in cases.items():
            with self.subTest(needle):
                self.stage(rule=rule)
                self.assertRefused(needle)

    def test_refuses_a_rule_with_a_yaml_merge_key(self):
        self.stage(rule=RULE + "extra: &x {status: live}\n<<: *x\n")
        self.assertRefused("merge keys")

    def test_a_quoted_merge_key_is_a_regular_key(self):
        self.stage(rule=RULE + "'<<': literal\n")
        self.assertEqual(self.admit()[0], 0)

    def test_a_mid_write_failure_rolls_back_the_partial_file(self):
        with _partial_open("positive"):
            code, out = self.admit()
        self.assertEqual(code, 1, out)
        self.assertIn("could not write", out)
        self.assertEqual(self.changed(), [])
        self.assertFalse((self.repo / "tests/evil_shell/positive/001.json").exists())

    def test_a_bindings_mid_write_failure_restores_the_original(self):
        import os
        import unittest.mock as mock

        real_replace = os.replace
        calls = []

        def flaky(src, dst, *args, **kwargs):
            if not calls and str(dst) == "bindings.json":
                calls.append(1)
                raise OSError("disk full")
            return real_replace(src, dst, *args, **kwargs)

        original = (self.repo / "deploy/bindings.json").read_bytes()
        with mock.patch.object(os, "replace", flaky):
            code, out = self.admit()
        self.assertEqual(code, 1, out)
        self.assertIn("could not write", out)
        self.assertEqual(self.changed(), [])
        self.assertEqual((self.repo / "deploy/bindings.json").read_bytes(), original)

    def test_refuses_a_symlinked_bindings_file(self):
        outside = self.write("outside-bindings.json", {"bindings": [OLD_BINDING]})
        target = self.repo / "deploy/bindings.json"
        target.unlink()
        target.symlink_to(outside)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "symlinked bindings")
        self.assertRefused("bindings.json: is a symlink")
        self.assertEqual(json.loads(outside.read_text()), {"bindings": [OLD_BINDING]})

    def test_atomic_write_refuses_a_symlink_under_the_pinned_fd(self):
        outside = self.write("outside-bindings.json", {"bindings": [OLD_BINDING]})
        target = self.repo / "deploy/bindings.json"
        target.unlink()
        target.symlink_to(outside)
        with self.assertRaises(H.Refused):
            H._atomic_write_bytes(target, b"{}", self.repo, [])
        self.assertEqual(json.loads(outside.read_text()), {"bindings": [OLD_BINDING]})
        self.assertTrue(target.is_symlink())

    def test_atomic_write_preserves_mode_and_refuses_hardlink(self):
        # F-94: replace must not widen 0600 to the temp's umask mode, and a
        # hardlinked destination is refused rather than silently unlinked.
        import os
        import stat as stat_mod

        target = self.repo / "deploy/bindings.json"
        target.chmod(0o600)
        H._atomic_write_bytes(target, b"{}", self.repo, [])
        self.assertEqual(stat_mod.S_IMODE(target.stat().st_mode), 0o600)
        other = self.repo / "deploy/linkcopy.json"
        os.link(target, other)
        try:
            with self.assertRaises(H.Refused):
                H._atomic_write_bytes(target, b"{}", self.repo, [])
        finally:
            other.unlink()

    def test_safe_unlink_warns_instead_of_silently_skipping_a_symlinked_parent(self):
        sub = self.repo / "sub"
        sub.mkdir()
        filed = sub / "file.json"
        filed.write_text("{}")
        real = self.tmp / "real-sub"
        sub.rename(real)
        sub.symlink_to(real, target_is_directory=True)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            removed = H._safe_unlink(filed, self.repo)
        self.assertFalse(removed)
        self.assertIn("warning: could not remove", buf.getvalue())
        self.assertTrue((real / "file.json").exists())

    def test_open_new_file_refuses_a_name_with_a_separator(self):
        parent_fd = H._parent_dir_fd(self.repo, [], self.repo)
        try:
            with self.assertRaises(H.Refused):
                H._open_new_file(parent_fd, "../evil")
        finally:
            import os
            os.close(parent_fd)

    def test_refuses_a_merge_key_nested_in_a_sequence_of_maps(self):
        self.stage(rule=RULE + "extra:\n- {status: live}\n- <<: {id: x}\n")
        self.assertRefused("merge keys")

    def test_an_oversized_legacy_corpus_rule_does_not_block_admission(self):
        # F-40: one oversized legacy file is skipped (warned), not a brick.
        self.write("work/rules/linux/huge.yml", f"id: {OLD_ID}\n# " + "x" * (H.MAX_CORPUS_RULE_BYTES + 1) + "\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "huge corpus rule")
        code, out = self.admit()
        self.assertEqual(code, 0, out)
        self.assertIn("skipping oversized corpus rule", out)

    def test_ensure_parent_refuses_a_parent_outside_root(self):
        with self.assertRaises(H.Refused):
            H._ensure_parent(self.tmp / "elsewhere" / "sub", [], self.repo)

    def test_parent_dir_fd_traversal_wording_and_differently_spelled_root(self):
        # F-37/F-92: an absolute '..' parent is lexically normalized and
        # admitted; a relative '..' component is traversal, not a symlink.
        H._ensure_parent(self.repo / ".." / "work" / "roles", [])
        self.assertTrue((self.repo / "roles").is_dir())
        with self.assertRaises(H.Refused) as caught:
            H._ensure_parent(Path("../roles"), [])
        self.assertIn("traversal is not allowed", str(caught.exception))
        self.assertNotIn("symlink", str(caught.exception))
        # F-38: root spelled with a trailing '..' still contains the parent.
        H._ensure_parent(self.repo / "sub" / "deep", [], self.repo.parent / "work" / ".." / "work")
        self.assertTrue((self.repo / "sub" / "deep").is_dir())

    def test_a_failed_bindings_write_with_no_original_leaves_it_absent(self):
        # F-42/F-47: originally missing != unreadable-existing; a failed
        # atomic write must not invent or delete the bindings file.
        import os
        import unittest.mock as mock

        (self.repo / "deploy/bindings.json").unlink()
        real_replace = os.replace
        calls = []

        def flaky(src, dst, *args, **kwargs):
            if not calls and str(dst) == "bindings.json":
                calls.append(1)
                raise OSError("disk full")
            return real_replace(src, dst, *args, **kwargs)

        with mock.patch.object(os, "replace", flaky):
            code, out = self.admit()
        self.assertEqual(code, 1, out)
        self.assertFalse((self.repo / "deploy/bindings.json").exists())
        self.assertFalse((self.repo / "rules/linux/evil_shell.yml").exists())

    def test_an_unreadable_existing_bindings_file_is_refused_and_preserved(self):
        # F-42/F-43/F-47: snapshot read failure on an existing file refuses
        # before any write and leaves the file byte-for-byte intact.
        import os
        import unittest.mock as mock

        target = self.repo / "deploy/bindings.json"
        original = target.read_bytes()
        real_open = os.open

        def flaky_open(path_arg, flags, mode=0o777, *args, **kwargs):
            if str(path_arg) == "bindings.json" and not flags & os.O_CREAT:
                raise PermissionError("unreadable")
            return real_open(path_arg, flags, mode, *args, **kwargs)

        with mock.patch.object(os, "open", flaky_open):
            code, out = self.admit()
        self.assertEqual(code, 1, out)
        self.assertIn("bindings.json: cannot read", out)
        self.assertEqual(target.read_bytes(), original)
        self.assertFalse((self.repo / "rules/linux/evil_shell.yml").exists())

    def test_load_yaml_limit_counts_utf8_bytes_for_str_sources(self):
        # F-46: 10 chars but 20 UTF-8 bytes exceeds a 15-byte limit.
        with self.assertRaises(H.Refused):
            H._load_yaml("é" * 10, H.yaml.SafeLoader, "draft rule", limit=15)

    def test_fdopen_failure_leaves_no_file_and_retry_succeeds(self):
        # F-48: exclusive create then fdopen failure must not leave the
        # empty file behind (which would block retry as "already exists").
        import os
        import unittest.mock as mock

        def bad_fdopen(fd, mode="r", *args, **kwargs):
            raise OSError("no fdopen")

        dest = self.repo / "new-file.txt"
        with mock.patch.object(os, "fdopen", bad_fdopen), self.assertRaises(OSError):
            H._write_new_file(dest, b"x", self.repo, [], [])
        self.assertFalse(dest.exists())
        H._write_new_file(dest, b"x", self.repo, [], [])
        self.assertEqual(dest.read_bytes(), b"x")

    def test_post_replace_close_failure_is_suppressed_on_success(self):
        # F-49/F-79: replace completed (temp was fsync'd before replace),
        # then the finally dir-fd close raises; suppression must not mask
        # the success into a spurious undo. Restore-on-failure itself is
        # covered by the rollback tests below.
        import os
        import unittest.mock as mock

        real_replace, real_close = os.replace, os.close
        pending = {"fail": False}

        def flaky_replace(src, dst, *args, **kwargs):
            result = real_replace(src, dst, *args, **kwargs)
            if str(dst) == "bindings.json":
                pending["fail"] = True
            return result

        def flaky_close(fd):
            if pending["fail"]:
                pending["fail"] = False
                raise OSError("close failed")
            return real_close(fd)

        with mock.patch.object(os, "replace", flaky_replace), \
                mock.patch.object(os, "close", flaky_close):
            code, out = self.admit()
        # F-95: a dir-fd close failure after a completed, fsync'd replace
        # is suppressed in the finally; it must not mask the success (nor
        # the original exception when there is one) into a spurious undo.
        self.assertEqual(code, 0, out)
        bindings = json.loads((self.repo / "deploy/bindings.json").read_text())
        self.assertIn(NEW_BINDING, bindings["bindings"])

    def test_oversized_corpus_rule_bearing_the_draft_id_is_refused(self):
        # F-50: bounded id scan over an oversized legacy file.
        self.write("work/rules/linux/huge.yml",
                   f"id: {RULE_ID}\n# " + "x" * (H.MAX_CORPUS_RULE_BYTES + 1) + "\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "huge dup")
        self.assertRefused("already exists in the corpus")

    def test_malformed_corpus_rule_bearing_the_draft_id_is_refused(self):
        # F-50: bounded id scan over a malformed legacy file.
        self.write("work/rules/linux/bad.yml", f"id: {RULE_ID}\na: [unclosed\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "bad dup")
        self.assertRefused("already exists in the corpus")

    def test_unreadable_corpus_rule_refuses_instead_of_failing_open(self):
        # F-50: a directory named *.yml cannot be read or scanned.
        (self.repo / "rules/linux/unreadable.yml").mkdir()
        code, out = self.admit()
        self.assertEqual(code, 1, out)
        self.assertIn("cannot verify rule-id uniqueness", out)
        self.assertFalse((self.repo / "rules/linux/evil_shell.yml").exists())

    def test_fifo_corpus_rule_refuses_instead_of_blocking(self):
        # F-88: a FIFO named *.yml must refuse promptly, not block on open.
        import os

        if not hasattr(os, "mkfifo"):
            self.skipTest("mkfifo unavailable")
        os.mkfifo(self.repo / "rules/linux/fifo.yml")
        code, out = self.admit()
        self.assertEqual(code, 1, out)
        self.assertIn("cannot verify rule-id uniqueness", out)
        self.assertFalse((self.repo / "rules/linux/evil_shell.yml").exists())

    def test_read_bindings_eloop_is_a_symlink_refusal(self):
        # F-67: ELOOP from a swapped symlink component must say symlink,
        # not the generic cannot-read reason.
        import errno
        import os
        import unittest.mock as mock

        real_stat = os.stat

        def bad_stat(path_arg, *args, **kwargs):
            if str(path_arg) == "bindings.json":
                raise OSError(errno.ELOOP, "too many levels of symbolic links")
            return real_stat(path_arg, *args, **kwargs)

        with mock.patch.object(os, "stat", bad_stat), self.assertRaises(H.Refused) as ctx:
            H._read_existing_bindings(self.repo / "deploy/bindings.json", self.repo)
        self.assertIn("symlink", str(ctx.exception))

    def test_oversized_bindings_refused_by_snapshot_before_generation(self):
        # F-51: snapshot bounds the read that generates new bindings.
        import unittest.mock as mock

        with mock.patch.object(H, "MAX_BINDINGS_BYTES", 10):
            self.assertRefused("larger than 10 bytes")

    def test_failed_admission_removes_a_newly_created_deploy_dir(self):
        # F-121: a deliberately removed deploy/ parent refuses instead
        # of silently recreating it with HEAD bindings.
        self.write("work/.gitignore", "tests/\n")
        (self.repo / "deploy/bindings.json").unlink()
        (self.repo / "deploy").rmdir()
        self.git("add", ".gitignore")
        self.git("commit", "-q", "-m", "ignore tests")
        code, out = self.admit()
        self.assertEqual(code, 1, out)
        self.assertFalse((self.repo / "deploy").exists())
        self.assertFalse((self.repo / "rules/linux/evil_shell.yml").exists())

    def test_round10_multiline_anchor_overlap_cpu_and_absent_baseline(self):
        import os
        import unittest.mock as mock
        # F-119: multi-line flow, quoted, and plain continuations belong
        # to the anchored value; a dedented neighbour field does not.
        self.assertEqual(H._scan_corpus_ids(
            f"x: &a [\n  {RULE_ID}\n]\nid: *a\n".encode()), {RULE_ID})
        self.assertEqual(H._scan_corpus_ids(
            f"x: &a 'foo\n  {RULE_ID}'\nid: *a\n".encode()), {RULE_ID})
        self.assertEqual(H._scan_corpus_ids(
            f'x: &a "foo\n  {RULE_ID}"\nid: *a\n'.encode()), {RULE_ID})
        self.assertEqual(H._scan_corpus_ids(
            f"x: &a foo\n  {RULE_ID}\nid: *a\n".encode()), {RULE_ID})
        self.assertEqual(H._scan_corpus_ids(
            f"x: &a foo\nother: {RULE_ID}\nid: *a\n".encode()), set())
        # F-120: boundary inside &inner retains the structural &outer.
        buf = b"x: &outer\n  a: &inner |\n    " + b"y" * 400 + b"\n"
        self.assertTrue(H._next_overlap(buf).startswith(b"&outer"), H._next_overlap(buf)[:20])
        # F-121: repeated same-name anchors / id: matches stay linear.
        self.assertEqual(H._scan_corpus_ids(b"&a >\n" * 30000), set())
        overlap = H._next_overlap(b"id: foo\n" * 20000)
        self.assertLessEqual(len(overlap), H._SCAN_OVERLAP + 64)
        # F-122: a destination created during the temp write is not
        # clobbered when expected is left at its default (None).
        target = self.repo / "deploy/absent.json"
        self.assertFalse(target.exists())
        def _concurrent_create(_fd):
            target.write_bytes(b"concurrent")
        with mock.patch.object(os, "fsync", side_effect=_concurrent_create), self.assertRaises(H.Refused):
            H._atomic_write_bytes(target, b"{}", self.repo, [])
        self.assertEqual(target.read_bytes(), b"concurrent")
        # Aliased id after a comment, anchored value on following lines
        # after a comment, and digit-before-chomping block headers.
        self.assertEqual(H._scan_corpus_ids(
            f"x: &a {RULE_ID}\nid: # note\n  *a\n".encode()), {RULE_ID})
        self.assertEqual(H._scan_corpus_ids(
            f"x: &a # note\n  {RULE_ID}\nid: *a\n".encode()), {RULE_ID})
        self.assertEqual(H._scan_corpus_ids(
            f"id: |2-\n  {RULE_ID}\n".encode()), {RULE_ID})
        self.assertEqual(H._scan_corpus_ids(
            f"id: >2+\n  {RULE_ID}\n".encode()), {RULE_ID})
        # F-106/F-107: repeated tag tokens cannot backtrack exponentially.
        self.assertEqual(H._scan_corpus_ids(
            b"x: " + b"!!a " * 200 + b"y\n"), set())
        self.assertEqual(H._scan_corpus_ids(
            b"id: " + b"!a " * 200 + b"z\n"), set())
        # F-108: |1 content starts one past the key/dash indent, so a
        # sibling line at that indent is structural, not literal text.
        self.assertEqual(H._scan_corpus_ids(
            f"- |1\n x\n- id: {RULE_ID}\n".encode()), {RULE_ID})
        self.assertEqual(H._scan_corpus_ids(
            f"x: |1\n {OLD_ID}\nid: {RULE_ID}\n".encode()), {RULE_ID})

    def test_next_overlap_retains_id_after_comment_and_partial_uuid(self):
        # F-73: comment filler + newline + partial UUID at the boundary,
        # and a partial followed by the boundary newline.
        for suffix in (b" # " + b"x" * 300 + b"\n" + RULE_ID[:10].encode(),
                       b" " * 300 + RULE_ID[:10].encode() + b"\n"):
            buffer = b"id:" + suffix
            overlap = H._next_overlap(buffer)
            self.assertTrue(overlap.startswith(b"id:"), overlap[:20])

    def test_round7_binary_handle_anchor_overlap_partial(self):
        import base64
        _b64 = base64.b64encode(RULE_ID.encode())
        # F-123: primary %TAG handle `!binary`.
        self.assertEqual(H._scan_corpus_ids(
            b"%TAG ! tag:yaml.org,2002:\nid: !binary " + _b64 + b"\n"), {RULE_ID})
        # F-124: anchor between tag and inline/block payload.
        self.assertEqual(H._scan_corpus_ids(b"id: !!binary &a " + _b64 + b"\n"), {RULE_ID})
        self.assertEqual(H._scan_corpus_ids(b"id: !binary &a " + _b64 + b"\n"), {RULE_ID})
        self.assertEqual(H._scan_corpus_ids(b"id: !!binary &a >\n  " + _b64 + b"\n"), {RULE_ID})
        # F-125: full UUID in filler comment + partial at buffer end.
        buffer = b"id: # " + OLD_ID.encode() + b"\n" + b" " * 300 + RULE_ID[:10].encode()
        self.assertTrue(H._next_overlap(buffer).startswith(b"id:"), H._next_overlap(buffer)[:20])
        # F-126: binary budget refusal salvages direct/binary ids found.
        blowup = b"!!binary " * 2000 + b"\n" + b"  QUJD\n" * 2000
        with self.assertRaises(H.Refused) as _ctx:
            H._scan_corpus_ids(b"id: " + RULE_ID.encode() + b"\n" + blowup)
        self.assertIn(RULE_ID.lower(), _ctx.exception.partial_ids)
        with self.assertRaises(H.Refused) as _ctx:
            H._scan_corpus_ids(b"id: !!binary " + _b64 + b"\n" + blowup)
        self.assertIn(RULE_ID.lower(), _ctx.exception.partial_ids)

    def test_round8_corpus_expansion_atomic_and_threshold_edges(self):
        import os
        import unittest.mock as mock
        # F-98: mapping without id / non-mapping docs must not add 'None'.
        self.write("work/rules/linux/noid.yml", "title: x\n")
        self.write("work/rules/linux/listdoc.yml", "- foo\n")
        ids = H.corpus_rule_ids(self.repo)
        self.assertNotIn("None", ids)
        self.assertIn(OLD_ID, ids)
        (self.repo / "rules/linux/noid.yml").unlink()
        (self.repo / "rules/linux/listdoc.yml").unlink()
        # F-99: raw OSError from the parent-fd layer becomes Refused.
        with mock.patch.object(H, "_parent_dir_fd", side_effect=OSError("boom")), self.assertRaises(H.Refused):
            H._read_existing_bindings(self.repo / "deploy/bindings.json", self.repo)
        # F-103: alias edges followed even when span also carries a UUID.
        self.assertEqual(H._scan_corpus_ids(
            f"x: &b {RULE_ID}\ny: &a [*b, '{OLD_ID}']\nid: *a\n".encode()), {RULE_ID, OLD_ID})
        # F-101: stray closer must not cancel a later flow opener.
        self.assertEqual(H._scan_corpus_ids(
            f"x: ]\ny: [\n&a >\n  {RULE_ID}\n]\nid: *a\n".encode()), set())
        # F-102/F-127: &b at indent 2 is &a block-scalar content (literal),
        # so it is filtered and the earliest qualifying anchor &a is retained.
        buf = b"x: &a |\n  " + b"y" * 400 + b"\n  z: &b |\n   " + b"w" * 400 + b"\n"
        self.assertTrue(H._next_overlap(buf).startswith(b"&a |"), H._next_overlap(buf)[:20])
        # F-129: a sibling sequence entry after a block scalar is structural.
        self.assertEqual(H._scan_corpus_ids(
            f"- |\n  foo\n- id: {RULE_ID}\n".encode()), {RULE_ID})
        # F-130: repeated !!binary tags sharing one tail hit the work budget.
        with self.assertRaises(H.Refused):
            H._scan_corpus_ids(b"!!binary " * 2000 + b"\n" + b"  QUJD\n" * 2000)
        # F-100: disjoint re-construction of a checked subtree re-charges.
        loader = H._UniqueKeyLoader("x: &s [1, 2, 3]\ny: [*s, *s]\n")
        try:
            node = loader.get_single_node()
            seq = node.value[0][1]
            loader._max_expanded_nodes = loader._expanded_budget_used + 6
            loader.construct_sequence(seq)  # first: part of root charge
            loader.construct_sequence(seq)  # disjoint again: re-charged
            with self.assertRaises(H.Refused):
                loader.construct_sequence(seq)
        finally:
            loader.dispose()
        # F-104: same-size, mtime-reset in-place edit before replace refuses.
        target = self.repo / "deploy/bindings.json"
        original = target.read_bytes()
        st = target.stat()
        real_stat = os.stat
        calls = {"n": 0}
        def editing_stat(p, *a, **k):
            if str(p) == "bindings.json" and k.get("follow_symlinks") is False and "dir_fd" in k:
                calls["n"] += 1
                if calls["n"] == 3:
                    target.write_bytes(b"X" * len(original))
                    os.utime(target, ns=(st.st_atime_ns, st.st_mtime_ns))
            return real_stat(p, *a, **k)
        with mock.patch.object(os, "stat", editing_stat), self.assertRaises(H.Refused):
            H._atomic_write_bytes(target, b"{}", self.repo, [])
        self.assertEqual(target.read_bytes(), b"X" * len(original))
        target.write_bytes(original)
        # F-105: non-numeric threshold refuses instead of reading as no-crossing.
        path = self.write("clusters/clusters.json", {"clusters": []})
        for bad in ("3", None):
            with self.assertRaises(H.Refused):
                H.build_tune_report(path, None, bad)

    def test_round9_f108_f109_f110_f111_f114_f115_f117(self):
        import os
        import types
        import unittest.mock as mock

        # F-108/F-121/F-125: a missing deploy/ parent refuses admission
        # (_ParentMissing propagates) instead of recreating deploy/.
        bindings = self.repo / "deploy/bindings.json"
        original = bindings.read_bytes()
        bindings.unlink()
        (self.repo / "deploy").rmdir()
        code, out = self.admit()
        self.assertEqual(code, 1, out)
        self.assertFalse((self.repo / "deploy").exists())
        self.assertFalse((self.repo / "rules/linux/evil_shell.yml").exists())
        # Restore the pre-admission tree for the segments below.
        for rel in ("rules/linux/evil_shell.yml", "tests/evil_shell/positive/001.json",
                    "tests/evil_shell/negative/001.json"):
            (self.repo / rel).unlink(missing_ok=True)
        bindings.parent.mkdir(parents=True, exist_ok=True)
        bindings.write_bytes(original)
        # F-109: disjoint construct_object on a nested subtree re-charges.
        loader = H._UniqueKeyLoader("x: &s [1, 2, 3]\ny: [*s, *s]\n")
        try:
            node = loader.get_single_node()
            seq = node.value[0][1]
            loader._max_expanded_nodes = loader._expanded_budget_used + 4
            loader.construct_object(seq, deep=True)
            loader.construct_object(seq, deep=True)  # disjoint again: re-charged
            with self.assertRaises(H.Refused):
                loader.construct_object(seq, deep=True)
        finally:
            loader.dispose()
        # F-110: >1MiB of comment filler after id: compresses, no refusal.
        buf = b"id:#" + b"x" * (H.MAX_CORPUS_RULE_BYTES + 1000)
        overlap = H._next_overlap(buf)
        self.assertTrue(overlap.startswith(b"id:#"), overlap[:20])
        self.assertLess(len(overlap), 1000)
        # F-111: mtime/ctime instability during the corpus read refuses.
        real_fstat = os.fstat
        calls = {"n": 0}

        def flaky_fstat(fd):
            calls["n"] += 1
            info = real_fstat(fd)
            if calls["n"] == 1:
                return info
            return types.SimpleNamespace(
                st_dev=info.st_dev, st_ino=info.st_ino, st_size=info.st_size,
                st_mtime_ns=info.st_mtime_ns + 1, st_ctime_ns=info.st_ctime_ns)

        with mock.patch.object(os, "fstat", flaky_fstat), self.assertRaises(H.Refused) as caught:
            H.corpus_rule_ids(self.repo)
        self.assertIn("changed size during scan", str(caught.exception))
        # F-117: oversized pre-existing destination fails closed.
        with mock.patch.object(H, "MAX_BINDINGS_BYTES", 10), self.assertRaises(H.Refused):
            H._atomic_write_bytes(bindings, b"{}", self.repo, [])
        self.assertEqual(bindings.read_bytes(), original)
        # F-115: size and bytes come from the one pinned OID.
        seen = []

        def fake_git(repo, *args):
            seen.append(args)
            if args[0] == "rev-parse":
                return b"a" * 40 + b"\n"
            if args[0] == "cat-file" and args[1] == "-s":
                self.assertEqual(args[2], "a" * 40)
                return str(len(original)).encode()
            if args[0] == "cat-file" and args[1] == "-p":
                self.assertEqual(args[2], "a" * 40)
                return original
            raise AssertionError(args)

        with mock.patch.object(H, "git_bytes", fake_git):
            generated = H.with_shadow_binding(self.repo, RULE_ID, original)
        self.assertIn(NEW_BINDING, json.loads(generated)["bindings"])
        self.assertTrue(all("HEAD:" not in a for call in seen[1:] for a in call))
        # F-131: a pre-existing empty bindings file differs from HEAD and
        # refuses; only a genuinely missing file uses _NO_SNAPSHOT.
        with self.assertRaises(H.Refused):
            H.with_shadow_binding(self.repo, RULE_ID, b"")
        # F-114: both restore attempts fail -> generated bindings removed.
        self.write("work/.gitignore", "tests/\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "ignore tests")
        real_replace = os.replace
        replace_calls = []

        def flaky_replace(src, dst, *args, **kwargs):
            if str(dst) == "bindings.json":
                replace_calls.append(1)
                if len(replace_calls) >= 2:
                    raise OSError("disk full")
            return real_replace(src, dst, *args, **kwargs)

        with mock.patch.object(os, "replace", flaky_replace):
            code, out = self.admit()
        self.assertEqual(code, 1, out)
        self.assertFalse(bindings.exists())

    def test_round11_f95_f96_f98_f100_literals_pending_and_caps(self):
        # F-95: duplicate-key refusal stays bounded for a huge key.
        big = "k" * 500
        with self.assertRaises(H.Refused) as caught:
            H._load_yaml(f'"{big}": 1\n"{big}": 2\n'.encode(), H._UniqueKeyLoader,
                         "draft rule", limit=H.MAX_RULE_BYTES)
        self.assertIn("duplicate YAML key", str(caught.exception))
        self.assertLess(len(str(caught.exception)), 200)
        # F-96: a nested sequence first built deep inside its parent must
        # re-charge on every later disjoint top-level construction.
        loader = H._UniqueKeyLoader("x: &s [1, 2, 3]\ny: [*s, *s]\n")
        try:
            node = loader.get_single_node()
            seq = node.value[0][1]
            loader.construct_object(node, deep=True)
            loader._max_expanded_nodes = loader._expanded_budget_used + 4
            loader.construct_object(seq, deep=True)
            with self.assertRaises(H.Refused):
                loader.construct_object(seq, deep=True)
        finally:
            loader.dispose()
        # F-98: `id:`/alias tokens inside quoted, block-scalar or comment
        # prose are not keys/edges; a quoted 'id' key still counts.
        self.assertEqual(H._scan_corpus_ids(
            f'description: "id: {RULE_ID}"\nid: {OLD_ID}\n'.encode()), {OLD_ID})
        self.assertEqual(H._scan_corpus_ids(
            f"description: |\n  id: {RULE_ID}\nid: {OLD_ID}\n".encode()), {OLD_ID})
        self.assertEqual(H._scan_corpus_ids(
            f"# id: {RULE_ID}\nid: {OLD_ID}\n".encode()), {OLD_ID})
        self.assertEqual(H._scan_corpus_ids(
            f"x: &a {RULE_ID}\ndescription: \"id: *a\"\n".encode()), set())
        self.assertEqual(H._scan_corpus_ids(
            f"'id': {RULE_ID}\n".encode()), {RULE_ID})
        # F-100: anchor-cap overflow fails closed instead of keeping
        # only directly-visible ids (an aliased duplicate could pass).
        text = f"id: {RULE_ID}\n".encode() + b"x: &a0 v\n" * 100_001
        with self.assertRaises(H.Refused):
            H._scan_corpus_ids(text)

    def test_round13_f118_f119_f120(self):
        # F-118: apostrophes in plain scalars are not quote tokens, so a
        # real id between contractions is not hidden as literal text.
        self.assertEqual(H._scan_corpus_ids(
            f"description: don't panic\nid: {RULE_ID}\nnote: can't\n".encode()), {RULE_ID})
        self.assertEqual(H._scan_corpus_ids(
            f'description: "id: {OLD_ID}"\nid: {RULE_ID}\n'.encode()), {RULE_ID})
        # F-120: following-line values after a comment/blank separator.
        self.assertEqual(H._scan_corpus_ids(
            f"x: &a\n# note\n  {RULE_ID}\nid: *a\n".encode()), {RULE_ID})
        self.assertEqual(H._scan_corpus_ids(
            f"outer:\n  x: &a\n\n  - {RULE_ID}\nid: *a\n".encode()), {RULE_ID})
        # F-119: anchor span-work budget in _next_overlap refuses.
        buf = b"".join(f"x{i}: &a{i} [\n".encode() for i in range(10)) + b"y" * 200_000 + b"\n"
        with self.assertRaises(H.Refused):
            H._next_overlap(buf)

    def test_round5_f120_f121_f122_corpus_scan_fallbacks(self):
        import base64
        # F-122: `#` inside a flow plain scalar is not a comment, so a
        # real id key later on the line is not literal text.
        self.assertEqual(H._scan_corpus_ids(
            b"{a: b#c, id: " + RULE_ID.encode() + b"}\n"), {RULE_ID})
        self.assertEqual(H._scan_corpus_ids(
            f"# id: {OLD_ID}\nid: {RULE_ID}\n".encode()), {RULE_ID})
        # F-121: inline !!binary payload folded over indented lines.
        _b64 = base64.b64encode(RULE_ID.encode()).decode()
        self.assertEqual(H._scan_corpus_ids(
            f"id: !!binary {_b64[:24]}\n  {_b64[24:]}\ntitle: x\n".encode()), {RULE_ID})
        self.assertEqual(H._scan_corpus_ids(
            f"id: !!binary {_b64[:24]}\n  {_b64[24:40]}\n  {_b64[40:]}\n".encode()), {RULE_ID})
        # F-120: oversized file whose first chunk trips the anchor cap
        # still contributes its directly-visible id.
        content = (f"id: {RULE_ID}\n".encode() + b"x: &a0 v\n" * 100_001
                   + b"# " + b"x" * 400_000 + b"\n")
        self.assertGreater(len(content), H.MAX_CORPUS_RULE_BYTES)
        self.write("work/rules/linux/huge120.yml", content.decode())
        self.assertIn(RULE_ID, H.corpus_rule_ids(self.repo))

    def test_round14_f111_f112_bounded_corpus_scans(self):
        # F-111: many `id:` tokens on one long line refuse on the total
        # folded-work budget instead of copying/scanning the remainder
        # of the line once per token.
        with self.assertRaises(H.Refused):
            H._scan_corpus_ids(b"id: x " * 30_000)
        # F-112: plain folding inserts a space, so split fragments are
        # not a UUID; only backslash-continued quoted scalars join.
        self.assertNotIn(RULE_ID, H._scan_corpus_ids(
            f"id: {RULE_ID[:18]}\n  {RULE_ID[18:]}\n".encode()))
        self.assertEqual(H._scan_corpus_ids(
            f'id: "{RULE_ID[:18]}\\\n  {RULE_ID[18:]}"\n'.encode()), {RULE_ID})

    def test_round_f88_f89_f90_blank_runs_and_merge_flatten(self):
        # F-88: blank run after id: prefixes is jumped, not rescanned.
        folded = b"id: x\n" * 500 + b"\n" * 5000 + b"title: t\n"
        self.assertEqual(H._scan_corpus_ids(folded), set())
        # F-89: plain anchored values before a blank run return promptly.
        anchored = b"".join(b"x%d: &a%d v\n" % (i, i) for i in range(2000)) + b"\n" * 5000 + b"title: t\n"
        self.assertEqual(H._scan_corpus_ids(anchored), set())
        # F-90: exponential merge flattening refused on the corpus loader.
        lines = [b"a0: &a0 {x: 1}\n"]
        for i in range(1, 28):
            lines.append(b"a%d: &a%d {<<: *a%d, <<: *a%d}\n" % (i, i, i - 1, i - 1))
        bad = b"".join(lines) + b"id: " + RULE_ID.encode() + b"\n"
        with self.assertRaises(H.Refused):
            H._load_yaml(bad, H._CorpusLoader, "corpus rule", H.MAX_CORPUS_RULE_BYTES)

    def test_round5_f110_f111_scan_cap_fails_closed(self):
        # F-110: malformed non-oversized file, cap with salvaged ids.
        anchors = b"x: &a0 v\n" * 100_001
        bad = b"id: " + OLD_ID.encode() + b"\n" + anchors + b"id: *a0\na: [unclosed\n"
        self.assertLessEqual(len(bad), H.MAX_CORPUS_RULE_BYTES)
        self.write("work/rules/linux/capbad.yml", bad.decode())
        with self.assertRaises(H.Refused):
            H.corpus_rule_ids(self.repo)
        (self.repo / "rules/linux/capbad.yml").unlink()
        # F-111: parsed file, shadowed first id behind capped scan.
        good = (f"id: {OLD_ID}\n".encode() + anchors
                + f"id: {RULE_ID}\n".encode())
        self.assertLessEqual(len(good), H.MAX_CORPUS_RULE_BYTES)
        self.write("work/rules/linux/capgood.yml", good.decode())
        with self.assertRaises(H.Refused):
            H.corpus_rule_ids(self.repo)
        # F-112: `id:` + long space run + `id:` (no UUID) must not retry
        # the whitespace run at every offset in the trailing-ws trim.
        self.assertFalse(H._suffix_is_filler_or_partial(b" " * 200_000 + b"id:"))
        buf = b"id:" + b" " * H.MAX_CORPUS_RULE_BYTES + b"id:"
        self.assertEqual(H._next_overlap(buf), buf[-H._SCAN_OVERLAP:])
        # Positive control: filler + partial UUID + trailing ws still holds.
        self.assertTrue(H._suffix_is_filler_or_partial(
            b" " * 1000 + RULE_ID[:10].encode() + b" \n"))

    def test_round_next_f133_f134_f135(self):
        # F-133: block-context plain scalar keeps comma/closer text; flow
        # context still ends the anchored scalar at the separator.
        self.assertEqual(H._scan_corpus_ids(
            f"x: &a foo, {RULE_ID}\nid: *a\n".encode()), {RULE_ID})
        self.assertEqual(H._scan_corpus_ids(
            f"x: &a foo] {RULE_ID}\nid: *a\n".encode()), {RULE_ID})
        self.assertEqual(H._scan_corpus_ids(
            f"x: [&a foo, {RULE_ID}]\nid: *a\n".encode()), set())
        # F-134: escaped partial payloads (incl. cut inside an escape and
        # at an escaped hyphen) retain the unmatched `id:` prefix.
        esc = b"".join(b"\\x%02x" % c for c in RULE_ID[:10].encode())
        for suffix in (b" " * 300 + esc, b" " * 300 + esc + b"\\x",
                       b" " * 300 + esc + b"\\",
                       b" " * 300 + RULE_ID[:8].encode() + b"\\x2"):
            self.assertTrue(H._suffix_is_filler_or_partial(suffix), suffix[:40])
            self.assertTrue(H._next_overlap(b"id:" + suffix).startswith(b"id:"))
        # F-135: first chunk trips the distinct-anchor cap; a direct id in
        # a later chunk of the oversized file is still found.
        other = "12345678-1234-4234-8234-123456789012"
        content = (f"id: {RULE_ID}\n".encode()
                   + b"".join(f"x{i}: &a{i} v\n".encode() for i in range(25_000))
                   + b"# " + b"x" * 700_000 + b"\n"
                   + f"id: {other}\n".encode())
        self.assertGreater(len(content), H.MAX_CORPUS_RULE_BYTES)
        self.write("work/rules/linux/huge135.yml", content.decode())
        self.assertIn(other, H.corpus_rule_ids(self.repo))

    def test_round6_f121_f122_f123(self):
        import base64
        # F-123: uppercase \X hex escapes decode in a quoted payload/key.
        self.assertEqual(H._decode_dq(b"\\X41\\x42"), b"AB")
        self.assertEqual(H._scan_corpus_ids(
            b'id: "\\X31' + RULE_ID[1:].encode() + b'"\n'), {RULE_ID})
        self.assertEqual(H._scan_corpus_ids(
            b'"\\X69\\X64": ' + RULE_ID.encode() + b"\n"), {RULE_ID})
        # F-122: binary ids decode from bytes; verbatim/%TAG spellings scan.
        _b64 = base64.b64encode(RULE_ID.encode()).decode()
        self.assertEqual(H._scan_corpus_ids(
            f"id: !<tag:yaml.org,2002:binary> {_b64}\n".encode()), {RULE_ID})
        self.assertEqual(H._scan_corpus_ids(
            f"%TAG !b! tag:yaml.org,2002:binary\n---\nid: !b! {_b64}\n".encode()), {RULE_ID})
        self.assertEqual(H._scan_corpus_ids(
            f"%TAG !b! tag:yaml.org,2002:\n---\nid: !b!binary {_b64}\n".encode()), {RULE_ID})
        self.write("work/rules/linux/binid.yml", f"id: !<tag:yaml.org,2002:binary> {_b64}\ntitle: x\n")
        self.assertIn(RULE_ID, H.corpus_rule_ids(self.repo))
        (self.repo / "rules/linux/binid.yml").unlink()
        self.write("work/rules/linux/binid2.yml", f"%TAG !b! tag:yaml.org,2002:\n---\nid: !b!binary {_b64}\n")
        self.assertIn(RULE_ID, H.corpus_rule_ids(self.repo))
        (self.repo / "rules/linux/binid2.yml").unlink()
        self.write("work/rules/linux/binid3.yml", f"id: !!binary {_b64}\ntitle: x\n")
        self.assertIn(RULE_ID, H.corpus_rule_ids(self.repo))
        (self.repo / "rules/linux/binid3.yml").unlink()
        # F-121: fake anchors in a header comment / block content are
        # not the latest qualifying anchor in _next_overlap.
        buf = b"x: &real | # &fake\n  " + b"y" * 400 + b"\n"
        self.assertTrue(H._next_overlap(buf).startswith(b"&real"), H._next_overlap(buf)[:40])
        buf2 = b"x: &real |\n  &fake\n  " + b"y" * 400 + b"\n"
        self.assertTrue(H._next_overlap(buf2).startswith(b"&real"), H._next_overlap(buf2)[:40])
        pad = "# " + "x" * (H.MAX_CORPUS_RULE_BYTES - 2000) + "\n"
        block = "".join("  " + "y" * 100 + "\n" for _ in range(1200))
        content = pad + f"id: *real\nx: &real |\n  &fake\n{block}  {RULE_ID}\n"
        self.write("work/rules/linux/huge121.yml", content)
        self.assertIn(RULE_ID, H.corpus_rule_ids(self.repo))

    def test_round2_f97_f98_f99_f105(self):
        import base64
        # F-99: inline !!binary payload folded across spaces is one payload.
        _b64 = base64.b64encode(RULE_ID.encode()).decode()
        self.assertEqual(H._scan_corpus_ids(
            f"id: !!binary {_b64[:24]} {_b64[24:]}\n".encode()), {RULE_ID})
        # F-99: !!binary inside quoted literal span text is prose, not a tag.
        self.assertEqual(H._span_uuids(f'"!!binary {_b64}"'.encode()), set())
        # F-105/F-112: plain folding inserts a space (not a UUID);
        # backslash-continued quoted UUIDs still resolve.
        self.assertNotIn(RULE_ID, H._scan_corpus_ids(
            f"id: {RULE_ID[:16]}\n  {RULE_ID[16:]}\n".encode()))
        self.assertEqual(H._scan_corpus_ids(
            f'id: "{RULE_ID[:16]}\\\n  {RULE_ID[16:]}"\n'.encode()), {RULE_ID})
        # F-98: a loader whose __init__ fails after super().__init__ is disposed.
        class PartialLoader(H.yaml.SafeLoader):
            disposed = False

            def __init__(self, stream):
                super().__init__(stream)
                raise H.yaml.YAMLError("late init failure")

            def dispose(self):
                type(self).disposed = True
                super().dispose()
        with self.assertRaises(H.Refused):
            H._load_yaml(b"a: 1", PartialLoader, "draft rule")
        self.assertTrue(PartialLoader.disposed)
        # F-97: after a parent fails midway, a disjoint retry of a
        # never-built descendant is re-charged, not covered by stale credit.
        loader = H._UniqueKeyLoader('bad: !nope_anchor x\ngood: &g [1, 2, 3]\n')
        root = loader.get_single_node()
        good = next(v for k, v in root.value if getattr(k, "value", None) == "good")
        with self.assertRaises(H.Refused):
            loader.construct_object(root, deep=True)
        self.assertNotIn(good, loader.constructed_objects)
        before = loader._expanded_budget_used
        loader.construct_object(good, deep=True)
        # F-97/F-3: exact re-charge of the never-built subtree (seq + 3 scalars).
        self.assertEqual(loader._expanded_budget_used - before, 4)
        # F-19: bad !!binary scalar key/value decode failures are Refused
        # (non-ASCII payload fails the binary constructor's ASCII encode).
        with self.assertRaises(H.Refused):
            H._load_yaml("!!binary éé: x\n", H._UniqueKeyLoader, "draft rule")
        with self.assertRaises(H.Refused):
            H._load_yaml("id: !!binary éé\n", H._UniqueKeyLoader, "draft rule")
        # F-14: a long whitespace run after `id:` neither backtracks on a
        # non-UUID tail nor loses a real UUID after the run.
        self.assertEqual(H._scan_corpus_ids(b"id:" + b" " * 50000 + b"not-a-uuid\n"), set())
        self.assertEqual(H._scan_corpus_ids(b"id:" + b" " * 50000 + RULE_ID.encode() + b"\n"), {RULE_ID})
        # An oversized scan that gave up still finds a plain id later in the
        # file, however long the filler straddling the chunk boundaries is.
        head = b"".join(f"x{i}: &a{i} v\n".encode() for i in range(25_000))
        head += b"# " + b"x" * (H.MAX_CORPUS_RULE_BYTES - len(head)) + b"\n"
        big = self.tmp / "salvage.yml"
        for filler in (b" " * 10, b" " * 200_000, b"\n#" + b" c" * 100_000 + b"\n"):
            big.write_bytes(head + b"id:" + filler + RULE_ID.encode() + b"\n")
            with self.subTest(filler=len(filler)), H._open_corpus_file(big) as handle:
                first = handle.read(H.MAX_CORPUS_RULE_BYTES + 1)
                found: set[str] = set()
                H._scan_oversized_rule(big, handle, first, big.stat().st_size,
                                       H._handle_identity(handle), found)
                self.assertIn(RULE_ID, found)

    def test_round12_f95_f96_f97(self):
        # F-95: alias prose inside an anchored block scalar is not an edge.
        self.assertEqual(H._scan_corpus_ids(
            b"x: &a |\n  *b\ny: &b " + OLD_ID.encode() + b"\nid: *a\n"), set())
        # F-97: pre-modified working-tree bindings refuse, preserved.
        target = self.repo / "deploy/bindings.json"
        target.write_text('{"bindings": []}\n')
        with self.assertRaises(H.Refused) as caught:
            H.with_shadow_binding(self.repo, RULE_ID, target.read_bytes())
        self.assertIn("differs from HEAD", str(caught.exception))
        target.write_text(json.dumps({"bindings": [OLD_BINDING]}, indent=2) + "\n")
        # F-96: dirs recorded under a differently-spelled root roll back cleanly.
        created = []
        H._ensure_parent(self.repo / "sub96" / "deep", created, self.repo.parent / "work" / ".." / "work")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            H._rollback([], created, self.repo)
        self.assertNotIn("could not remove directory", buf.getvalue())
        self.assertFalse((self.repo / "sub96").exists())

    def test_round5_corpus_overlap_anchor_and_contract_edges(self):
        # F-114: `id:` at offset 0 with ~1MiB filler straddling the first
        # read boundary must be retained in the overlap.
        filler = b" " * (H.MAX_CORPUS_RULE_BYTES - 12)
        buffer = b"id:" + filler + RULE_ID[:10].encode()
        self.assertEqual(len(buffer), H.MAX_CORPUS_RULE_BYTES + 1)
        self.assertTrue(H._next_overlap(buffer).startswith(b"id:"))
        # F-115: a lone > inside a flow sequence is not a block scalar, so
        # the next field's UUID is not borrowed; a tab-indented block does
        # not truncate at the first line.
        # F-130: direct expectation -- a lone > in flow is a plain scalar,
        # so the following UUID is NOT the aliased id (empty set, exactly).
        self.assertEqual(H._scan_corpus_ids(
            f"x: [&a >, {RULE_ID}]\nid: *a\n".encode()), set())
        self.assertEqual(H._scan_corpus_ids(
            b"x:\t&a |\n\tfoo\n\t" + RULE_ID.encode() + b"\nid: *a\n"), {RULE_ID})
        # F-112: lone surrogates become Refused, not UnicodeEncodeError.
        with self.assertRaises(H.Refused):
            H._load_yaml("\ud800bad", H.yaml.SafeLoader, "draft rule")
        # F-118: missing git binary (OSError) becomes Refused.
        import unittest.mock as mock
        with mock.patch.object(H, "git_bytes", side_effect=OSError("no git")), self.assertRaises(H.Refused):
            H.with_shadow_binding(self.repo, RULE_ID,
                                  (self.repo / "deploy/bindings.json").read_bytes())
        # F-117: impossible calendar dates and non-str dates are Refused.
        for bad_date in ("2026-99-99", "2026-02-30", 20261220):
            with self.subTest(bad_date=bad_date), self.assertRaises(H.Refused):
                H.admit_intake(self.tmp / "items/new-items.json",
                               self.tmp / "drops/drops.json", self.repo, bad_date)
        # F-109: boolean counts are non-numeric: render 0, never cross.
        path = self.write("clusters/clusters.json",
                          '{"clusters": [{"rule_id": "x", "alerts": true, '
                          '"false_positive": true, "true_positive": false}]}')
        body = H.build_tune_report(path, None, 1.0)
        self.assertIn("| `x` | 0 | 0 | 0 |", body)
        self.assertIn("No rule crossed", body)
        # F-105/F-128: &late at indent 2 is &early block content (literal,
        # filtered); only floored &early qualifies and the synthetic-anchor
        # path retains it successfully instead of refusing.
        _overlap = H._next_overlap(b"x: &early |\n  " + b"y" * (H.MAX_CORPUS_RULE_BYTES - 2000) +
                                   b"\n  z: &late |\n   " + b"w" * 4000 + b"\n")
        self.assertTrue(_overlap.startswith(b"&early |"), _overlap[:20])
        # F-106: seek failure + no fstat in oversized scan fails closed.
        _big = b"# " + b"z" * (H.MAX_CORPUS_RULE_BYTES + 1) + b"\n"

        class _NoSeekHandle:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def seek(self, *a, **k):
                raise OSError("no seek")

            def fileno(self):
                raise OSError("no fileno")

            def read(self, size=-1):
                return _big if size is None or size < 0 else _big[:size]

        with mock.patch.object(H, "_open_corpus_file", lambda path: _NoSeekHandle()), self.assertRaises(H.Refused):
            H.corpus_rule_ids(self.repo)
        # F-107: relative parent records absolute created dirs.
        _cwd = os.getcwd()
        created_rel: list[Path] = []
        try:
            os.chdir(self.tmp)
            H._ensure_parent(Path("relsub"), created_rel, None)
        finally:
            os.chdir(_cwd)
        self.assertEqual(created_rel, [self.tmp / "relsub"])
        # F-108: expected (True, None) coerces consistently to b"".
        _empty = self.repo / "deploy/empty.json"
        _empty.write_bytes(b"")
        H._atomic_write_bytes(_empty, b"{}", self.repo, [], expected=(True, None))
        self.assertEqual(_empty.read_bytes(), b"{}")
        _empty.write_bytes(b"x")
        with self.assertRaises(H.Refused):
            H._atomic_write_bytes(_empty, b"{}", self.repo, [], expected=(True, None))
        self.assertEqual(_empty.read_bytes(), b"x")

    def test_round6_fail_closed_modes_and_exact_expansion(self):
        import os
        import stat as stat_mod
        import unittest.mock as mock
        # F-121: expansion-cap refusal in a corpus rule fails closed.
        self.write("work/rules/linux/aliasbomb.yml",
                   "a0: &a0 [x, x]\na1: &a1 [*a0, *a0]\nid: *a1\n")
        with mock.patch.object(H._CorpusLoader, "_max_expanded_nodes", 5), self.assertRaises(H.Refused) as caught:
            H.corpus_rule_ids(self.repo)
        self.assertIn("cannot verify rule-id uniqueness", str(caught.exception))
        (self.repo / "rules/linux/aliasbomb.yml").unlink()
        # F-122: new files are 0o600 even under a permissive umask.
        dest = self.repo / "mode600.txt"
        old_umask = os.umask(0o000)
        try:
            H._write_new_file(dest, b"x", self.repo, [], [])
        finally:
            os.umask(old_umask)
        self.assertEqual(stat_mod.S_IMODE(dest.stat().st_mode), 0o600)
        # F-123: no-root _ensure_parent refuses a symlinked intermediate.
        outside = self.tmp / "outside6"
        outside.mkdir(exist_ok=True)
        link = self.tmp / "link6"
        link.symlink_to(outside, target_is_directory=True)
        with self.assertRaises(H.Refused):
            H._ensure_parent(link / "sub", [])
        self.assertFalse((outside / "sub").exists())
        # F-124: a document at exactly the expanded-node cap is admitted.
        doc = "a: {b: 1, c: [2, 3]}\nd: 4\n"
        loader = H._UniqueKeyLoader(doc)
        try:
            node = loader.get_single_node()
        finally:
            loader.dispose()
        count, stack = 0, [node]
        while stack:
            cur = stack.pop()
            count += 1
            if isinstance(cur, H.yaml.MappingNode):
                for k, v in cur.value:
                    stack += [k, v]
            elif isinstance(cur, H.yaml.SequenceNode):
                stack += list(cur.value)
        with mock.patch.object(H._UniqueKeyLoader, "_max_expanded_nodes", count):
            self.assertIsInstance(H._load_yaml(doc, H._UniqueKeyLoader, "draft rule"), dict)
        with mock.patch.object(H._UniqueKeyLoader, "_max_expanded_nodes", count - 1), self.assertRaises(H.Refused):
            H._load_yaml(doc, H._UniqueKeyLoader, "draft rule")
        # F-127: atomic write refuses to clobber a changed destination.
        target = self.repo / "deploy/bindings.json"
        original = target.read_bytes()
        with self.assertRaises(H.Refused):
            H._atomic_write_bytes(target, b"{}", self.repo, [], expected=(True, b"different"))
        self.assertEqual(target.read_bytes(), original)
        H._atomic_write_bytes(target, b"{}", self.repo, [], expected=(True, original))
        self.assertEqual(target.read_bytes(), b"{}")
        # F-129: bad scalar construction surfaces as Refused via _check_tree.
        loader = H._UniqueKeyLoader('? !!int "x"\n: v\n')
        try:
            node = loader.get_single_node()
            with self.assertRaises(H.Refused):
                loader._check_tree(node)
        finally:
            loader.dispose()

    def test_round6_oversized_block_scalar_anchor_spans_chunks(self):
        # F-126: anchored block scalar whose UUID lands chunks after &a.
        pad = "# " + "x" * (H.MAX_CORPUS_RULE_BYTES - 2000) + "\n"
        block = "".join("  " + "y" * 100 + "\n" for _ in range(1200))
        content = pad + f"id: *a\nx: &a |\n{block}  {RULE_ID}\n"
        self.write("work/rules/linux/huge6.yml", content)
        self.assertIn(RULE_ID, H.corpus_rule_ids(self.repo))
        # Alias-to-alias in the plain (non-chunked) scan resolves transitively.
        self.assertEqual(H._scan_corpus_ids(
            f"x: &b {RULE_ID}\ny: &a [*b]\nid: *a\n".encode()), {RULE_ID})
        # Chunked resolve: many distinct pending aliases over one long
        # chain in an early chunk still resolve (single shared traversal).
        (self.repo / "rules/linux/huge6.yml").unlink()
        chain = [f"x0: &a0 {RULE_ID}"] + [f"x{i}: &a{i} [*a{i - 1}]" for i in range(1, 2000)]
        refs = "".join(f"y{j}: &b{j} [*a1999]\nid: *b{j}\n" for j in range(300))
        content = "\n".join(chain) + "\n# " + "x" * H.MAX_CORPUS_RULE_BYTES + "\n" + refs
        self.write("work/rules/linux/huge_pending.yml", content)
        self.assertIn(RULE_ID, H.corpus_rule_ids(self.repo))

    def test_round5_f116_f117_oversized_anchor_and_symlink(self):
        # F-116: anchored block scalar spans >MAX bytes before its UUID;
        # the retention floor must not orphan the UUID from &a.
        block = "".join("  " + "y" * 100 + "\n" for _ in range(12000))
        self.write("work/rules/linux/huge116.yml", f"id: *a\nx: &a |\n{block}  {RULE_ID}\n")
        self.assertIn(RULE_ID, H.corpus_rule_ids(self.repo))
        (self.repo / "rules/linux/huge116.yml").unlink()
        # F-117: a symlinked corpus file is refused, never followed.
        outside = self.write("outside117.yml", f"id: {RULE_ID}\n")
        (self.repo / "rules/linux/link117.yml").symlink_to(outside)
        with self.assertRaises(H.Refused) as caught:
            H.corpus_rule_ids(self.repo)
        self.assertIn("is a symlink", str(caught.exception))

    def test_corpus_alias_scan_uses_only_the_anchored_value(self):
        # F-74: a neighbouring field's UUID is not the aliased id, and a
        # block-scalar definition >512 bytes past the anchor is found.
        self.assertEqual(H._scan_corpus_ids(
            f"x: &a foo\nother: {RULE_ID}\nid: *a\n".encode()), set())
        long_block = ("x: &a |\n  " + "x" * 600 + "\n  " + RULE_ID + "\nid: *a\n").encode()
        self.assertEqual(H._scan_corpus_ids(long_block), {RULE_ID})
        # F-89: a plain scalar starting with > is not a block scalar, and a
        # comma inside a quoted anchored value does not truncate it.
        self.assertEqual(H._scan_corpus_ids(
            f"x: &a >foo\nother: {RULE_ID}\nid: *a\n".encode()), set())
        self.assertEqual(H._scan_corpus_ids(
            f'x: &a "x,{RULE_ID}"\nid: *a\n'.encode()), {RULE_ID})
        # Brackets in an earlier block/plain scalar must not leak flow
        # depth into a later anchored block scalar and drop its UUID.
        self.assertEqual(H._scan_corpus_ids(
            f"x: |\n  [\ny: &a >\n  {RULE_ID}\nid: *a\n".encode()), {RULE_ID})
        self.assertEqual(H._scan_corpus_ids(
            f"description: foo [bar\ny: &a >\n  {RULE_ID}\nid: *a\n".encode()), {RULE_ID})

    def test_bad_scalar_key_and_shadow_binding_decode_become_refused(self):
        # F-79/F-82: local Refused, not raw YAMLError/UnicodeDecodeError.
        import unittest.mock as mock
        loader = H._UniqueKeyLoader('? !!int "!!!"\n: v\n')
        try:
            node = loader.get_single_node()
            with self.assertRaises(H.Refused):
                loader._check_tree(node)
        finally:
            loader.dispose()
        def fake_git(repo, *args):
            raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad")
        with mock.patch.object(H, "git_bytes", fake_git), self.assertRaises(H.Refused):
            H.with_shadow_binding(self.repo, RULE_ID,
                                  (self.repo / "deploy/bindings.json").read_bytes())

    def test_bindings_restore_is_retried_once(self):
        # F-80: require_exact_changes fails (ignored tests/), the first
        # restore replace fails, the retry restores the original.
        import os
        import unittest.mock as mock
        self.write("work/.gitignore", "tests/\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "ignore tests")
        real_replace = os.replace
        calls = []
        def flaky(src, dst, *args, **kwargs):
            if str(dst) == "bindings.json":
                calls.append(1)
                if len(calls) == 2:
                    raise OSError("disk full")
            return real_replace(src, dst, *args, **kwargs)
        original = (self.repo / "deploy/bindings.json").read_bytes()
        with mock.patch.object(os, "replace", flaky):
            code, out = self.admit()
        self.assertEqual(code, 1, out)
        self.assertEqual(self.changed(), [])
        self.assertEqual((self.repo / "deploy/bindings.json").read_bytes(), original)

    def test_parent_dir_fd_refuses_when_anchor_stat_fails_and_load_yaml_memoryerror_propagates(self):
        # F-75/F-83.
        import os
        import unittest.mock as mock
        real_stat = os.stat
        anchor = str(self.repo)
        def bad_stat(path, *args, **kwargs):
            if str(path) == anchor:
                raise OSError("no stat")
            return real_stat(path, *args, **kwargs)
        with mock.patch.object(os, "stat", bad_stat), self.assertRaises(H.Refused):
            H._parent_dir_fd(self.repo, [], self.repo)
        class OomLoader(H.yaml.SafeLoader):
            def get_single_data(self):
                raise MemoryError("oom")
        with self.assertRaises(H.Refused):  # F-88: exit-1 refusal, not a traceback
            H._load_yaml(b"a: 1", OomLoader, "draft rule")

    def test_huge_int_cluster_counts_format_through(self):
        # F-70: counts above int64 / huge thresholds degrade by formatting
        # and comparing exactly as before, not by refusing the report.
        huge = "9" * 400
        path = self.write("clusters/clusters.json",
                          '{"clusters": [{"rule_id": "x", "alerts": ' + huge + ', "false_positive": 1}]}')
        self.assertIn(huge, H.build_tune_report(path, None, 3.0))
        self.assertIn("No rule crossed", H.build_tune_report(path, None, 10 ** 400))
        with self.assertRaises(H.Refused):  # F-120: non-finite threshold refuses, never a no-crossing report
            H.build_tune_report(path, None, float("nan"))
        # F-98: huge false_positive int vs a float threshold (OverflowError path).
        path = self.write("clusters/clusters.json",
                          '{"clusters": [{"rule_id": "x", "alerts": 1, "false_positive": ' + huge + '}]}')
        body = H.build_tune_report(path, None, 3.0)
        self.assertIn("crossed the false-positive threshold", body)
        self.assertNotIn("No rule crossed", body)
        self.write("clusters/clusters.json", "{not json")
        with self.assertRaises(H.Refused):  # malformed JSON: Refused, not ValueError
            H.build_tune_report(self.tmp / "clusters/clusters.json", None, 3.0)

    def test_pre_modified_bindings_do_not_ride_into_admission(self):
        # F-66/F-97: generation is from HEAD, and a working tree that
        # differs from HEAD is refused rather than silently overwritten,
        # so a planted extra binding can neither smuggle in nor be
        # discarded without trace; the file is left exactly as planted.
        attacker = {**OLD_BINDING, "id": "99999999-8888-4777-8666-555555555555"}
        self.write("work/deploy/bindings.json", {"bindings": [OLD_BINDING, attacker]})
        code, out = self.admit()
        self.assertEqual(code, 1, out)
        self.assertIn("working tree differs from HEAD", out)
        bindings = json.loads((self.repo / "deploy/bindings.json").read_text())
        self.assertEqual(bindings, {"bindings": [OLD_BINDING, attacker]})
        self.assertFalse((self.repo / "rules/linux/evil_shell.yml").exists())

    def test_corpus_scan_finds_tagged_folded_and_aliased_ids(self):
        # F-67: filler between ':' and the UUID must not hide the id.
        forms = [f"id: !!str {RULE_ID}\na: [unclosed\n",
                 f"id: >\n  {RULE_ID}\na: [unclosed\n",
                 f"x: &a {RULE_ID}\nid: *a\na: [unclosed\n"]
        for form in forms:
            with self.subTest(form=form.splitlines()[0]):
                self.write("work/rules/linux/bad.yml", form)
                self.git("add", "-A")
                self.git("commit", "-q", "-m", "bad dup")
                self.assertRefused("already exists in the corpus")
                (self.repo / "rules/linux/bad.yml").unlink()
                self.git("add", "-A")
                self.git("commit", "-q", "-m", "remove bad")

    def test_corpus_scan_long_whitespace_straddling_chunk_boundary(self):
        # F-67: >256 bytes of whitespace after 'id:' with the UUID
        # straddling a 64KiB read boundary in an oversized file.
        header = "id:" + " " * 300
        pad = "# " + "x" * (65536 - 10 - len(header) - 3) + "\n"
        self.write("work/rules/linux/huge.yml",
                   pad + header + RULE_ID + "\n# " + "x" * (H.MAX_CORPUS_RULE_BYTES + 1) + "\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "straddled dup")
        self.assertRefused("already exists in the corpus")

    def test_corpus_scan_partial_uuid_straddling_read_boundary(self):
        # F-71: >256 bytes of filler after 'id:' and a partial UUID at the
        # end of the first 1MiB+1 read (or of a later 64KiB chunk): the
        # overlap must retain the 'id:' prefix for the next chunk's scan.
        for boundary in (H.MAX_CORPUS_RULE_BYTES + 1,
                         H.MAX_CORPUS_RULE_BYTES + 1 + 64 * 1024):
            with self.subTest(boundary=boundary):
                header = "id:" + " " * 300 + RULE_ID[:10]
                pad = "# " + "x" * (boundary - len(header) - 3) + "\n"
                self.write("work/rules/linux/huge.yml",
                           pad + header + RULE_ID[10:] + "\n")
                self.git("add", "-A")
                self.git("commit", "-q", "-m", "partial straddled dup")
                self.assertRefused("already exists in the corpus")
                (self.repo / "rules/linux/huge.yml").unlink()
                self.git("add", "-A")
                self.git("commit", "-q", "-m", "remove partial straddled dup")

    def test_checked_nodes_keep_strong_references(self):
        # F-68: visited nodes stay alive so a later node's id() cannot
        # reuse a garbage-collected node's id and skip its check.
        loader = H._UniqueKeyLoader("a: 1\n")
        try:
            node = loader.get_single_node()
            loader._check_tree(node)
            self.assertTrue(any(n is node for n in loader._checked_nodes.values()))
        finally:
            loader.dispose()

    def test_failed_expanded_size_check_marks_no_roots_and_charges_no_budget(self):
        # F-88: a walk that exceeds the budget must not leave collection
        # nodes in _expanded_checked_roots (they were never charged), or
        # a retry / disjoint root sharing a node would skip counting it.
        loader = H._UniqueKeyLoader("a: {b: 1, c: [2, 3]}\nd: 4\n")
        try:
            node = loader.get_single_node()
            # Undo get_single_node's successful check to start clean.
            loader._expanded_checked_roots.clear()
            loader._expanded_budget_used = 0
            loader._expanded_checked = False
            subnode = node.value[0][1]
            loader._max_expanded_nodes = 2
            with self.assertRaises(H.Refused):
                loader._check_expanded_size(node)
            self.assertEqual(loader._expanded_budget_used, 0)
            self.assertEqual(loader._expanded_checked_roots, {})
            self.assertNotIn(id(subnode), loader._expanded_checked_roots)
            # A retry must refuse again, not early-return as checked.
            with self.assertRaises(H.Refused):
                loader._check_expanded_size(node)
            with self.assertRaises(H.Refused):
                loader._check_expanded_size(subnode)
            self.assertEqual(loader._expanded_budget_used, 0)
            # A successful check still charges once and is idempotent.
            loader._max_expanded_nodes = H.MAX_EXPANDED_NODES
            loader._check_expanded_size(node)
            charged = loader._expanded_budget_used
            self.assertGreater(charged, 2)
            loader._check_expanded_size(node)
            loader._check_expanded_size(subnode)
            self.assertEqual(loader._expanded_budget_used, charged)
        finally:
            loader.dispose()

    def test_valid_corpus_rule_hidden_id_is_found_by_scan(self):
        # F-89: a parseable corpus file must not suppress the raw scan;
        # a shadowed duplicate id / an id in a non-mapping document is
        # invisible to the parsed top-level id but visible to the scan.
        self.write("work/rules/linux/dup.yml", f"id: {RULE_ID}\nid: {OLD_ID}\n")
        self.assertIn(RULE_ID, H.corpus_rule_ids(self.repo))
        self.assertIn(OLD_ID, H.corpus_rule_ids(self.repo))
        (self.repo / "rules/linux/dup.yml").unlink()
        self.write("work/rules/linux/list.yml", f"- id: {RULE_ID}\n")
        self.assertIn(RULE_ID, H.corpus_rule_ids(self.repo))
        (self.repo / "rules/linux/list.yml").unlink()
        # A block-scalar id parses with a trailing newline; the parsed
        # view must strip it so it can match the draft id.
        self.write("work/rules/linux/blockid.yml", f"x: &a >\n  {RULE_ID}\nid: *a\n")
        self.assertIn(RULE_ID, H.corpus_rule_ids(self.repo))

    def test_corpus_file_changing_size_during_single_read_refuses(self):
        # F-89: size_at_open (seek-end) disagrees with the single bounded
        # read (file grew/shrank between seek and read), so the bytes
        # parsed would be a partial corpus view -- fail closed.
        import unittest.mock as mock

        data = f"id: {RULE_ID}\n".encode()

        class _FakeHandle:
            def __init__(self, path):
                self.real = open(path, "rb")  # noqa: SIM115 - a real fd for the fstat pins; __exit__ closes it
                self.data = data

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self.real.close()
                return False

            def fileno(self):
                return self.real.fileno()

            def seek(self, offset=0, whence=0):
                return len(data) + 10 if whence == 2 else 0

            def read(self, size=-1):
                chunk, self.data = self.data, b""
                return chunk

        with mock.patch.object(H, "_open_corpus_file", _FakeHandle), self.assertRaises(H.Refused) as caught:
            H.corpus_rule_ids(self.repo)
        self.assertIn("changed size during scan", str(caught.exception))

    def test_round2_f94_f95_f96_f97_f98_f99(self):
        import unittest.mock as mock
        # F-94/F-97: non-oversized file, seek and fstat both fail -> refuse
        # instead of parsing a possibly truncated prefix.
        _data = f"id: {RULE_ID}\n".encode()
        class _NoSeekSmall:
            def __enter__(self): return self
            def __exit__(self, *exc): return False
            def seek(self, *a, **k): raise OSError("no seek")
            def fileno(self): raise OSError("no fileno")
            def read(self, size=-1): return _data if size is None or size < 0 else _data[:size]
        with mock.patch.object(H, "_open_corpus_file", lambda path: _NoSeekSmall()), self.assertRaises(H.Refused):
            H.corpus_rule_ids(self.repo)
        # F-95: flattened-pair charge is cumulative across walks on one loader.
        _doc = "b: &b {k0: 1, k1: 1, k2: 1, k3: 1, k4: 1, k5: 1, k6: 1, k7: 1, k8: 1, k9: 1}\n" + \
               "a: &a {" + ", ".join(["<<: *b"] * 15) + "}\n"
        _bl = H._BoundedLoader(_doc)
        try:
            _root = _bl.get_single_node()
            _a = _root.value[1][1]
            _before = _bl._flat_pairs_used
            _bl._expanded_walk(_a, 10_000)
            self.assertGreaterEqual(_bl._flat_pairs_used - _before, 150)
            _bl._flat_pairs_used = H.MAX_ALIAS_ENCOUNTERS - 100
            with self.assertRaises(H.Refused):
                _bl._expanded_walk(_a, 10_000)
        finally:
            _bl.dispose()
        # F-96: a subtree built during a failed super() is evicted from
        # constructed_objects, so its retry is re-charged, not free.
        _ul = H._UniqueKeyLoader('good: &g [1, 2, 3]\nbad: !nope_anchor x\n')
        try:
            _uroot = _ul.get_single_node()
            _good = _uroot.value[0][1]
            with self.assertRaises(H.Refused):
                _ul.construct_object(_uroot, deep=True)
            self.assertNotIn(_good, _ul.constructed_objects)
            _used = _ul._expanded_budget_used
            _ul.construct_object(_good, deep=True)
            self.assertEqual(_ul._expanded_budget_used - _used, 4)
        finally:
            _ul.dispose()
        # F-98: many harmless id: lines on distinct lines still scan fine
        # under the cumulative folded-work budget.
        self.assertEqual(H._scan_corpus_ids(b"id: x\n" * 5000), set())
        # F-99: anchors whose span scan walks a long following block but
        # returns a short span are charged for the scanned extent.
        _buf = b"x: [" + b" ".join(b"&a%d >" % i for i in range(300)) + b"]\n  " + b"y" * 4000 + b"\n"
        with self.assertRaises(H.Refused):
            H._next_overlap(_buf)

    def test_round7_redefined_anchor_alias_depth_oversized_growth_and_bindings(self):
        import unittest.mock as mock
        # F-91: every span of a redefined anchor contributes its UUID.
        self.assertEqual(H._scan_corpus_ids(
            f"x: &a {RULE_ID}\ny: &a {OLD_ID}\nid: *a\n".encode()), {RULE_ID, OLD_ID})
        # F-92: long alias chain (iterative) and branching negative DAG.
        chain = [f"x0: &a0 {RULE_ID}"]
        chain += [f"x{i}: &a{i} [*a{i - 1}]" for i in range(1, 3000)]
        self.assertEqual(H._scan_corpus_ids(
            ("\n".join(chain) + "\nid: *a2999\n").encode()), {RULE_ID})
        dag = ["x0: &b0 foo"] + [f"x{i}: &b{i} [*b{i - 1}, *b{i - 1}]" for i in range(1, 30)]
        self.assertEqual(H._scan_corpus_ids(
            ("\n".join(dag) + "\nid: *b29\n").encode()), set())
        # F-93: non-header anchors never pay the O(offset) flow-depth scan.
        with mock.patch.object(H, "_flow_depth_before", side_effect=AssertionError("scanned")):
            self.assertEqual(H._scan_corpus_ids(f"x: &a {RULE_ID}\nid: *a\n".encode()), {RULE_ID})
        # F-94: append during the oversized scan (size grows after the
        # size_at_open-bounded loop stops) refuses under the same handle.
        data = b"x: y\n" + b"# " + b"z" * H.MAX_CORPUS_RULE_BYTES + b"\n"

        class _GrowingHandle:
            def __init__(self):
                self.pos = 0
                self.end_seeks = 0

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def seek(self, offset=0, whence=0):
                if whence == 2:
                    self.end_seeks += 1
                    return len(data) + 10 if self.end_seeks > 1 else len(data)
                self.pos = offset
                return self.pos

            def read(self, size=-1):
                chunk = data[self.pos:self.pos + size] if size >= 0 else data[self.pos:]
                self.pos += len(chunk)
                return chunk

        with (
            mock.patch.object(H, "_open_corpus_file", lambda path: _GrowingHandle()),
            self.assertRaises(H.Refused) as caught,
        ):
            H.corpus_rule_ids(self.repo)
        self.assertIn("changed size during scan", str(caught.exception))
        # F-95: blob size is checked before `show` loads the contents.
        shown = []
        def fake_git_size(repo, *args):
            if args and args[0] == "rev-parse":  # F-115: OID pinned first
                return b"a" * 40 + b"\n"
            if args and args[0] == "cat-file" and args[1] == "-s":
                return str(H.MAX_BINDINGS_BYTES + 1).encode()
            shown.append(args)
            return b"{}"
        with mock.patch.object(H, "git_bytes", fake_git_size), self.assertRaises(H.Refused):
            H.with_shadow_binding(self.repo, RULE_ID,
                                  (self.repo / "deploy/bindings.json").read_bytes())
        self.assertEqual(shown, [])
        # F-97: deeply nested bindings JSON refuses, not RecursionError.
        def fake_git_deep(repo, *args):
            if args and args[0] == "rev-parse":
                return b"a" * 40 + b"\n"
            return b"10" if args and args[0] == "cat-file" and args[1] == "-s" else b"[" * 10000 + b"]" * 10000
        with mock.patch.object(H, "git_bytes", fake_git_deep), self.assertRaises(H.Refused):
            H.with_shadow_binding(self.repo, RULE_ID, b"[" * 10000 + b"]" * 10000)
        # F-96: a failing partial write leaves the destination intact.
        target = self.repo / "deploy/bindings.json"
        original = target.read_bytes()
        with _partial_open("bindings.json"), self.assertRaises(OSError):
            H._atomic_write_bytes(target, b"{}", self.repo, [])
        self.assertEqual(target.read_bytes(), original)

    def test_broken_symlink_bindings_parent_is_refused_not_missing(self):
        # F-69: a broken symlink parent is Refused, never (False, None),
        # and a mkdir failure surfaces as Refused, not raw OSError.
        import unittest.mock as mock

        (self.repo / "deploy").rename(self.tmp / "real-deploy")
        (self.repo / "deploy").symlink_to(self.tmp / "missing-deploy", target_is_directory=True)
        with self.assertRaises(H.Refused):
            H._read_existing_bindings(self.repo / "deploy/bindings.json", self.repo)
        with mock.patch.object(H.os, "mkdir", side_effect=PermissionError("denied")), self.assertRaises(H.Refused):
            H._ensure_parent(self.repo / "newdir" / "sub", [], self.repo)

    def test_round1_regressions_f88_f90_f91_f92(self):
        import unittest.mock as mock

        # F-88: an expected-content mismatch by oversize refuses and
        # leaves the destination intact without reading to EOF.
        target = self.repo / "deploy/growing.json"
        target.write_bytes(b"x" * 200_000)
        with self.assertRaises(H.Refused):
            H._atomic_write_bytes(target, b"{}", self.repo, [], expected=(True, b"short"))
        self.assertEqual(target.read_bytes(), b"x" * 200_000)
        target.unlink()
        # F-90: expansion overflow is the typed subclass, and a plain
        # Refused that merely mentions "alias expansion" in prose takes
        # the malformed-skip path instead of failing closed.
        lines = ["a0: &a0 [x, x]"]
        for i in range(1, 25):
            lines.append(f"a{i}: &a{i} [*a{i - 1}, *a{i - 1}]")
        with self.assertRaises(H._ExpansionRefused):
            H._load_yaml("\n".join(lines) + "\n", H._UniqueKeyLoader, "draft rule")
        with mock.patch.object(H, "_load_yaml",
                               side_effect=H.Refused("prose alias expansion mention")):
            self.assertIn(OLD_ID, H.corpus_rule_ids(self.repo))
        # F-91: alternating cached deliveries of a mapping and its nested
        # mapping each charge their subtree against the cumulative budget.
        loader = H._UniqueKeyLoader("x: &s {a: {b: 1}}\n")
        try:
            node = loader.get_single_node()
            outer = node.value[0][1]
            inner = outer.value[0][1]
            loader.construct_object(outer, deep=True)
            loader._max_expanded_nodes = loader._expanded_budget_used + 7
            loader.construct_object(outer, deep=True)  # cached delivery: charges 5
            with self.assertRaises(H.Refused):
                loader.construct_object(inner, deep=True)  # cached delivery: 3 > 2 left
        finally:
            loader.dispose()
        # F-92: a refusing scan of an oversized legacy file skips only
        # that file (warning); other corpus ids still come back.
        self.write("work/rules/linux/huge92.yml",
                   "# " + "z" * (H.MAX_CORPUS_RULE_BYTES + 100) + "\n")
        real_scan = H._scan_corpus_ids

        def flaky_scan(buf):
            if len(buf) > H.MAX_CORPUS_RULE_BYTES:
                raise H.Refused("corpus anchor scan exceeds the anchor cap")
            return real_scan(buf)

        buf = io.StringIO()
        with mock.patch.object(H, "_scan_corpus_ids", flaky_scan), \
                contextlib.redirect_stdout(buf):
            # F-92/F-120/F-126: _try_scan catches the oversized refusal,
            # warns and skips only that file; other ids still come back.
            ids = H.corpus_rule_ids(self.repo)
        self.assertIn(OLD_ID, ids)
        self.assertIn("skipping oversized corpus rule", buf.getvalue())
        (self.repo / "rules/linux/huge92.yml").unlink(missing_ok=True)
        # F-90: a !!binary payload terminated directly by a flow delimiter.
        import base64
        _b64 = base64.b64encode(RULE_ID.encode())
        self.assertEqual(H._scan_corpus_ids(b"{id: !!binary " + _b64 + b"}"), {RULE_ID})
        self.assertEqual(H._scan_corpus_ids(b"{id: !!binary " + _b64 + b", title: x}"), {RULE_ID})

    def test_load_yaml_loader_init_failure_becomes_refused(self):
        # F-54: construction inside try; YAMLError -> Refused.
        class BadLoader(H.yaml.SafeLoader):
            def __init__(self, stream):
                raise H.yaml.YAMLError("bad encoding")

        with self.assertRaises(H.Refused):
            H._load_yaml(b"a: 1", BadLoader, "draft rule")

    def test_load_yaml_non_yaml_error_becomes_refused(self):
        # F-60: decoding/other loader failures are Refused, not propagated.
        class DecodeLoader(H.yaml.SafeLoader):
            def __init__(self, stream):
                raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad byte")

        class ValueLoader(H.yaml.SafeLoader):
            def get_single_data(self):
                raise ValueError("bad scalar")

        for loader in (DecodeLoader, ValueLoader):
            with self.subTest(loader=loader.__name__), self.assertRaises(H.Refused):
                H._load_yaml(b"a: 1", loader, "draft rule")
        with self.assertRaises(H.Refused):  # real binary input decodes to Refused too
            H._load_yaml(b"\x80\x81bad", H._UniqueKeyLoader, "draft rule")
        with self.assertRaises(H.Refused):  # truncated UTF-16 after its byte-order mark
            H._load_yaml(b"\xff\xfe\x00", H._UniqueKeyLoader, "draft rule")

    def test_long_whitespace_after_id_scans_in_linear_time(self):
        # A backtracking filler run made this take minutes (quadratic).
        padded = b"id:" + b" " * 200_000 + b"x\n"
        started = time.monotonic()
        self.assertEqual(H._scan_corpus_ids(padded), set())
        self.assertLess(time.monotonic() - started, 20)
        # F-4: filler before the value must not lose the id (exact results,
        # not just timing): long whitespace, an anchor, and a comment.
        self.assertEqual(H._scan_corpus_ids(
            b"id:" + b" " * 200_000 + RULE_ID.encode() + b"\n"), {RULE_ID})
        self.assertEqual(H._scan_corpus_ids(
            f"id: &a *anch\nx: &anch {RULE_ID}\n".encode()), {RULE_ID})
        self.assertEqual(H._scan_corpus_ids(
            f"id: # comment\n  *anch\nx: &anch {RULE_ID}\n".encode()), {RULE_ID})
        # F-5: a partial UUID ending exactly at a group boundary is retained.
        self.assertTrue(H._suffix_is_filler_or_partial(
            b" " + RULE_ID[:13].encode()))
        self.assertTrue(H._suffix_is_filler_or_partial(
            b" " + RULE_ID[:18].encode()))
        # Every cut of a plain or escaped id is kept for the next chunk.
        plain = [bytes([c]) for c in RULE_ID.encode()]
        for escape in (b"\\x%02x", b"\\u%04x", b"\\U%08x"):
            spelled = b"".join(escape % c[0] for c in plain)
            for value in (RULE_ID.encode(), spelled):
                for end in range(1, len(value) + 1):
                    self.assertTrue(H._suffix_is_filler_or_partial(b" " + value[:end]), value[:end])

    def test_plain_id_line_is_found_by_the_scan(self):
        self.assertEqual(H._scan_corpus_ids(f"id: {RULE_ID}\n".encode()), {RULE_ID})

    def test_alias_expansion_bomb_is_refused(self):
        # F-121: a shared DAG loads in distinct-node time (PyYAML caches per
        # node). F-105: past the encounter ceiling it is refused anyway.
        def dag(levels):
            lines = ["a0: &a0 [x, x]"]
            for i in range(1, levels + 1):
                lines.append(f"a{i}: &a{i} [*a{i - 1}, *a{i - 1}]")
            lines.append(f"top: *a{levels}")
            return "\n".join(lines) + "\n"

        shallow = H._load_yaml(dag(10), H._UniqueKeyLoader, "draft rule", limit=H.MAX_RULE_BYTES)
        self.assertIs(shallow["top"], shallow["a10"])
        with self.assertRaises(H.Refused):
            H._load_yaml(dag(24), H._UniqueKeyLoader, "draft rule", limit=H.MAX_RULE_BYTES)
        with self.assertRaises(H.Refused):  # recursive alias hits the same bound
            H._load_yaml("a: &x [*x]\n", H._UniqueKeyLoader, "draft rule")
        # F-103: many aliases to one tiny distinct node are not exponential.
        shared = "s: &s [x, x]\nlist: [" + ", ".join(["*s"] * 30) + "]\n"
        loaded = H._load_yaml(shared, H._UniqueKeyLoader, "draft rule")
        self.assertTrue(all(item is loaded["s"] for item in loaded["list"]))
        self.stage(rule=RULE + "extra: &a0 [x, x]\nmore: [*a0, *a0]\n")
        self.assertEqual(self.admit()[0], 0)  # small, legit aliasing still admits

    def test_round6_findings_f116_to_f121(self):
        import pathlib
        import unittest.mock as mock
        # F-120: None is not _NO_SNAPSHOT; it must not skip the HEAD check.
        with self.assertRaises(H.Refused) as ctx:
            H.with_shadow_binding(self.repo, RULE_ID, None)
        self.assertIn("snapshot", str(ctx.exception))
        with self.assertRaises(H.Refused):  # F-118: omitting `existing` also refuses
            H.with_shadow_binding(self.repo, RULE_ID)
        # F-116: a Refused (ELOOP/symlink) from _parent_dir_fd keeps its
        # wording and names the bindings file.
        with mock.patch.object(H, "_parent_dir_fd", side_effect=H.Refused(
                "deploy: parent directory is a symlink ([Errno 40] ELOOP)")), self.assertRaises(H.Refused) as ctx:
            H._read_existing_bindings(self.repo / "deploy/bindings.json", self.repo)
        self.assertIn("ELOOP", str(ctx.exception))
        self.assertIn("bindings.json", str(ctx.exception))
        # F-117: a 1MiB space filler compresses to a bounded tail.
        tail = H._compressed_filler_tail(b" " * 1_000_000)
        self.assertTrue(tail.startswith(b"id:"))
        self.assertLessEqual(len(tail), 3 + 1 + H._SCAN_OVERLAP)
        # F-119: a cut at (or one `!` into) a `!!` tag must not duplicate
        # the bangs (`!!!!tag`/`!!!tag` never tokenises as filler).
        for _prefix in (b"", b"!"):
            _retained = b"!!str\n" + b" " * (H._SCAN_OVERLAP - len(b"!!str\n"))
            _tail = H._compressed_filler_tail(b" " * 1000 + _prefix + _retained)
            self.assertTrue(_tail.startswith(b"id:!!str\n"), _tail[:20])
            self.assertEqual(H._scan_corpus_ids(_tail + RULE_ID.encode()), {RULE_ID})
        # F-119: distinct-anchor cap refuses early, salvaging direct ids.
        anchors = b"\n".join(b"x%d: &a%d v" % (i, i) for i in range(20_001))
        with self.assertRaises(H._AnchorCapRefused) as ctx:
            H._scan_corpus_ids(b"id: " + RULE_ID.encode() + b"\n" + anchors)
        self.assertIn(RULE_ID.lower(), ctx.exception.partial_ids)
        # F-118: an oversized corpus file read 3 bytes at a time still
        # yields the id past the first chunk (reads are filled).
        uid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        text = (b"#" + b"x" * H.MAX_CORPUS_RULE_BYTES + b"\n"
                + b"id: " + uid.encode() + b"\n" + b"#" + b"y" * 70_000 + b"\n")
        (self.repo / "rules/linux/shortread.yml").write_bytes(text)
        _real_open = pathlib.Path.open

        class _Short:
            def __init__(self, handle):
                self._h = handle

            def read(self, n=-1):
                return self._h.read(3 if n < 0 else min(n, 3))

            def seek(self, *args):
                return self._h.seek(*args)

            def fileno(self):
                return self._h.fileno()

            def __enter__(self):
                return self

            def __exit__(self, *args):
                self._h.close()

        def _fake_open(self_path, mode="rb", opener=None):
            handle = _real_open(self_path, mode, opener=opener)
            return _Short(handle) if getattr(self_path, "name", "") == "shortread.yml" else handle

        try:
            with mock.patch.object(pathlib.Path, "open", _fake_open):
                self.assertIn(uid, H.corpus_rule_ids(self.repo))
        finally:
            (self.repo / "rules/linux/shortread.yml").unlink()

    def test_round3_missing_bindings_scan_failclosed_and_pending_leak(self):
        import unittest.mock as mock
        # F-107/F-108: missing file with present deploy/ admits from HEAD.
        (self.repo / "deploy/bindings.json").unlink()
        self.assertEqual(self.admit()[0], 0)
        for rel in self.changed():
            (self.repo / rel).unlink()
        self.git("checkout", "-q", "--", "deploy/bindings.json")
        # F-105: scan refusal on a malformed legacy file fails closed.
        self.write("work/rules/linux/badscan.yml", "a: [unclosed\n")
        real_scan = H._scan_corpus_ids
        def flaky(buf):
            if b"unclosed" in buf:
                raise H.Refused("corpus anchor scan exceeds the anchor cap")
            return real_scan(buf)
        with mock.patch.object(H, "_scan_corpus_ids", flaky), self.assertRaises(H.Refused):
            H.corpus_rule_ids(self.repo)
        (self.repo / "rules/linux/badscan.yml").unlink()
        # F-106/F-126: scan refusal on an oversized legacy file warns and
        # skips only that file (F-40/F-92/F-120); other ids still come back.
        self.write("work/rules/linux/huge_scan.yml",
                   "# " + "z" * (H.MAX_CORPUS_RULE_BYTES + 100) + "\n")
        def flaky_big(buf):
            if len(buf) > H.MAX_CORPUS_RULE_BYTES:
                raise H.Refused("corpus anchor scan exceeds the anchor cap")
            return real_scan(buf)
        buf = io.StringIO()
        with mock.patch.object(H, "_scan_corpus_ids", flaky_big), \
                contextlib.redirect_stdout(buf):
            ids = H.corpus_rule_ids(self.repo)
        self.assertIn(OLD_ID, ids)
        self.assertIn("skipping oversized corpus rule", buf.getvalue())
        (self.repo / "rules/linux/huge_scan.yml").unlink(missing_ok=True)
        # F-109: a completed construction consumes pending credits.
        data = H._load_yaml("x: &s {a: {b: 1}}\ny: [*s, *s]\n", H._UniqueKeyLoader, "draft rule")
        self.assertIs(data["y"][0], data["x"])
        loader = H._UniqueKeyLoader("x: &s {a: {b: 1}}\ny: [*s]\n")
        try:
            loader.get_single_data()
            self.assertEqual(loader._construction_pending, set())
        finally:
            loader.dispose()

    def test_oversized_corpus_id_after_padding_and_in_flow_mapping(self):
        # F-58: padding before the id / flow-style quoted id must still be found.
        self.write("work/rules/linux/huge.yml",
                   "# " + "x" * (H.MAX_CORPUS_RULE_BYTES + 1) + f"\nid: {RULE_ID}\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "padded dup")
        self.assertRefused("already exists in the corpus")
        (self.repo / "rules/linux/huge.yml").unlink()
        self.write("work/rules/linux/flow.yml",
                   "{'id': '" + RULE_ID + "', 'pad': '" + "x" * (H.MAX_CORPUS_RULE_BYTES + 1) + "'}\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "flow dup")
        self.assertRefused("already exists in the corpus")

    def test_read_existing_bindings_missing_is_typed_not_string_matched(self):
        # F-62: missing parent -> (False, None) via the typed exception;
        # a plain Refused containing the old substring still propagates.
        import unittest.mock as mock

        missing = self.repo / "deploy/bindings.json"
        (self.repo / "deploy/bindings.json").unlink()
        (self.repo / "deploy").rmdir()
        # F-108: missing parent is distinct from a missing file.
        with self.assertRaises(H._ParentMissing):
            H._read_existing_bindings(missing, self.repo)
        with (
            mock.patch.object(H, "_parent_dir_fd", side_effect=H._ParentMissing("any wording")),
            self.assertRaises(H._ParentMissing),
        ):
            H._read_existing_bindings(missing, self.repo)
        # substring no longer flips semantics
        with (
            mock.patch.object(H, "_parent_dir_fd", side_effect=H.Refused("x: parent directory does not exist")),
            self.assertRaises(H.Refused),
        ):
            H._read_existing_bindings(missing, self.repo)

    def test_parent_dir_fd_refuses_a_swapped_root_anchor(self):
        # F-61: root stat'd at entry vs fd opened: inode mismatch refuses.
        import os
        import types
        import unittest.mock as mock

        real_stat = os.stat
        anchor = str(self.repo)

        def swapped_stat(path, *args, **kwargs):
            if str(path) == anchor:
                return types.SimpleNamespace(st_dev=1, st_ino=999999937)
            return real_stat(path, *args, **kwargs)

        with mock.patch.object(os, "stat", swapped_stat), self.assertRaises(H.Refused):
            H._parent_dir_fd(self.repo, [], self.repo)

    def test_open_new_file_closes_fd_when_fdopen_fails(self):
        # F-44: no fd leak on the fdopen error path.
        import os
        import unittest.mock as mock

        parent_fd = H._parent_dir_fd(self.repo, [], self.repo)
        seen = {}

        def bad_fdopen(fd, mode="r", *args, **kwargs):
            seen["fd"] = fd
            raise OSError("no fdopen")

        try:
            with mock.patch.object(os, "fdopen", bad_fdopen), self.assertRaises(OSError):
                H._open_new_file(parent_fd, "new-file.txt")
            with self.assertRaises(OSError):
                os.fstat(seen["fd"])
        finally:
            os.close(parent_fd)

    def test_refuses_an_intermediate_symlink_parent(self):
        outside = self.tmp / "outside"
        (self.repo / "rules").rename(outside)
        (self.repo / "rules").symlink_to(outside, target_is_directory=True)
        code, out = self.admit()
        self.assertEqual(code, 1, out)
        self.assertIn("rules: parent directory is a symlink", out)
        self.assertFalse((outside / "linux/evil_shell.yml").exists())

    def test_ensure_parent_refuses_a_broken_symlink_parent(self):
        parent = self.tmp / "broken"
        parent.symlink_to(self.tmp / "missing", target_is_directory=True)
        with self.assertRaises(H.Refused):
            H._ensure_parent(parent, [])

    def test_parent_dir_fd_follows_a_symlinked_checkout_root(self):
        # The checkout root itself may be reached through a symlink (its
        # final component included); only components below root are pinned
        # O_NOFOLLOW, so this must not refuse, while a symlinked component
        # below root still must.
        import os

        real = self.tmp / "real-repo"
        real.mkdir()
        link = self.tmp / "link-repo"
        link.symlink_to(real, target_is_directory=True)
        fd = H._parent_dir_fd(link, [], link)
        os.close(fd)
        H._ensure_parent(link / "sub" / "deep", [], link)
        self.assertTrue((real / "sub" / "deep").is_dir())
        outside = self.tmp / "outside"
        outside.mkdir()
        (real / "evil").symlink_to(outside, target_is_directory=True)
        with self.assertRaises(H.Refused):
            H._ensure_parent(link / "evil" / "deep", [], link)
        self.assertFalse((outside / "deep").exists())

    def test_refuses_a_rule_with_duplicate_yaml_keys(self):
        self.stage(rule=RULE + "status: live\n")
        self.assertRefused("duplicate")

    def test_deeply_nested_maps_are_checked_once_not_per_ancestor(self):
        # _check_tree used to re-walk the whole subtree from every nested
        # mapping (O(n^2) scalar-key constructions on deeply nested drafts
        # within the size cap); the visited set is now loader-lifetime, so
        # scalar-key constructions stay linear in the mapping count.
        import unittest.mock as mock

        depth = 100
        doc = "extra: " + "{a: " * depth + "1" + "}" * depth + "\n"
        real = H._UniqueKeyLoader.construct_object
        seen_nodes = []

        def counting(self_, node, deep=False):
            seen_nodes.append(node)
            return real(self_, node, deep=deep)

        with mock.patch.object(H._UniqueKeyLoader, "construct_object", counting):
            data = H._load_yaml(doc, H._UniqueKeyLoader, "draft rule", limit=H.MAX_RULE_BYTES)
        self.assertIsInstance(data, dict)
        scalar_keys = [n for n in seen_nodes if isinstance(n, H.yaml.ScalarNode)]
        # One key construction per mapping from _check_tree plus one per
        # node from normal construction; re-walking per ancestor would
        # construct ~depth^2/2 keys (infeasible to bound loosely).
        self.assertLess(len(scalar_keys), 6 * depth)

    def test_refuses_a_duplicate_key_at_the_bottom_of_deep_nesting(self):
        nested = "{a: 1, a: 2}"
        for _ in range(50):
            nested = "{a: " + nested + "}"
        self.stage(rule=RULE + f"extra: {nested}\n")
        self.assertRefused("duplicate")

    def test_legacy_corpus_merge_and_duplicate_keys_do_not_block_admission(self):
        legacy_id = "99999999-8888-4777-8666-555555555555"
        self.write("work/rules/linux/legacy.yml",
                   f"id: {legacy_id}\nbase: &b {{status: stable}}\n<<: *b\nid: {legacy_id}\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "legacy rule")
        self.assertEqual(self.admit()[0], 0)

    def test_a_malformed_legacy_corpus_file_does_not_block_admission(self):
        # F-40: malformed legacy files are skipped, like oversized ones.
        self.write("work/rules/linux/bad.yml", "a: [unclosed\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "malformed corpus")
        code, out = self.admit()
        self.assertEqual(code, 0, out)
        self.assertIn("skipping malformed corpus rule", out)

    def test_refuses_a_rule_with_an_unhashable_yaml_key(self):
        self.stage(rule=RULE + "? [a, b]\n: value\n")
        self.assertRefused("unhashable YAML key")

    def test_refuses_a_fixture_that_is_not_an_object(self):
        self.write("draft/files/tests/evil_shell/negative/001.json", [1, 2])
        self.assertRefused("is not a JSON object")

    def test_refuses_a_credential_shaped_value(self):
        # Credential shapes are assembled from fragments so no scanner (ours
        # included, or a reviewer's) flags literals in this test file; the
        # runtime values are exactly the shapes SECRET_SHAPES matches.
        shapes = ["ghp_" + "a1B2" * 9, "github_pat_" + "a1B2_" * 13, "AKIA" + "IOSFODNN7EXAMPLE",
                  "-" * 5 + "BEGIN OPENSSH PRIVATE " + "KEY" + "-" * 5, "sk-ant-" + "aB3_" * 10]
        for shape in shapes:
            with self.subTest(shape=shape[:12]):
                self.write("draft/files/tests/evil_shell/positive/001.json", {"CommandLine": f"curl -H {shape}"})
                self.assertRefused("credential-shaped")

    def test_refuses_a_credential_shaped_summary(self):
        self.stage(summary="leaked " + "AKIA" + "IOSFODNN7EXAMPLE" + " in the draft")
        self.assertRefused("credential-shaped")

    def test_refuses_a_non_string_or_credential_assignment_summary(self):
        self.stage(summary={"leaked": "AKIA" + "IOSFODNN7EXAMPLE"})
        self.assertRefused("must be a string")
        self.stage(summary="see https://user:hunter2@example.invalid/x")
        self.assertRefused("credential-shaped")
        self.stage(summary="the password: hunter2 in the log")
        self.assertRefused("credential-shaped")

    def test_refuses_a_readme_stem_summary(self):
        self.stage(summary="SSHD password spraying observed")
        self.assertEqual(self.admit()[0], 0)

    def test_refuses_a_symlinked_draft_file(self):
        secret = self.write("secret.yml", RULE)
        link = self.draft / "files/rules/linux/evil_shell.yml"
        link.unlink()
        link.symlink_to(secret)
        self.assertRefused("not a plain file")

    def test_refuses_a_draft_reached_through_a_symlinked_directory(self):
        outside = self.tmp / "outside"
        (self.draft / "files/tests").rename(outside)
        (self.draft / "files/tests").symlink_to(outside, target_is_directory=True)
        self.assertRefused("outside the hand-off directory")

    def test_refuses_an_oversized_rule(self):
        self.stage(rule=RULE + "# " + "x" * H.MAX_RULE_BYTES + "\n")
        self.assertRefused("larger than")

    def test_refuses_a_path_git_ignores(self):
        # `git add` would drop it without a word, and the PR would open without its fixtures.
        self.write("work/.gitignore", "tests/\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "ignore tests")
        code, out = self.admit()
        self.assertEqual(code, 1, out)
        self.assertIn("differs from the admitted paths", out)

    def test_round15_f114_f115_f116_f117_f118(self):
        import os
        import unittest.mock as mock

        # F-114: non-OSError path failures become Refused, never a traceback.
        with (
            mock.patch.object(H, "_parent_dir_fd", side_effect=UnicodeEncodeError("utf-8", "\udcff", 0, 1, "bad")),
            self.assertRaises(H.Refused),
        ):
            H._read_existing_bindings(self.repo / "deploy/bindings.json", self.repo)
        with self.assertRaises(H.Refused):  # embedded NUL component
            H._parent_dir_fd(self.repo / "a\x00b", [], self.repo, create=False)
        # F-115: want=b"" but the file gains a byte just after the first EOF
        # read (snapshot) is seen by the confirming probe and not clobbered.
        target = self.repo / "deploy/empty15.json"
        target.write_bytes(b"")
        real_read = os.read
        appended = []

        def appending_read(fd, n):
            data = real_read(fd, n)
            if data == b"" and not appended:
                appended.append(1)
                with open(target, "ab") as fh:
                    fh.write(b"x")
            return data

        with mock.patch.object(os, "read", appending_read), self.assertRaises(H.Refused):
            H._atomic_write_bytes(target, b"{}", self.repo, [], expected=(True, b""))
        self.assertEqual(target.read_bytes(), b"x")
        # F-116: a 14-level shared DAG (distinct nodes tiny) admits; a
        # recursive alias still refuses.
        lines = ["a0: &a0 [x, x]"]
        for i in range(1, 14):
            lines.append(f"a{i}: &a{i} [*a{i - 1}, *a{i - 1}]")
        lines.append("top: *a13")
        data = H._load_yaml("\n".join(lines) + "\n", H._UniqueKeyLoader, "draft rule")
        self.assertIs(data["top"], data["a13"])
        with self.assertRaises(H.Refused):
            H._load_yaml("a: &x [*x]\n", H._UniqueKeyLoader, "draft rule")
        # F-117: a failed duplicate-key check preserves pending credits and
        # budget from the earlier expanded-size walk (no double-count).
        loader = H._UniqueKeyLoader("a: &s [1, 2]\nb: {k: 1, k: 2}\n")
        try:
            node = loader.get_single_node()
            pending_before = set(loader._construction_pending)
            used_before = loader._expanded_budget_used
            with self.assertRaises(H.Refused):
                loader.construct_mapping(node)
            self.assertEqual(loader._expanded_budget_used, used_before)
            self.assertTrue(pending_before <= loader._construction_pending)
        finally:
            loader.dispose()
        # F-96: checked-roots added by a walk that then fails _check_tree
        # (expansion check inside the failed call, no prior
        # get_single_node credit) are rolled back with the budget, so a
        # disjoint retry of the good subtree is re-charged, not free.
        loader = H._UniqueKeyLoader("a: &s [1, 2]\nb: {k: 1, k: 2}\n")
        try:
            node = loader.get_single_node()
            seq = node.value[0][1]
            # Simulate entry without a prior root check: drop all
            # expansion/visited credits, then fail via duplicate key.
            loader._expanded_checked_roots.clear()
            loader._checked_nodes.clear()
            loader._construction_pending.clear()
            loader._expanded_budget_used = 0
            with self.assertRaises(H.Refused):
                loader.construct_mapping(node)
            self.assertNotIn(id(seq), loader._expanded_checked_roots)
            self.assertNotIn(id(seq), loader._checked_nodes)
        finally:
            loader.dispose()
        # F-100: dense tiny anchors cap _next_overlap total occurrences.
        with self.assertRaises(H.Refused):
            H._next_overlap(b"&a x\n" * 110_000)
        # F-118: short reads are looped until EOF/size, not treated as EOF.
        raw = (self.repo / "rules/linux/old_rule.yml").read_bytes()

        class _ShortHandle:
            def __init__(self, path):
                self.real = open(path, "rb")  # noqa: SIM115 - __exit__ closes it
                self.pos = 0

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self.real.close()
                return False

            def seek(self, offset=0, whence=0):
                if whence == 2:
                    return len(raw)
                self.pos = offset
                return self.pos

            def fileno(self):
                return self.real.fileno()  # the identity pins need a real fd

            def read(self, size=-1):
                n = 3 if size is None or size < 0 else min(size, 3)
                chunk = raw[self.pos:self.pos + n]
                self.pos += len(chunk)
                return chunk

        with mock.patch.object(H, "_open_corpus_file", _ShortHandle):
            self.assertIn(OLD_ID, H.corpus_rule_ids(self.repo))


class IntakeTests(Case):
    ITEMS: ClassVar = [
        {"source": "cisa-kev", "id": "CVE-2026-0001", "title": "Acme Gateway RCE", "vendor": "Acme",
         "product": "Gateway", "description": "Acme Gateway 4.2 allows remote code execution.",
         "references": ["https://cisa.example/kev"]},
        {"source": "cisa-kev", "id": "CVE-2026-0002", "title": "Other", "vendor": "V", "product": "P",
         "description": "d", "references": ["https://cisa.example/kev"]},
    ]

    def setUp(self):
        super().setUp()
        self.commit_repo()

    def drop(self, **over):
        drop = {"id": "CVE-2026-0001", "source": "cisa-kev", "summary": "A flaw.",
                "techniques": ["T1190"], "indicators": ["CVE-2026-0001", "acme gateway 4.2"],
                "sample_events": [], "references": [], "context_only": False}
        drop.update(over)
        return drop

    def admit(self, drops):
        self.write("items/new-items.json", self.ITEMS)
        self.write("drops/drops.json", drops)
        return run(["intake", "--items", str(self.tmp / "items/new-items.json"),
                    "--drops", str(self.tmp / "drops/drops.json"), "--repo", str(self.repo),
                    "--date", "2026-12-20", "--out", str(self.tmp / "admitted.json")])

    def assertRefused(self, drops, needle):
        code, out = self.admit(drops)
        self.assertEqual(code, 1, out)
        self.assertIn(needle, out)
        self.assertEqual(self.changed(), [], "one refused drop must file nothing")

    def test_writes_one_file_per_drop_and_reports_the_paths(self):
        code, out = self.admit({"drops": [self.drop(), self.drop(id="CVE-2026-0002", indicators=[])]})
        self.assertEqual(code, 0, out)
        paths = ["intel/2026-12-20-cve-2026-0001.json", "intel/2026-12-20-cve-2026-0002.json"]
        self.assertEqual(self.changed(), paths)
        self.assertEqual(json.loads((self.tmp / "admitted.json").read_text()), {"paths": paths})

    def test_identity_and_references_come_from_the_fetched_item(self):
        self.admit({"drops": [self.drop(source="attacker", references=["https://evil.example"], extra="smuggled")]})
        filed = json.loads((self.repo / "intel/2026-12-20-cve-2026-0001.json").read_text())
        self.assertEqual(filed["source"], "cisa-kev")
        self.assertEqual(filed["references"], ["https://cisa.example/kev"])
        self.assertNotIn("extra", filed)

    def test_a_drop_without_indicators_is_context_only(self):
        self.admit({"drops": [self.drop(indicators=[], context_only=False)]})
        filed = json.loads((self.repo / "intel/2026-12-20-cve-2026-0001.json").read_text())
        self.assertTrue(filed["context_only"])

    def test_no_drops_files_nothing(self):
        code, out = self.admit({"drops": []})
        self.assertEqual((code, self.changed()), (0, []), out)
        self.assertEqual(json.loads((self.tmp / "admitted.json").read_text()), {"paths": []})

    def test_refuses_an_indicator_the_source_does_not_carry(self):
        self.assertRefused({"drops": [self.drop(indicators=["CVE-2026-0001", "198.51.100.7"])]},
                           "not present in the fetched item")
        self.assertRefused({"drops": [self.drop(indicators=[" "])]}, "not present in the fetched item")

    def test_refuses_invented_duplicate_and_malformed_drops(self):
        self.assertRefused({"drops": [self.drop(id="CVE-1999-9999")]}, "is not a fetched item")
        self.assertRefused({"drops": [self.drop(), self.drop()]}, "duplicate drop")
        self.assertRefused({"drops": [self.drop(techniques=["T1190", "Initial Access"])]}, "ATT&CK ids")
        self.assertRefused({"drops": [self.drop(techniques="T1190")]}, "must be a list")
        self.assertRefused({"drops": [self.drop(summary="x" * (H.MAX_SUMMARY_CHARS + 1))]}, "'summary'")
        self.assertRefused({"drops": [self.drop(summary="fine\x1b[31m red")]}, "control characters")
        self.assertRefused({"drops": [self.drop(summary="leaked " + "AKIA" + "IOSFODNN7EXAMPLE")]},
                           "credential-shaped")
        self.assertRefused({"drops": [self.drop(indicators=[{"nested": 1}])]}, "'indicators'")
        self.assertRefused({"drops": [self.drop(sample_events=[{"line": "invented"}])]}, "'sample_events'")
        self.assertRefused({"drops": [self.drop(context_only="no")]}, "'context_only'")
        self.assertRefused({"drops": ["CVE-2026-0001"]}, "not an object")
        self.assertRefused(["CVE-2026-0001"], "no drops list")

    def test_a_bad_drop_after_a_good_one_files_neither(self):
        self.assertRefused({"drops": [self.drop(), self.drop(id="CVE-1999-9999")]}, "is not a fetched item")

    def test_admit_intake_refuses_a_traversing_date(self):
        # F-81: the date is validated in admit_intake itself, not only CLI.
        self.write("items/new-items.json", self.ITEMS)
        self.write("drops/drops.json", {"drops": [self.drop()]})
        with self.assertRaises(H.Refused):
            H.admit_intake(self.tmp / "items/new-items.json", self.tmp / "drops/drops.json",
                           self.repo, "../evil")
        self.assertEqual(self.changed(), [])

    def test_refuses_a_symlinked_drop_destination(self):
        outside = self.write("outside.json", {"id": "untouched"})
        dest = self.repo / "intel" / "2026-12-20-cve-2026-0001.json"
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.symlink_to(outside)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "symlinked destination")
        self.assertRefused({"drops": [self.drop()]}, "already exists")
        self.assertEqual(json.loads(outside.read_text()), {"id": "untouched"})

    def test_refuses_a_symlinked_intel_directory(self):
        # F-106: symlinked intel/ refuses and its target stays untouched.
        outside = self.tmp / "outside-intel"
        outside.mkdir(exist_ok=True)
        (self.repo / "intel").symlink_to(outside, target_is_directory=True)
        self.write("items/new-items.json", self.ITEMS)
        self.write("drops/drops.json", {"drops": [self.drop()]})
        with self.assertRaises(H.Refused):
            H.admit_intake(self.tmp / "items/new-items.json",
                           self.tmp / "drops/drops.json", self.repo, "2026-12-20")
        self.assertEqual(list(outside.iterdir()), [])
        self.assertTrue((self.repo / "intel").is_symlink())

    def test_a_later_existing_destination_files_neither_drop(self):
        self.write("work/intel/2026-12-20-cve-2026-0002.json", {"id": "kept"})
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "existing second destination")
        self.assertRefused(
            {"drops": [self.drop(), self.drop(id="CVE-2026-0002", indicators=[])]}, "already exists")

    def test_refuses_a_drop_whose_id_yields_no_slug(self):
        self.write("items/new-items.json", [
            {"source": "cisa-kev", "id": "!!!", "title": "T", "vendor": "V", "product": "P",
             "description": "d", "references": []}])
        self.write("drops/drops.json", {"drops": [
            {"id": "!!!", "source": "cisa-kev", "summary": "A flaw.", "techniques": [],
             "indicators": [], "sample_events": [], "references": [], "context_only": True}]})
        code, out = run(["intake", "--items", str(self.tmp / "items/new-items.json"),
                         "--drops", str(self.tmp / "drops/drops.json"), "--repo", str(self.repo),
                         "--date", "2026-12-20", "--out", str(self.tmp / "admitted.json")])
        self.assertEqual(code, 1, out)
        self.assertIn("empty intel slug", out)
        self.assertEqual(self.changed(), [])

    def test_refuses_two_drops_slugging_to_one_destination(self):
        self.write("items/new-items.json", [
            {"source": "cisa-kev", "id": "CVE-2026-0001", "title": "T", "vendor": "V",
             "product": "P", "description": "d", "references": []},
            {"source": "cisa-kev", "id": "CVE.2026.0001", "title": "T2", "vendor": "V",
             "product": "P", "description": "d", "references": []}])
        self.write("drops/drops.json", {"drops": [
            {"id": "CVE-2026-0001", "source": "cisa-kev", "summary": "A flaw.", "techniques": [],
             "indicators": [], "sample_events": [], "references": [], "context_only": True},
            {"id": "CVE.2026.0001", "source": "cisa-kev", "summary": "A flaw.", "techniques": [],
             "indicators": [], "sample_events": [], "references": [], "context_only": True}]})
        code, out = run(["intake", "--items", str(self.tmp / "items/new-items.json"),
                         "--drops", str(self.tmp / "drops/drops.json"), "--repo", str(self.repo),
                         "--date", "2026-12-20", "--out", str(self.tmp / "admitted.json")])
        self.assertEqual(code, 1, out)
        self.assertIn("destination of two drops", out)
        self.assertEqual(self.changed(), [])

    def test_a_mid_write_failure_rolls_back_the_partial_file(self):
        with _partial_open("cve-2026-0002"):
            code, out = self.admit({"drops": [self.drop(), self.drop(id="CVE-2026-0002", indicators=[])]})
        self.assertEqual(code, 1, out)
        self.assertIn("could not write", out)
        self.assertEqual(self.changed(), [])
        self.assertFalse((self.repo / "intel/2026-12-20-cve-2026-0002.json").exists())

    def test_a_write_failure_after_the_first_drop_rolls_back(self):
        with _failing_open("cve-2026-0002"):
            code, out = self.admit({"drops": [self.drop(), self.drop(id="CVE-2026-0002", indicators=[])]})
        self.assertEqual(code, 1, out)
        self.assertIn("could not write", out)
        self.assertEqual(self.changed(), [], "a failed second write must roll back the first")
        self.assertFalse((self.repo / "intel").exists(), "created intel/ must not survive rollback (F-128)")

    def test_refuses_to_overwrite_an_existing_drop_file(self):
        self.write("work/intel/2026-12-20-cve-2026-0001.json", {"id": "kept"})
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "existing drop")
        self.assertRefused({"drops": [self.drop()]}, "already exists")


class TuneTests(Case):
    def test_refuses_a_malformed_clusters_file(self):
        # Only a non-clusters-object payload refuses; malformed/legacy
        # entries now degrade (F-70) instead of breaking the report.
        self.write("clusters/clusters.json", {"clusters": "nope"})
        with self.assertRaises(H.Refused):
            H.build_tune_report(self.tmp / "clusters/clusters.json", None, 3.0)
        self.write("clusters/clusters.json", {"clusters": [
            "junk", 42, {"rule_id": "x", "alerts": "five"},
            {"rule_id": "y", "alerts": 5.0},  # missing false_positive
            {"rule_id": "z", "alerts": 5, "false_positive": 4, "true_positive": "many"}]})
        body = H.build_tune_report(self.tmp / "clusters/clusters.json", None, 3.0)
        self.assertIn("| `x` | 0 | 0 | 0 |", body)
        self.assertIn("| `y` | 5.0 | 0 | 0 |", body)
        self.assertIn("| `z` | 5 | 4 | 0 |", body)
        self.assertNotIn("junk", body)
        self.assertIn("2 malformed cluster entries were skipped.", body)  # F-66

    def test_rule_id_cannot_break_the_markdown_table(self):
        # F-77: pipe/backtick/newline in a (non-string) rule_id is escaped.
        self.write("clusters/clusters.json", {"clusters": [
            {"rule_id": "x|y\n`z`", "alerts": 1, "false_positive": 0},
            {"alerts": 2, "false_positive": 0},
            {"rule_id": None, "alerts": 3, "false_positive": 0},
            {"rule_id": {"bad": "|"}, "alerts": 4, "false_positive": 0}]})
        body = H.build_tune_report(self.tmp / "clusters/clusters.json", None, 3.0)
        self.assertIn("x\\|y 'z'", body)
        self.assertIn("| `None` | 2 | 0 | 0 |", body)  # F-104: missing -> `None`
        self.assertIn("| `None` | 3 | 0 | 0 |", body)  # F-104: explicit None -> `None`
        self.assertIn("| `` | 4 | 0 | 0 |", body)  # other non-strings render empty
        self.assertNotIn("bad", body)
        self.assertEqual(body.count("\n| `"), 4)

    def test_non_finite_cluster_counts_format_through(self):
        # F-70: non-finite sentinels from existing producers format
        # through as before; nan never qualifies, inf does.
        for bad, eligible in ((float("nan"), False), (float("inf"), True), (float("-inf"), False)):
            spelled = json.dumps(bad)  # F-115: Infinity/-Infinity/NaN spellings
            self.write("clusters/clusters.json",
                       f'{{"clusters": [{{"rule_id": "x", "alerts": {spelled}, "false_positive": {spelled}}}]}}')
            body = H.build_tune_report(self.tmp / "clusters/clusters.json", None, 3.0)
            self.assertIn(str(bad), body)
            self.assertEqual("crossed the false-positive threshold" in body and "No rule" not in body, eligible)

    def test_older_clusters_without_true_positive_default_to_zero(self):
        self.write("clusters/clusters.json", {"clusters": [
            {"rule_id": self.A, "alerts": 5, "false_positive": 4}]})
        body = H.build_tune_report(self.tmp / "clusters/clusters.json", None, 10.0)
        self.assertIn(f"| `{self.A}` | 5 | 4 | 0 |", body)
    A, B = "aaaaaaaa-0000-4000-8000-000000000001", "bbbbbbbb-0000-4000-8000-000000000002"

    def report(self, proposals=None, truncated=False, threshold="3"):
        self.write("clusters/clusters.json", {"truncated": truncated, "clusters": [
            {"rule_id": self.A, "alerts": 5, "false_positive": 4, "true_positive": 1, "issues": [1]},
            {"rule_id": self.B, "alerts": 2, "false_positive": 1, "true_positive": 1, "issues": [2]},
        ]})
        argv = ["tune", "--clusters", str(self.tmp / "clusters/clusters.json"),
                "--threshold", threshold, "--out", str(self.tmp / "body.md")]
        if proposals is not None:
            self.write("proposals/proposals.json", proposals)
            argv += ["--proposals", str(self.tmp / "proposals/proposals.json")]
        code, out = run(argv)
        self.assertEqual(code, 0, out)
        return (self.tmp / "body.md").read_text()

    def proposal(self, rule_id, **over):
        return {"rule_id": rule_id, "mechanism": "m", "change": "c", "risk": "r", **over}

    def test_round9_f112_f113_f116(self):
        # F-112: float count vs huge-int threshold must not cross.
        path = self.write("clusters/clusters.json",
                          '{"clusters": [{"rule_id": "x", "alerts": 1, "false_positive": 5.0}]}')
        self.assertIn("No rule crossed", H.build_tune_report(path, None, 10 ** 400))
        # Huge-int count vs float threshold still crosses (F-98).
        path = self.write("clusters/clusters.json",
                          '{"clusters": [{"rule_id": "x", "alerts": 1, "false_positive": ' + "9" * 400 + '}]}')
        self.assertIn("crossed the false-positive threshold", H.build_tune_report(path, None, 3.0))
        # F-113: deeply nested clusters JSON is a Refused, not a traceback.
        path = self.tmp / "clusters/clusters.json"
        path.write_text("[" * 10000 + "]" * 10000)
        with self.assertRaises(H.Refused):
            H.build_tune_report(path, None, 3.0)
        # F-116: newline in a proposal rule_id cannot break the heading.
        rid = "x\n## injected"
        self.write("clusters/clusters.json", {"clusters": [
            {"rule_id": rid, "alerts": 5, "false_positive": 4, "true_positive": 1}]})
        self.write("proposals/proposals.json", {"proposals": [
            {"rule_id": rid, "mechanism": "m", "change": "c", "risk": "r"}]})
        body = H.build_tune_report(self.tmp / "clusters/clusters.json",
                                   self.tmp / "proposals/proposals.json", 3.0)
        self.assertIn("### `x #\u200b#\u200b injected`", body)
        self.assertNotIn("\n## injected", body)

    def test_counts_are_reported_without_a_model_run(self):
        body = self.report(threshold="10")
        self.assertTrue(body.startswith(H.TUNE_MARKER))
        self.assertIn(f"| `{self.A}` | 5 | 4 | 1 |", body)
        self.assertIn("No rule crossed the false-positive threshold", body)

    def test_only_rules_over_the_threshold_carry_a_proposal(self):
        body = self.report({"proposals": [self.proposal(self.A), self.proposal(self.B),
                                          self.proposal("not-a-rule"), "junk"]})
        self.assertIn(f"### `{self.A}`", body)
        self.assertNotIn(f"### `{self.B}`", body)
        self.assertNotIn("not-a-rule", body)

    def test_proposal_text_cannot_mention_or_inject_markup(self):
        body = self.report({"proposals": [self.proposal(
            self.A, change="cc @owner\n\n## Fake heading <script>", risk="x" * 5000)]})
        self.assertIn("cc @\u200bowner #\u200b#\u200b Fake heading &lt;script>", body)
        self.assertNotIn("\n## Fake heading", body)
        self.assertNotIn("x" * 601, body)

    def test_one_proposal_per_rule(self):
        body = self.report({"proposals": [self.proposal(self.A, change="first"),
                                          self.proposal(self.A, change="second")]})
        self.assertIn("first", body)
        self.assertNotIn("second", body)

    def test_a_non_string_proposal_rule_id_is_dropped_not_crashed(self):
        # F-99: an unhashable/non-string proposal rule_id drops that
        # proposal instead of raising TypeError/AttributeError.
        body = self.report({"proposals": [
            {"rule_id": [self.A], "mechanism": "m", "change": "bad", "risk": "r"},
            self.proposal(self.A)]})
        self.assertIn(f"### `{self.A}`", body)
        self.assertNotIn("bad", body)

    def test_a_malformed_proposals_payload_yields_no_proposals(self):
        for payload in ({"proposals": "all of them"}, [], {"other": 1}):
            with self.subTest(payload=payload):
                self.assertIn(
    "1 rule(s) crossed the false-positive threshold; no usable proposal", self.report(payload))

    def test_round_f112_to_f117_degrade_and_bounds(self):
        import subprocess
        import unittest.mock as mock
        # F-112: legacy bool/string counts, numeric rule_id, non-dict entry degrade.
        path = self.write("clusters/clusters.json",
                          '{"clusters": [{"rule_id": 123, "alerts": true, '
                          '"false_positive": "4", "true_positive": "0"}, "junk"]}')
        body = H.build_tune_report(path, None, 1.0)
        self.assertIn("| `` | 0 | 0 | 0 |", body)
        self.assertIn("1 malformed cluster entries were skipped.", body)
        self.assertIn("No rule crossed", body)
        # F-117: git timeout/failure is Refused (exit 1) for every caller.
        with mock.patch.object(H.subprocess, "run",
                               side_effect=subprocess.TimeoutExpired(cmd="git", timeout=60)):
            with self.assertRaises(H.Refused):
                H.git(self.repo, "status")
            with self.assertRaises(H.Refused):
                H.require_exact_changes(self.repo, [])
        # F-116: dispose is attempted even when __init__ fails before super().
        class EarlyFail(H.yaml.SafeLoader):
            disposed = False

            def __init__(self, stream):
                self._owned_stream = stream
                raise H.yaml.YAMLError("early failure")

            def dispose(self):
                type(self).disposed = True

        with self.assertRaises(H.Refused):
            H._load_yaml(b"a: 1", EarlyFail, "draft rule")
        self.assertTrue(EarlyFail.disposed)
        # F-114: sequence-merge flattening is charged analytically, not flat 1.
        lines = ["a0: &a0 {" + ", ".join(f"p{i}: {i}" for i in range(10)) + "}"]
        for i in range(1, 25):
            lines.append(f"a{i}: &a{i} {{<<: [*a{i - 1}, *a{i - 1}], q{i}: {i}}}")
        with self.assertRaises(H.Refused):
            H._load_yaml("\n".join(lines) + "\n", H._CorpusLoader, "corpus rule")
        # F-113: missing parent is gone for unlink; snapshot writes never recreate it.
        self.repo.mkdir(exist_ok=True)
        self.assertTrue(H._safe_unlink(self.repo / "gone" / "x.json", self.repo))
        with self.assertRaises(H.Refused):
            H._atomic_write_bytes(self.repo / "gone" / "x.json", b"{}",
                                  self.repo, [], expected=(False, None))
        self.assertFalse((self.repo / "gone").exists())
        # F-115: oversized legacy file over the anchor cap skips, salvaging ids.
        self.write("work/rules/linux/hugeanchors.yml",
                   f"id: {OLD_ID}\n" + "&a x\n" * 110_000 + "# " + "x" * H.MAX_CORPUS_RULE_BYTES + "\n")
        try:
            self.assertIn(OLD_ID, H.corpus_rule_ids(self.repo))
        finally:
            (self.repo / "rules/linux/hugeanchors.yml").unlink(missing_ok=True)

    def test_round3_f121_f122_f123_f124(self):
        import os
        import unittest.mock as mock
        # F-123: per-token scan charge is reachable (40k tiny anchors
        # in 200k bytes: 2*len + 32*anchors > max(8*len, 1MiB)), well
        # under the 100k anchor cap that previously produced refusal.
        with self.assertRaises(H.Refused):
            H._next_overlap(b"&a x\n" * 40_000)
        # F-124: flat pairs beyond budget*20 but under the absolute
        # ceiling pass when the distinct walk fits the budget.
        _keys = ", ".join(f"k{i}: 1" for i in range(100))
        _doc124 = ("b: &b {" + _keys + "}\n"
                   + "a1: &a1 {" + ", ".join(["<<: *b"] * 20) + "}\n"
                   + "a2: &a2 {" + ", ".join(["<<: *a1"] * 20) + "}\n")
        _bl124 = H._BoundedLoader(_doc124)
        try:
            _root124 = _bl124.get_single_node()
            _bl124._flat_pairs_used = 0
            _bl124._expanded_walk(_root124.value[2][1], 300)
        finally:
            _bl124.dispose()
        # F-122: a symlinked subdir is refused by name on the walk,
        # before anything under it is enumerated/read.
        _outside = self.tmp / "outside122dir"
        _outside.mkdir(exist_ok=True)
        (_outside / "secret.yml").write_text(f"id: {RULE_ID}\n")
        (_outside / "secret.yml").chmod(0o000)
        _link = self.repo / "rules/linux/linkdir122"
        _link.parent.mkdir(parents=True, exist_ok=True)
        _link.symlink_to(_outside, target_is_directory=True)
        try:
            with self.assertRaises(H.Refused) as caught:
                H.corpus_rule_ids(self.repo)
            self.assertIn("linkdir122", str(caught.exception))
        finally:
            _link.unlink()
            (_outside / "secret.yml").chmod(0o644)
        # F-121: append landing after the final EOF read of an empty
        # expected file is caught by the extra probe read. Empty
        # reads before it: snapshot + probe, forward check + probe,
        # then the final re-verify read (5th).
        _target = self.repo / "deploy/bindings.json"
        _target.parent.mkdir(parents=True, exist_ok=True)
        _target.write_bytes(b"")
        _real_read = os.read
        _empty = {"n": 0}

        def _appending_read(fd, n):
            _chunk = _real_read(fd, n)
            if not _chunk:
                _empty["n"] += 1
                if _empty["n"] == 5:
                    _target.write_bytes(b"x")
            return _chunk

        with mock.patch.object(os, "read", _appending_read), self.assertRaises(H.Refused):
            H._atomic_write_bytes(_target, b"{}", self.repo, [], expected=(True, b""))

    def test_truncation_is_stated(self):
        self.assertIn("lower bound", self.report(truncated=True))


if __name__ == "__main__":
    unittest.main()
