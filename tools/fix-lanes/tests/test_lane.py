"""Tests for tools/fix-lanes/lane.py (stdlib unittest and git only)."""

import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_spec = importlib.util.spec_from_file_location(
    "lane_under_test", Path(__file__).resolve().parent.parent / "lane.py")
L = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = L  # dataclass resolves annotations through sys.modules
_spec.loader.exec_module(L)


def done(argv, out="", rc=0, err=""):
    return subprocess.CompletedProcess(argv, rc, out, err)


class FakeGitHub:
    """Serves `gh` from canned data and keeps posted comments; `git` runs for real."""

    def __init__(self, api=None, pr_create_fails=False, prs=()):
        self.api = api or {}
        self.prs = list(prs)
        self.pr_create_fails = pr_create_fails
        self.comments = []
        self.foreign = []  # comments by other authors, newer than ours
        self.checks = (0, "")

    def __call__(self, argv, *, stdin=None, env=None):
        if argv[0] != "gh":
            return L.run_command(argv, stdin=stdin, env=env)
        if argv[1:3] == ["api", "--paginate"]:
            listed = [(L.NODE_AUTHOR, body) for body in self.comments] + [("someone", body) for body in self.foreign]
            wanted = re.search(r'select\(\.user\.login == "([^"]+)"\)', argv[-1])
            return done(argv, "".join(json.dumps(body, ensure_ascii=False) + "\n" for author, body in listed
                                      if wanted is None or author == wanted[1]))
        if argv[1] == "api" and "--input" in argv:
            self.comments.append(json.loads(stdin)["body"])
            return done(argv)
        if argv[1] == "api":
            if argv[2] in self.api:
                return done(argv, json.dumps(self.api[argv[2]]))
            return done(argv, rc=1, err="gh: Not Found (HTTP 404)")
        if argv[1:3] == ["pr", "checks"]:
            return done(argv, self.checks[1], rc=self.checks[0], err="gh failed")
        if argv[1:3] == ["pr", "list"]:
            return done(argv, json.dumps(self.prs))
        if argv[1:3] == ["pr", "create"]:
            return done(argv, "https://github.com/o/r/pull/8\n", rc=int(self.pr_create_fails))
        return done(argv)

    def states(self):
        return [L.parse(body).state for body in self.comments if L.parse(body)]


def pr_payload(author):
    return {"user": {"login": author}, "title": "bump", "body": "", "html_url": "u",
            "head": {"ref": "dependabot/x", "sha": "a" * 40, "repo": {"full_name": "o/r"}},
            "base": {"ref": "main"}}


class ClaimTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.context = Path(tmp.name)

    def claim(self, gh, max_attempts=2):
        return L.claim(gh, kind=L.DEPENDABOT, repo="o/r", number=5, max_attempts=max_attempts, base_branch="",
                       confirmed=False, run_url="run", context=self.context)

    def test_rest_dependabot_login_is_accepted(self):
        gh = FakeGitHub({"repos/o/r/pulls/5": pr_payload("dependabot[bot]")})
        self.assertEqual(self.claim(gh)["claimed"], "true")
        self.assertEqual(gh.states(), ["active"])

    def test_other_authors_are_refused(self):
        gh = FakeGitHub({"repos/o/r/pulls/5": pr_payload("someone")})
        with self.assertRaises(SystemExit):
            self.claim(gh)
        self.assertEqual(gh.states(), [])

    def test_budget_spans_dispatches_and_ends_held(self):
        gh = FakeGitHub({"repos/o/r/pulls/5": pr_payload("dependabot[bot]")})
        claimed = [self.claim(gh)["claimed"] for _ in range(3)]
        self.assertEqual(claimed, ["true", "true", "false"])
        self.assertEqual(gh.states()[-1], "held")

    def test_a_spent_budget_is_reported_once(self):
        gh = FakeGitHub({"repos/o/r/pulls/5": pr_payload("dependabot[bot]")})
        for _ in range(4):
            self.claim(gh, max_attempts=1)
        self.assertEqual(gh.states(), ["active", "held"])

    def test_a_branch_that_is_no_plain_ref_is_refused(self):
        payload = pr_payload("dependabot[bot]")
        payload["head"]["ref"] = "x:refs/heads/main"
        with self.assertRaises(RuntimeError):
            self.claim(FakeGitHub({"repos/o/r/pulls/5": payload}))

    def test_unreadable_checks_do_not_stop_the_claim(self):
        gh = FakeGitHub({"repos/o/r/pulls/5": pr_payload("dependabot[bot]")})
        gh.checks = (1, "upstream error")
        self.assertEqual(self.claim(gh)["claimed"], "true")
        self.assertEqual(json.loads((self.context / "failing-checks.json").read_text()), [])

    def test_failing_checks_are_kept_when_gh_exits_non_zero(self):
        gh = FakeGitHub({"repos/o/r/pulls/5": pr_payload("dependabot[bot]")})
        gh.checks = (1, json.dumps([{"name": "ci", "state": "FAILURE", "bucket": "fail"},
                                    {"name": "ok", "state": "SUCCESS", "bucket": "pass"}]))
        self.claim(gh)
        failing = json.loads((self.context / "failing-checks.json").read_text())
        self.assertEqual([c["name"] for c in failing], ["ci"])


class BugFixClaimTests(unittest.TestCase):
    BRANCH = "repos/o/r/git/ref/heads/muse/fix-7"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.context = Path(tmp.name)

    def claim(self, labels=("muse:fix",), *, confirmed=False, base_branch="", **api):
        self.gh = FakeGitHub({"repos/o/r/issues/7": {"title": "t", "body": "b", "html_url": "u",
                                                     "labels": [{"name": name} for name in labels]},
                              "repos/o/r": {"default_branch": "trunk"},
                              "repos/o/r/commits/trunk": {"sha": "t" * 40},
                              "repos/o/r/commits/release": {"sha": "r" * 40}} | api)
        return L.claim(self.gh, kind=L.BUG_FIX, repo="o/r", number=7, max_attempts=3, base_branch=base_branch,
                       confirmed=confirmed, run_url="run", context=self.context)

    def test_the_label_or_a_maintainer_authorises(self):
        with self.assertRaises(SystemExit):
            self.claim(labels=())
        self.assertEqual(self.gh.states(), [])
        self.assertEqual(self.claim(labels=(), confirmed=True)["claimed"], "true")

    def test_a_first_attempt_starts_from_the_base(self):
        out = self.claim()
        self.assertEqual((out["base"], out["branch"], out["start_sha"]), ("trunk", "muse/fix-7", "t" * 40))
        self.assertEqual(self.claim(base_branch="release")["start_sha"], "r" * 40)

    def test_an_existing_branch_is_continued(self):
        self.assertEqual(self.claim(**{self.BRANCH: {"object": {"sha": "b" * 40}}})["start_sha"], "b" * 40)


class NodeTests(unittest.TestCase):
    def test_only_the_workflow_token_writes_records(self):
        ours = L.Node(L.BUG_FIX, 1, "held", 3, "a")
        gh = FakeGitHub()
        gh.comments = [L.render(ours)]
        gh.foreign = [L.render(L.Node(L.BUG_FIX, 1, "proposed", 0, "a"))]
        self.assertEqual(L.load_node(gh, "o/r", 1, L.BUG_FIX), ours)

    def test_a_record_with_wrong_types_or_state_is_ignored(self):
        for bad in ({"attempt": "999"}, {"attempt": -1}, {"attempt": True}, {"state": "done"}, {"tail": None}):
            with self.subTest(bad):
                self.assertIsNone(L.parse(L.render(L.replace(L.Node(L.BUG_FIX, 1, "held", 1, "a"), **bad))))

    def test_a_record_from_a_newer_version_keeps_its_budget(self):
        node = L.Node(L.BUG_FIX, 1, "held", 3, "a")
        body = L.render(node).replace('{"kind"', '{"added_later":1,"kind"', 1)
        self.assertEqual(L.parse(body), node)

    def test_a_line_separator_in_a_comment_does_not_break_loading(self):
        node = L.Node(L.BUG_FIX, 1, "held", 1, "a")
        gh = FakeGitHub()
        gh.comments = [L.render(node, "log\u2028tail")]
        self.assertEqual(L.load_node(gh, "o/r", 1, L.BUG_FIX), node)

    def test_record_survives_a_comment_terminator_in_the_tail(self):
        node = L.Node(L.BUG_FIX, 1, "held", 1, "a", tail="x --> y")
        self.assertEqual(L.parse(L.render(node)), node)

    def test_a_record_quoted_below_the_first_line_is_ignored(self):
        self.assertIsNone(L.parse("Summary\n" + L.render(L.Node(L.BUG_FIX, 1, "landed", 1, "a"))))

    def test_a_new_dependabot_head_resets_the_budget(self):
        spent = L.Node(L.DEPENDABOT, 1, "held", 2, "old", tail="t")
        claim = L.decide(spent, L.DEPENDABOT, 1, "new", 2)
        self.assertEqual((claim.mode, claim.node.attempt, claim.node.tail), ("attempt", 1, ""))

    def test_a_pushed_commit_is_finished_not_redone(self):
        cut_off = L.Node(L.BUG_FIX, 1, "gated", 1, "old", commit="new")
        self.assertEqual(L.decide(cut_off, L.BUG_FIX, 1, "new", 1).mode, "publish")


class PublishTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.origin, self.work = self.root / "origin.git", self.root / "model"
        self.git("init", "-q", "--bare", "-b", "main", str(self.origin), cwd=self.root)
        self.git("clone", "-q", str(self.origin), str(self.work), cwd=self.root)
        self.write(self.work, "package.json", '{\n  "left-pad": "1.0.0"\n}\n')
        self.git("add", "-A")
        self.git("commit", "-qm", "base")
        self.git("push", "-q", "origin", "HEAD:main")
        self.start = self.git("rev-parse", "HEAD")

    def commit_base(self):
        self.git("add", "-A")
        self.git("commit", "-qm", "more base")
        self.git("push", "-q", "origin", "HEAD:main")
        self.start = self.git("rev-parse", "HEAD")

    def git(self, *args, cwd=None):
        identity = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
        return subprocess.run(["git", *identity, *args], cwd=cwd or self.work, check=True,
                              capture_output=True, text=True).stdout.strip()

    def write(self, repo, path, text):
        (repo / path).parent.mkdir(parents=True, exist_ok=True)
        (repo / path).write_text(text, encoding="utf-8")

    def publish(self, gh, *, kind=L.BUG_FIX, green=True, tested=None):
        out = self.root / "attempt"
        raw = self.root / "raw.txt"
        raw.write_text('{"reproduced": true}', encoding="utf-8")
        L.export(gh, self.work, self.start, raw, out)
        clean = Path(tempfile.mkdtemp(dir=self.root))
        self.git("clone", "-q", str(self.origin), str(clean), cwd=self.root)
        log = self.root / "det-test.log"
        log.write_text("assertion failed\n", encoding="utf-8")
        attempt = L.Attempt(mode="attempt", branch="muse/fix-7", base="main", attempt_result="success", green=green,
                            tested_sha256=tested or hashlib.sha256((out / "fix.patch").read_bytes()).hexdigest(),
                            work=out, test_log=log)
        node = L.Node(kind, 7, "active", 1, self.start)
        return L.publish(gh, clean, "o/r", node, attempt, dict(os.environ))

    def pushed(self):
        return self.git("for-each-ref", "--format=%(refname)", "refs/heads/muse", cwd=self.origin)

    def test_green_patch_lands_with_evidence(self):
        self.write(self.work, "fix.py", "x = 1\n")
        gh = FakeGitHub()
        self.assertTrue(self.publish(gh))
        self.assertEqual(gh.states(), ["gated", "landed"])
        self.assertIn("pull/8", L.parse(gh.comments[-1]).evidence)
        self.assertEqual(self.pushed(), "refs/heads/muse/fix-7")

    def test_red_tests_hold_the_node_with_the_tail(self):
        self.write(self.work, "fix.py", "x = 1\n")
        gh = FakeGitHub()
        self.publish(gh, green=False)
        self.assertEqual(gh.states(), ["held"])
        self.assertEqual(L.parse(gh.comments[-1]).tail, "assertion failed")
        self.assertEqual(self.pushed(), "")

    def test_ci_files_are_never_published(self):
        self.write(self.work, ".github/workflows/x y.yml", "on: push\n")
        gh = FakeGitHub()
        self.assertFalse(self.publish(gh))
        self.assertEqual(self.pushed(), "")

    def test_composite_actions_outside_dot_github_are_never_published(self):
        self.write(self.work, "actions/muse-auth/action.yml", "runs: {using: composite, steps: []}\n")
        self.assertFalse(self.publish(FakeGitHub()))
        self.assertEqual(self.pushed(), "")

    def test_scripts_beside_an_action_are_never_published(self):
        self.write(self.work, "actions/x/action.yml", "runs: {using: composite, steps: []}\n")
        self.write(self.work, "actions/x/run.py", "x = 1\n")
        self.commit_base()
        self.write(self.work, "actions/x/run.py", "x = 2\n")
        self.assertFalse(self.publish(FakeGitHub()))
        self.assertEqual(self.pushed(), "")

    def test_a_repository_that_is_an_action_can_still_be_fixed(self):
        self.write(self.work, "action.yml", "runs: {using: node24, main: index.js}\n")
        self.commit_base()
        self.write(self.work, "index.js", "1\n")
        gh = FakeGitHub()
        self.assertTrue(self.publish(gh))
        self.assertEqual(gh.states()[-1], "landed")

    def test_deleting_a_test_holds_but_moving_one_lands(self):
        self.write(self.work, "tests/test_a.py", "x = 1\n")
        self.commit_base()
        (self.work / "tests/test_a.py").unlink()
        gh = FakeGitHub()
        self.assertTrue(self.publish(gh))
        self.assertIn("deletes a test file", L.parse(gh.comments[-1]).reason)
        self.assertEqual(self.pushed(), "")
        self.write(self.work, "tests/unit/test_a.py", "x = 1\n")
        gh = FakeGitHub()
        self.assertTrue(self.publish(gh))
        self.assertEqual(gh.states()[-1], "landed")

    def test_a_forks_pr_on_the_same_branch_name_is_not_taken_as_landed(self):
        self.write(self.work, "fix.py", "x = 1\n")
        gh = FakeGitHub(prs=[{"url": "https://github.com/o/r/pull/6", "state": "OPEN", "headRefOid": "f" * 40,
                              "isCrossRepository": True}])
        self.assertTrue(self.publish(gh))
        self.assertIn("pull/8", L.parse(gh.comments[-1]).evidence)

    def test_an_untested_patch_is_not_published(self):
        self.write(self.work, "fix.py", "x = 1\n")
        self.assertFalse(self.publish(FakeGitHub(), tested="0" * 64))
        self.assertEqual(self.pushed(), "")

    def test_failed_pr_creation_is_held_with_the_pushed_commit(self):
        self.write(self.work, "fix.py", "x = 1\n")
        gh = FakeGitHub(pr_create_fails=True)
        self.assertFalse(self.publish(gh))
        node = L.parse(gh.comments[-1])
        self.assertEqual(node.state, "held")
        self.assertEqual(node.commit, self.git("rev-parse", "muse/fix-7", cwd=self.origin))

    def test_a_resumed_commit_whose_pr_already_merged_lands(self):
        self.write(self.work, "fix.py", "x = 1\n")
        self.commit_base()
        gh = FakeGitHub(pr_create_fails=True,
                        prs=[{"url": "https://github.com/o/r/pull/6", "state": "MERGED", "headRefOid": self.start,
                              "isCrossRepository": False}])
        self.assertTrue(self.resume(gh))
        evidence = L.parse(gh.comments[-1]).evidence
        self.assertIn("pull/6", evidence)
        self.assertNotIn("tests passed", evidence)

    def resume(self, gh):
        attempt = L.Attempt(mode="publish", branch="muse/fix-7", base="main", attempt_result="skipped", green=False,
                            tested_sha256="", work=self.root / "none", test_log=self.root / "none.log")
        node = L.Node(L.BUG_FIX, 7, "active", 1, self.start, commit=self.start)
        return L.publish(gh, self.work, "o/r", node, attempt, dict(os.environ))

    def test_a_resumed_commit_with_ci_files_gets_no_pr(self):
        self.write(self.work, ".github/workflows/x.yml", "on: push\n")
        self.commit_base()
        gh = FakeGitHub()
        self.assertFalse(self.resume(gh))
        self.assertEqual(gh.states(), ["held"])

    def test_a_dependabot_fix_cannot_add_an_unversioned_dependency(self):
        self.write(self.work, "package.json", '{"dependencies": {"left-pad": "1.0.0"}}\n')
        self.commit_base()
        self.write(self.work, "package.json", '{"dependencies": {"left-pad": "1.0.0", "evil": "latest"}}\n')
        gh = FakeGitHub()
        self.assertTrue(self.publish(gh, kind=L.DEPENDABOT))
        self.assertIn("evil latest", L.parse(gh.comments[-1]).reason)
        self.assertEqual(self.pushed(), "")

    def test_model_commit_is_refused(self):
        self.write(self.work, "fix.py", "x = 1\n")
        self.git("add", "-A")
        self.git("commit", "-qm", "model")
        with self.assertRaises(RuntimeError):
            self.publish(FakeGitHub())


class PublishCommandTests(unittest.TestCase):
    """`publish` acts only on the record its own run claimed."""

    def test_a_record_written_since_the_claim_is_refused(self):
        env = {"GITHUB_REPOSITORY": "o/r", "NUMBER": "7", "START_SHA": "a", "ATTEMPT": "1", "MODE": "attempt",
               "BRANCH": "muse/fix-7", "BASE": "main", "GH_TOKEN": "t", "GITHUB_SERVER_URL": "https://github.com"}
        gh = FakeGitHub()
        gh.comments = [L.render(L.Node(L.BUG_FIX, 7, "active", 2, "a"))]
        held = L.render(L.Node(L.BUG_FIX, 7, "held", 2, "a"))
        with mock.patch.dict(os.environ, env), mock.patch.object(L, "run_command", gh), \
                mock.patch.object(L, "publish", return_value=True) as publish:
            with self.assertRaisesRegex(RuntimeError, "no active node record"):
                L.main(["publish", "--kind", L.BUG_FIX])
            publish.assert_not_called()
            with mock.patch.dict(os.environ, {"ATTEMPT": "2"}):
                self.assertEqual(L.main(["publish", "--kind", L.BUG_FIX]), 0)
                gh.comments.append(held)
                with self.assertRaisesRegex(RuntimeError, "dispatch again"):
                    L.main(["publish", "--kind", L.BUG_FIX])


class VersionTests(unittest.TestCase):
    PROPOSAL = '-  "left-pad": "1.0.0",\n+  "left-pad": "2.0.0",\n-  "other": "3.0.0"\n+  "other": "3.1.0"\n'

    def test_proposed_version_passes(self):
        self.assertEqual(L.version_violations(self.PROPOSAL, '+  "left-pad": "2.0.0"\n'), [])

    def test_widened_range_is_refused(self):
        self.assertEqual(L.version_violations(self.PROPOSAL, '+  "left-pad": "^2.0.0"\n'), ["left-pad ^2.0.0"])

    def test_a_requirement_line_cannot_add_a_dependency(self):
        proposal = "-requests==2.30.0\n+requests==2.31.0\n"
        for added, refused in (("evil>=2.30.0", "evil >=2.30.0"), ("evil[x] ~= 2.31.0", "evil ~=2.31.0"),
                               ("example.com/evil v2.31.0", "example.com/evil 2.31.0")):
            with self.subTest(added):
                self.assertEqual(L.version_violations(proposal, f"+{added}\n"), [refused])

    def test_specs_without_a_version_are_refused(self):
        poetry = '[tool.poetry.dependencies]\nok = "^1.2"\n'
        pep621 = '[project]\nname = "p"\ndependencies = ["ok>=1.2"]\n'
        cargo = '[dependencies]\nok = "1.2"\n'
        cases = [
            ("package.json", '{"scripts": {"a": "b"}, "dependencies": {"ok": "^1.2.3"}}',
             '{"scripts": {"a": "c"}, "dependencies": {"ok": "^1.2.3", "evil": "*"}}', ["evil *"]),
            ("package.json", '{"devDependencies": {"ok": "^1.2.3"}}',
             '{"devDependencies": {"ok": "github:x/ok"}}', ["ok github:x/ok"]),
            ("requirements.txt", "ok==1.2\n", "ok==1.2\nevil\n# note\n", ["evil (any version)"]),
            ("requirements/dev.txt", "", "ok @ https://example.com/ok.zip\n", ["ok @ https://example.com/ok.zip"]),
            ("pyproject.toml", poetry, poetry + 'evil = "*"\n', ["evil *"]),
            ("pyproject.toml", pep621, pep621.replace('"]', '", "evil"]'), ["evil (any version)"]),
            ("Cargo.toml", cargo, cargo + 'evil = { git = "https://example.com/e" }\n',
             ['evil {"git": "https://example.com/e"}']),
            ("pyproject.toml", poetry, poetry + "[tool.x]\nlevel = 3\n", []),
            ("tsconfig.json", "{}", '{"target": "latest"}', []),
            ("notes.txt", "", "evil\n", []),
        ]
        for path, before, after, refused in cases:
            with self.subTest(path=path, after=after):
                self.assertEqual(L.unversioned_changes(path, before, after), refused)
        self.assertEqual(len(L.unversioned_changes("package.json", "{}", "{")), 1)

    def test_version_cannot_move_to_another_dependency(self):
        self.assertEqual(L.version_violations(self.PROPOSAL, '+  "other": "2.0.0"\n'), ["other 2.0.0"])


if __name__ == "__main__":
    unittest.main()
