"""Unit tests for tools/detection-pipeline/pipeline.py (stdlib unittest only)."""

import contextlib
import importlib.util
import io
import json
import os
import sqlite3
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

PIPELINE_PATH = Path(__file__).resolve().parent.parent / "pipeline.py"


def _load_pipeline():
    spec = importlib.util.spec_from_file_location("detection_pipeline_under_test", PIPELINE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


try:
    P = _load_pipeline()
except ImportError as exc:  # PyYAML (pipeline.py's module-level import) missing
    raise unittest.SkipTest(f"pipeline.py dependencies unavailable: {exc}")


def _has_sigma():
    try:
        return importlib.util.find_spec("sigma.backends.sqlite") is not None
    except ImportError:
        return False


requires_sigma = unittest.skipUnless(_has_sigma(), "pySigma SQLite backend not installed")


def fake_matcher(rule_data, events):
    return {i for i, e in enumerate(events) if isinstance(e, dict) and e.get("hit")}


def boom_matcher(rule_data, events):
    raise RuntimeError("boom")


def run(fn, *args, **kwargs):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        result = fn(*args, **kwargs)
    return result, buf.getvalue()


class PipelineCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.corpus = Path(tmp.name)
        (self.corpus / "rules").mkdir()

    def write(self, rel, text):
        path = self.corpus / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text if isinstance(text, str) else json.dumps(text))
        return path

    def rule(self, stem, drop=(), ext=".yml", **over):
        data = {
            "id": str(uuid.uuid5(uuid.NAMESPACE_DNS, stem)),
            "title": f"Rule {stem}",
            "description": "d",
            "author": "a",
            "date": "2026-01-01",
            "status": "stable",
            "level": "high",
            "logsource": {"product": "linux"},
            "detection": {"selection": {"CommandLine": "evil"}, "condition": "selection"},
            "falsepositives": ["none"],
            "tags": ["attack.execution", "attack.t1059.004"],
        }
        data.update(over)
        for key in drop:
            data.pop(key, None)
        # JSON is valid YAML, so json.dumps stands in for a YAML emitter.
        self.write(f"rules/{stem}{ext}", json.dumps(data))
        return data

    def fixture(self, stem, direction, name, obj):
        self.write(f"tests/{stem}/{direction}/{name}", obj)

    def load(self, stem):
        return next(r for r in P.load_rules(self.corpus) if r["stem"] == stem)

    def patch_matcher(self, fn=fake_matcher):
        patcher = mock.patch.object(P, "matched_indices", fn)
        patcher.start()
        self.addCleanup(patcher.stop)

    def report(self, name="report.json"):
        return json.loads((self.corpus / name).read_text())


class HelperTests(PipelineCase):
    def test_qident_doubles_embedded_quotes(self):
        self.assertEqual(P.qident('a"b'), '"a""b"')
        self.assertEqual(P.qident("plain.dotted"), '"plain.dotted"')
        self.assertEqual(P.qident(7), '"7"')

    def test_logsource_product_tolerates_malformed_shapes(self):
        self.assertEqual(P.logsource_product({"logsource": {"product": "linux"}}), "linux")
        self.assertEqual(P.logsource_product({}), "")
        self.assertEqual(P.logsource_product({"logsource": "linux"}), "")
        self.assertEqual(P.logsource_product({"logsource": {"product": ["linux"]}}), "")
        self.assertEqual(P.logsource_product({"logsource": {"category": "x"}}), "")

    def test_load_events_file_shapes(self):
        obj = self.write("e/obj.json", {"a": 1})
        arr = self.write("e/arr.json", [{"a": 1}, {"a": 2}])
        jsonl = self.write("e/lines.jsonl", '{"a": 1}\n\n{"a": 2}\n')
        empty = self.write("e/empty.json", "  \n")
        self.assertEqual(P.load_events_file(obj), [{"a": 1}])
        self.assertEqual(P.load_events_file(arr), [{"a": 1}, {"a": 2}])
        self.assertEqual(P.load_events_file(jsonl), [{"a": 1}, {"a": 2}])
        self.assertEqual(P.load_events_file(empty), [])

    def test_load_events_file_malformed_names_the_file(self):
        bad_json = self.write("e/bad.json", "{nope")
        bad_jsonl = self.write("e/bad.jsonl", '{"a": 1}\nnot json\n')
        for path in (bad_json, bad_jsonl):
            with self.assertRaises(ValueError) as ctx:
                P.load_events_file(path)
            self.assertIn(str(path), str(ctx.exception))
            self.assertIn("malformed JSON", str(ctx.exception))

    def test_load_rules_reports_parse_errors_without_raising(self):
        self.rule("good")
        self.write("rules/broken.yml", "a: [unclosed")
        self.write("rules/scalar.yaml", "just a string")
        rules = {r["stem"]: r for r in P.load_rules(self.corpus)}
        self.assertEqual(set(rules), {"good", "broken", "scalar"})
        self.assertIsNone(rules["good"]["error"])
        self.assertEqual(rules["good"]["data"]["title"], "Rule good")
        self.assertIsNone(rules["broken"]["data"])
        self.assertTrue(rules["broken"]["error"])
        self.assertIsNone(rules["scalar"]["data"])
        self.assertEqual(rules["scalar"]["error"], "rule is not a mapping")

    def test_fixtures_for_separates_directions_and_formats(self):
        self.fixture("r", "positive", "a.json", {"n": 1})
        self.fixture("r", "positive", "b.jsonl", '{"n": 2}\n{"n": 3}\n')
        self.fixture("r", "negative", "c.json", [{"n": 4}])
        self.assertEqual(P.fixtures_for(self.corpus, "r", "positive"), [{"n": 1}, {"n": 2}, {"n": 3}])
        self.assertEqual(P.fixtures_for(self.corpus, "r", "negative"), [{"n": 4}])
        self.assertEqual(P.fixtures_for(self.corpus, "other", "positive"), [])

    def test_baseline_events_requires_product_and_recurses(self):
        self.write("baselines/linux/sub/dir/ev.jsonl", '{"n": 1}\n')
        self.write("baselines/linux/top.json", {"n": 2})
        self.write("baselines/windows/ev.json", {"n": 3})
        self.assertEqual(P.baseline_events(self.corpus, ""), [])  # never the whole tree
        self.assertEqual(sorted(e["n"] for e in P.baseline_events(self.corpus, "linux")), [1, 2])
        self.assertEqual(P.baseline_events(self.corpus, "macos"), [])

    def test_bound_backends_defaults_and_manifest(self):
        self.assertEqual(P.bound_backends(self.corpus), ["sqlite"])
        for text, expected in (
            ('{"backends": ["sqlite", "splunk"]}', ["sqlite", "splunk"]),
            ('{"backends": []}', ["sqlite"]),
            ("{}", ["sqlite"]),
            ("[1, 2]", ["sqlite"]),
            ("{not json", ["sqlite"]),
        ):
            self.write("deploy/bindings.json", text)
            self.assertEqual(P.bound_backends(self.corpus), expected, text)

    def test_pack_hash_is_deterministic_and_content_sensitive(self):
        self.rule("r")
        first = P.pack_hash(self.corpus)
        self.assertEqual(first, P.pack_hash(self.corpus))
        self.rule("r", title="changed")
        second = P.pack_hash(self.corpus)
        self.assertNotEqual(first, second)
        self.write("deploy/bindings.json", {"bindings": []})
        self.assertNotEqual(second, P.pack_hash(self.corpus))

    def test_fail_lines_prints_github_error_annotations(self):
        _, out = run(P.fail_lines, ["one", "two"])
        self.assertEqual(out.splitlines(), ["::error::one", "::error::two"])


class LintTests(PipelineCase):
    def test_clean_corpus_passes_and_writes_report(self):
        bound = self.rule("r")
        self.write("intel/drop.json", {"source": "s", "summary": "x", "techniques": []})
        self.write(
            "deploy/bindings.json", {"bindings": [{"id": bound["id"], "target": "t", "mode": "shadow"}]}
        )
        rc, out = run(P.cmd_lint, self.corpus, str(self.corpus / "report.json"))
        self.assertEqual(rc, 0)
        self.assertNotIn("::error::", out)
        self.assertEqual(self.report(), {"stage": "lint", "problems": [], "rules": 1})

    def test_reports_each_class_of_problem(self):
        self.write("rules/broken.yml", "a: [unclosed")
        self.write("intel/bad.json", "{nope")
        self.write("intel/partial.json", {"source": "s"})
        self.write("deploy/bindings.json", {"bindings": [{"id": "x", "mode": "bogus"}, 5]})
        rc, out = run(P.cmd_lint, self.corpus, str(self.corpus / "report.json"))
        self.assertEqual(rc, 1)
        text = "\n".join(self.report()["problems"])
        self.assertIn("YAML parse failed", text)
        self.assertIn("intel JSON parse failed", text)
        self.assertIn("missing required key 'summary'", text)
        self.assertIn("missing required key 'techniques'", text)
        self.assertIn("entry missing 'target'", text)
        self.assertIn("mode must be shadow|live", text)
        self.assertIn("entry is not an object", text)
        self.assertIn("::error::", out)

    def test_bindings_shape_errors(self):
        for body, needle in (
            ("{nope", "parse failed"),
            ("[]", "top level must be an object"),
            ('{"bindings": "x"}', "'bindings' must be an array"),
        ):
            with self.subTest(body=body):
                self.write("deploy/bindings.json", body)
                report = self.corpus / "r.json"
                rc, _ = run(P.cmd_lint, self.corpus, str(report))
                self.assertEqual(rc, 1)
                self.assertIn(needle, "\n".join(json.loads(report.read_text())["problems"]))


class ConventionsTests(PipelineCase):
    def problems(self):
        rc, _ = run(P.cmd_conventions, self.corpus, str(self.corpus / "conv.json"))
        return rc, "\n".join(self.report("conv.json")["problems"])

    def test_valid_rule_passes(self):
        self.rule("r")
        self.assertEqual(self.problems(), (0, ""))

    def test_missing_fields_and_vocabularies(self):
        self.rule(
            "r",
            drop=("author", "falsepositives"),
            status="shipping",
            level="catastrophic",
            tags=["attack.execution", "attack.t1059"],
        )
        rc, problems = self.problems()
        self.assertEqual(rc, 1)
        self.assertIn("missing required field 'author'", problems)
        self.assertIn("missing required field 'falsepositives'", problems)
        self.assertIn("status must be one of", problems)
        self.assertIn("level must be one of", problems)
        self.assertNotIn("no ATT&CK technique tag", problems)

    def test_attack_technique_tag_is_mandatory(self):
        self.rule("none", tags=["cve.2024.1", 42])
        self.rule("missing", drop=("tags",))
        self.rule("tactic_only", tags=["attack.execution"])
        rc, problems = self.problems()
        self.assertEqual(rc, 1)
        self.assertEqual(problems.count("no ATT&CK technique tag"), 3)

    def test_id_must_be_unique_uuid_scalar(self):
        shared = str(uuid.uuid4())
        self.rule("a", id=shared)
        self.rule("b", id=shared)
        self.rule("c", id="not-a-uuid")
        self.rule("d", id=["list"])  # unhashable: must be a problem, not a crash
        self.rule("e", drop=("id",))
        rc, problems = self.problems()
        self.assertEqual(rc, 1)
        self.assertIn("duplicate id", problems)
        self.assertIn("id is not a UUID: not-a-uuid", problems)
        self.assertIn("id is not a scalar UUID", problems)
        self.assertIn("missing id", problems)

    def test_unparseable_rule_is_a_problem_not_a_crash(self):
        self.write("rules/broken.yml", "a: [unclosed")
        rc, problems = self.problems()
        self.assertEqual(rc, 1)
        self.assertIn("unparseable rule", problems)


class ReplayRuleTests(PipelineCase):
    def setUp(self):
        super().setUp()
        self.patch_matcher()

    def verdict(self, stem="r"):
        return P.replay_rule(self.corpus, self.load(stem))

    def test_pass_requires_positive_hit_and_negative_miss(self):
        self.rule("r")
        self.fixture("r", "positive", "p.json", {"hit": True})
        self.fixture("r", "negative", "n.json", {"hit": False})
        status, detail = self.verdict()
        self.assertEqual(status, "pass")
        self.assertIn("1 positive + 1 negative", detail)

    def test_positive_fixture_that_does_not_fire_fails(self):
        self.rule("r")
        self.fixture("r", "positive", "p.json", [{"hit": True}, {"hit": False}])
        self.fixture("r", "negative", "n.json", {"hit": False})
        status, detail = self.verdict()
        self.assertEqual(status, "fail")
        self.assertIn("positive fixtures: 1/2 matched", detail)

    def test_negative_fixture_that_fires_fails(self):
        self.rule("r")
        self.fixture("r", "positive", "p.json", {"hit": True})
        self.fixture("r", "negative", "n.json", {"hit": True})
        status, detail = self.verdict()
        self.assertEqual(status, "fail")
        self.assertIn("negative fixtures: 1/1 wrongly matched", detail)

    def test_no_fixtures_is_untested(self):
        self.rule("r")
        self.assertEqual(self.verdict(), ("untested", "no fixtures"))

    def test_one_direction_only_blocks_tested_rules_but_not_experimental(self):
        for status_name, expected in (("stable", "fail"), ("test", "fail"), ("experimental", "untested")):
            with self.subTest(status=status_name):
                stem = f"r_{status_name}"
                self.rule(stem, status=status_name)
                self.fixture(stem, "positive", "p.json", {"hit": True})
                status, detail = self.verdict(stem)
                self.assertEqual(status, expected)
                self.assertIn("direction", detail)

    def test_malformed_fixture_is_an_error_verdict(self):
        self.rule("r")
        self.fixture("r", "positive", "p.json", "{nope")
        status, detail = self.verdict()
        self.assertEqual(status, "error")
        self.assertIn("malformed JSON", detail)

    def test_matcher_exception_is_an_error_verdict_with_reason(self):
        self.patch_matcher(boom_matcher)
        self.rule("r")
        self.fixture("r", "positive", "p.json", {"hit": True})
        self.fixture("r", "negative", "n.json", {"hit": False})
        status, detail = self.verdict()
        self.assertEqual(status, "error")
        self.assertEqual(detail, "RuntimeError: boom")


class ReplayCommandTests(PipelineCase):
    def setUp(self):
        super().setUp()
        self.patch_matcher()

    def replay(self):
        rc, out = run(P.cmd_replay, self.corpus, str(self.corpus / "rep.json"))
        return rc, out, self.report("rep.json")

    def test_all_green(self):
        self.rule("r")
        self.fixture("r", "positive", "p.json", {"hit": True})
        self.fixture("r", "negative", "n.json", {"hit": False})
        rc, out, report = self.replay()
        self.assertEqual(rc, 0)
        self.assertEqual(report["failures"], [])
        self.assertEqual(report["rules"]["r"]["status"], "pass")

    def test_tested_rule_without_fixtures_blocks_but_experimental_does_not(self):
        self.rule("stable_nofix", status="stable")
        self.rule("exp_nofix", status="experimental")
        rc, out, report = self.replay()
        self.assertEqual(rc, 1)
        self.assertEqual(len(report["failures"]), 1)
        self.assertIn("stable_nofix", report["failures"][0])
        self.assertEqual(report["rules"]["exp_nofix"]["status"], "untested")
        self.assertIn("::error::", out)

    def test_deprecated_and_unparseable_rules_are_skipped(self):
        self.rule("old", status="deprecated")
        self.write("rules/broken.yml", "a: [unclosed")
        rc, _, report = self.replay()
        self.assertEqual(rc, 0)
        self.assertEqual(report["rules"], {})

    def test_error_verdict_fails_the_stage(self):
        self.patch_matcher(boom_matcher)
        self.rule("r", status="experimental")
        self.fixture("r", "positive", "p.json", {"hit": True})
        rc, out, report = self.replay()
        self.assertEqual(rc, 1)
        self.assertIn("replay error: RuntimeError: boom", report["failures"][0])


class SweepTests(PipelineCase):
    def setUp(self):
        super().setUp()
        self.patch_matcher()

    def sweep(self):
        rc, out = run(P.cmd_sweep, self.corpus, str(self.corpus / "sw.json"))
        return rc, out, self.report("sw.json")

    def test_stable_rule_matching_baseline_blocks(self):
        self.rule("r", status="stable")
        self.write("baselines/linux/ev.jsonl", '{"hit": true}\n{"hit": false}\n')
        rc, out, report = self.sweep()
        self.assertEqual(rc, 1)
        self.assertIn("matched 1/2 baseline events (stable rule", report["failures"][0])

    def test_non_stable_match_is_a_note_only(self):
        self.rule("r", status="experimental")
        self.write("baselines/linux/ev.jsonl", '{"hit": true}\n')
        rc, _, report = self.sweep()
        self.assertEqual(rc, 0)
        self.assertEqual(report["failures"], [])
        self.assertIn("matched 1/1", report["notes"]["r"])

    def test_clean_baseline_passes(self):
        self.rule("r", status="stable")
        self.write("baselines/linux/ev.json", [{"hit": False}])
        rc, _, report = self.sweep()
        self.assertEqual((rc, report["failures"], report["notes"]), (0, [], {}))

    def test_missing_or_unnamed_product_baseline_is_noted(self):
        self.rule("noproduct", logsource={"category": "x"})
        self.rule("other", logsource={"product": "windows"})
        self.write("baselines/linux/ev.json", [{"hit": True}])  # must not leak to other products
        rc, _, report = self.sweep()
        self.assertEqual(rc, 0)
        self.assertIn("no baseline corpus", report["notes"]["noproduct"])
        self.assertIn("'windows'", report["notes"]["other"])

    def test_malformed_baseline_is_a_failure_verdict(self):
        self.rule("r")
        self.write("baselines/linux/bad.json", "{nope")
        rc, out, report = self.sweep()
        self.assertEqual(rc, 1)
        self.assertIn("baseline load failed", report["failures"][0])
        self.assertIn("::error::", out)

    def test_matcher_exception_is_a_failure_with_reason(self):
        self.patch_matcher(boom_matcher)
        self.rule("r")
        self.write("baselines/linux/ev.json", [{"hit": True}])
        rc, _, report = self.sweep()
        self.assertEqual(rc, 1)
        self.assertIn("sweep error: boom", report["failures"][0])


class CompileTests(PipelineCase):
    def compile(self):
        rc, out = run(P.cmd_compile, self.corpus, str(self.corpus / "c.json"))
        return rc, out, self.report("c.json")

    def test_sqlite_conversion_success(self):
        self.rule("r")
        with mock.patch.object(P, "rule_queries", return_value=["SELECT 1"]) as rq:
            rc, _, report = self.compile()
        self.assertEqual(rc, 0)
        self.assertEqual(report["backends"], ["sqlite"])
        rq.assert_called_once()

    def test_conversion_exception_becomes_failure_with_reason(self):
        self.rule("r")
        with mock.patch.object(P, "rule_queries", side_effect=ValueError("bad condition")):
            rc, out, report = self.compile()
        self.assertEqual(rc, 1)
        self.assertIn("sqlite conversion failed: bad condition", report["failures"][0])
        self.assertIn("::error::", out)

    def test_unknown_backend_in_bindings_blocks_without_converting(self):
        self.rule("r")
        self.write("deploy/bindings.json", {"backends": ["splunk"]})
        with mock.patch.object(P, "rule_queries") as rq:
            rc, _, report = self.compile()
        self.assertEqual(rc, 1)
        self.assertIn("backend 'splunk'", report["failures"][0])
        rq.assert_not_called()

    def test_deprecated_rules_are_not_compiled(self):
        self.rule("old", status="deprecated")
        with mock.patch.object(P, "rule_queries", side_effect=ValueError("x")):
            rc, _, _ = self.compile()
        self.assertEqual(rc, 0)


class CoverageTests(PipelineCase):
    def setUp(self):
        super().setUp()
        self.patch_matcher()

    def make_covered_rule(self, stem, **over):
        self.rule(stem, **over)
        self.fixture(stem, "positive", "p.json", {"hit": True})
        self.fixture(stem, "negative", "n.json", {"hit": False})

    def coverage(self, write=False):
        rc, out = run(P.cmd_coverage, self.corpus, str(self.corpus / "cov.json"), write)
        return rc, out, self.report("cov.json")

    def test_quality_three_needs_passing_fixtures_and_clean_baseline(self):
        self.make_covered_rule("r")
        self.write("baselines/linux/ev.json", [{"hit": False}])
        rc, _, report = self.coverage()
        self.assertEqual(rc, 0)
        self.assertEqual(report["techniques"], {"T1059.004": 3})
        technique = report["layer"]["techniques"][0]
        self.assertEqual(
            (technique["techniqueID"], technique["score"], technique["color"]),
            ("T1059.004", 3, "#10b981"),
        )

    def test_baseline_hit_missing_baseline_or_untested_caps_at_two(self):
        self.make_covered_rule("hit", tags=["attack.t1001"])
        self.make_covered_rule("nobase", tags=["attack.t1002"], logsource={"product": "windows"})
        self.rule("untested", tags=["attack.t1003"])
        self.write("baselines/linux/ev.json", [{"hit": True}])
        _, _, report = self.coverage()
        self.assertEqual(report["techniques"], {"T1001": 2, "T1002": 2, "T1003": 2})
        self.assertEqual(report["layer"]["techniques"][0]["color"], "#f59e0b")

    def test_highest_quality_wins_and_non_technique_tags_are_ignored(self):
        self.make_covered_rule("good", tags=["attack.t1059", "attack.execution"])
        self.rule("weak", tags=["attack.t1059", "attack.t1003.001", "cve.2024.1"])
        self.write("baselines/linux/ev.json", [{"hit": False}])
        _, _, report = self.coverage()
        self.assertEqual(report["techniques"], {"T1059": 3, "T1003.001": 2})
        ids = [t["techniqueID"] for t in report["layer"]["techniques"]]
        self.assertEqual(ids, sorted(ids))

    def test_deprecated_rules_do_not_count(self):
        self.rule("old", status="deprecated")
        _, _, report = self.coverage()
        self.assertEqual(report["techniques"], {})

    def test_malformed_baseline_scores_one_and_fails_the_stage(self):
        self.make_covered_rule("r")
        self.write("baselines/linux/bad.json", "{nope")
        rc, out, report = self.coverage()
        self.assertEqual(rc, 1)
        self.assertEqual(report["techniques"], {"T1059.004": 1})
        self.assertIn("::error::", out)

    def test_matcher_failure_on_baseline_is_not_clean(self):
        self.make_covered_rule("r")
        self.write("baselines/linux/ev.json", [{"base": True}])

        def matcher(rule_data, events):
            if any(e.get("base") for e in events):
                raise RuntimeError("baseline boom")
            return fake_matcher(rule_data, events)

        self.patch_matcher(matcher)
        rc, _, report = self.coverage()
        self.assertEqual(rc, 0)
        self.assertEqual(report["techniques"], {"T1059.004": 2})

    def test_write_flag_controls_layer_file(self):
        self.make_covered_rule("r")
        out = self.corpus / "coverage" / "navigator-layer.json"
        self.coverage(write=False)
        self.assertFalse(out.exists())
        self.coverage(write=True)
        layer = json.loads(out.read_text())
        self.assertEqual(layer["domain"], "enterprise-attack")
        self.assertEqual(layer["techniques"][0]["techniqueID"], "T1059.004")


class EvaluateTests(PipelineCase):
    def setUp(self):
        super().setUp()
        self.patch_matcher()
        self.pack = self.corpus
        self.events = self.corpus / "events.jsonl"
        self.verdicts = self.corpus / "verdicts.jsonl"

    def evaluate(self):
        return run(P.cmd_evaluate, self.pack, self.events, self.verdicts)

    def bindings(self, entries):
        self.write("deploy/bindings.json", {"bindings": entries})

    def test_missing_bindings_manifest_is_usage_error(self):
        self.events.write_text("")
        rc, out = self.evaluate()
        self.assertEqual(rc, 2)
        self.assertIn("pack has no deploy manifest", out)

    def test_missing_events_file_is_usage_error(self):
        self.bindings([])
        rc, out = self.evaluate()
        self.assertEqual(rc, 2)
        self.assertIn("events file not found", out)

    def test_non_utf8_events_file_is_a_named_data_error(self):
        self.bindings([])
        self.events.write_bytes(b'{"a": "\xff"}\n')
        rc, out = self.evaluate()
        self.assertEqual(rc, 2)
        self.assertIn("not UTF-8", out)

    def test_bound_rule_that_fails_to_load_is_named_not_reported_absent(self):
        self.bindings([{"id": "ghost", "target": "t", "mode": "live"}])
        self.write("rules/broken.yml", "title: t\ntitle: u\n")
        self.events.write_text("")
        rc, out = self.evaluate()
        self.assertEqual(rc, 1)
        self.assertIn("broken.yml: cannot load rule: ", out)
        self.assertIn("or it is in an unloadable rule file above", out)

    def test_malformed_manifests_are_data_errors(self):
        self.events.write_text("")
        for body, needle in (
            ("{nope", "malformed JSON"),
            ("[]", "top level must be an object"),
            ('{"bindings": {"id": "x"}}', "'bindings' must be an array"),
            ('{"bindings": [{"target": "t"}]}', "missing a string 'id'"),
            ('{"bindings": [{"id": 5}]}', "missing a string 'id'"),
            ('{"bindings": ["x"]}', "missing a string 'id'"),
        ):
            with self.subTest(body=body):
                self.write("deploy/bindings.json", body)
                rc, out = self.evaluate()
                self.assertEqual(rc, 2)
                self.assertIn(needle, out)

    def test_malformed_event_line_is_named_data_error(self):
        self.bindings([])
        self.events.write_text('{"hit": true}\nnot json\n')
        rc, out = self.evaluate()
        self.assertEqual(rc, 2)
        self.assertIn("events.jsonl:2: malformed JSON", out)
        self.assertFalse(self.verdicts.exists())

    def test_writes_one_verdict_per_matching_event_for_bound_rules_only(self):
        bound = self.rule("bound", title="Bound rule")
        self.rule("unbound")
        self.bindings([{"id": bound["id"], "target": "vps-1", "mode": "shadow"}])
        self.events.write_text('{"hit": true, "n": 1}\n\n{"hit": false, "n": 2}\n{"hit": true, "n": 3}\n')
        self.verdicts.write_text("previous\n")
        rc, out = self.evaluate()
        self.assertEqual(rc, 0)
        self.assertIn(f"pack_hash={P.pack_hash(self.pack)} rules_bound=1 events=3", out)
        self.assertIn("verdicts_written=2", out)
        lines = self.verdicts.read_text().splitlines()
        self.assertEqual(lines[0], "previous")  # appended, not truncated
        verdicts = [json.loads(line) for line in lines[1:]]
        self.assertEqual([v["event"]["n"] for v in verdicts], [1, 3])
        for v in verdicts:
            self.assertEqual(v["rule_id"], bound["id"])
            self.assertEqual(v["rule"], "Bound rule")
            self.assertEqual((v["target"], v["mode"]), ("vps-1", "shadow"))

    def test_no_matching_events_writes_nothing(self):
        bound = self.rule("bound")
        self.bindings([{"id": bound["id"], "target": "t", "mode": "live"}])
        self.events.write_text('{"hit": false}\n')
        rc, out = self.evaluate()
        self.assertEqual(rc, 0)
        self.assertIn("verdicts_written=0", out)
        self.assertEqual(self.verdicts.read_text(), "")

    def test_binding_without_a_rule_fails_the_run(self):
        self.bindings([{"id": "ghost", "target": "t", "mode": "live"}])
        self.events.write_text("")
        rc, out = self.evaluate()
        self.assertEqual(rc, 1)
        self.assertIn("::error::", out)
        self.assertIn("binds rule ghost, which the pack does not contain", out)

    def test_rule_that_cannot_evaluate_fails_closed_but_others_still_run(self):
        def one_bad(rule_data, events):
            if rule_data["title"] == "Rule bad":
                raise RuntimeError("boom")
            return fake_matcher(rule_data, events)

        self.patch_matcher(one_bad)
        bad = self.rule("bad")
        good = self.rule("good")
        self.bindings(
            [
                {"id": bad["id"], "target": "t", "mode": "live"},
                {"id": good["id"], "target": "t", "mode": "live"},
            ]
        )
        self.events.write_text('{"hit": true}\n')
        rc, out = self.evaluate()
        self.assertEqual(rc, 1)
        self.assertIn("cannot evaluate: RuntimeError: boom", out)
        self.assertIn("verdicts_written=1 errors=1", out)
        self.assertEqual(len(self.verdicts.read_text().splitlines()), 1)


class MainDispatchTests(PipelineCase):
    def setUp(self):
        super().setUp()
        self.patch_matcher()

    def test_each_stage_dispatches_to_its_command(self):
        self.rule("r")
        self.fixture("r", "positive", "p.json", {"hit": True})
        self.fixture("r", "negative", "n.json", {"hit": False})
        for stage in ("lint", "conventions", "replay", "sweep", "compile"):
            with self.subTest(stage=stage), mock.patch.object(P, "rule_queries", return_value=[]):
                report = self.corpus / f"{stage}.json"
                rc, _ = run(P.main, [stage, str(self.corpus), "--report", str(report)])
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(report.read_text())["stage"], stage)

    def test_failing_stage_returns_one(self):
        self.write("rules/broken.yml", "a: [unclosed")
        rc, _ = run(P.main, ["lint", str(self.corpus)])
        self.assertEqual(rc, 1)

    def test_coverage_write_flag_is_parsed(self):
        self.rule("r")
        rc, _ = run(P.main, ["coverage", str(self.corpus), "--write"])
        self.assertEqual(rc, 0)
        self.assertTrue((self.corpus / "coverage" / "navigator-layer.json").is_file())

    def test_evaluate_dispatch_passes_paths(self):
        rule = self.rule("r")
        self.write("deploy/bindings.json", {"bindings": [{"id": rule["id"], "target": "t", "mode": "live"}]})
        events = self.write("ev.jsonl", '{"hit": true}\n')
        verdicts = self.corpus / "v.jsonl"
        rc, _ = run(P.main, ["evaluate", str(self.corpus), str(events), str(verdicts)])
        self.assertEqual(rc, 0)
        self.assertEqual(len(verdicts.read_text().splitlines()), 1)

    def test_usage_errors_exit_two(self):
        for argv in ([], ["bogus"], ["lint"], ["evaluate", "only-pack"]):
            with self.subTest(argv=argv):
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as ctx:
                        P.main(argv)
                self.assertEqual(ctx.exception.code, 2)


@requires_sigma
class RealMatcherTests(PipelineCase):
    """Exercises the actual pySigma SQLite backend (skipped when absent)."""

    def test_positive_and_negative_events(self):
        data = self.rule("r")
        events = [{"CommandLine": "evil"}, {"CommandLine": "benign"}, {"Other": "evil"}]  # Sigma plain values match exactly
        self.assertEqual(P.matched_indices(data, events), {0})
        self.assertEqual(P.match_count(data, [{"CommandLine": "benign"}]), 0)
        self.assertEqual(P.matched_indices(data, []), set())

    def test_hostile_field_names_do_not_break_table_creation(self):
        data = self.rule("r")
        events = [{'we"ird': "x", "CommandLine": "evil"}, {"CommandLine": "fine"}]
        self.assertEqual(P.matched_indices(data, events), {0})

    def test_regex_modifier_is_evaluated(self):
        data = self.rule(
            "re",
            detection={"selection": {"CommandLine|re": "evil[0-9]$"}, "condition": "selection"},
        )
        self.assertEqual(P.matched_indices(data, [{"CommandLine": "evil1"}, {"CommandLine": "evilx"}]), {0})

    def test_keyword_rules_search_the_message_field(self):
        data = self.rule("kw", detection={"keywords": ["evil"], "condition": "keywords"})
        self.assertEqual(P.matched_indices(data, [{"message": "an evil thing"}, {"message": "fine"}]), {0})

    def test_replay_end_to_end_both_directions(self):
        self.rule("r")
        self.fixture("r", "positive", "p.json", {"CommandLine": "evil"})
        self.fixture("r", "negative", "n.json", {"CommandLine": "benign"})
        self.assertEqual(P.replay_rule(self.corpus, self.load("r"))[0], "pass")
        self.fixture("r", "negative", "n2.json", {"CommandLine": "evil"})
        self.assertEqual(P.replay_rule(self.corpus, self.load("r"))[0], "fail")

    def test_unconvertible_rule_is_a_failed_compile_not_a_crash(self):
        self.rule(
            "bad",
            detection={"selection": {"CommandLine": "x"}, "condition": "no_such_selection"},
        )
        rc, out = run(P.cmd_compile, self.corpus, None)
        self.assertEqual(rc, 1)
        self.assertIn("sqlite conversion failed", out)
        self.assertEqual(P.replay_rule(self.corpus, self.load("bad"))[0], "untested")
        self.fixture("bad", "positive", "p.json", {"CommandLine": "x"})
        status, detail = P.replay_rule(self.corpus, self.load("bad"))
        self.assertEqual(status, "error")
        self.assertTrue(detail)


class HardeningTests(PipelineCase):
    """Untrusted-input and fail-closed behaviour; runs without pySigma."""

    def setUp(self):
        super().setUp()
        self.patch_matcher()

    def conventions(self):
        rc, _ = run(P.cmd_conventions, self.corpus, str(self.corpus / "conv.json"))
        return rc, "\n".join(self.report("conv.json")["problems"])

    def lint(self):
        rc, _ = run(P.cmd_lint, self.corpus, str(self.corpus / "lint.json"))
        return rc, "\n".join(self.report("lint.json")["problems"])

    def test_duplicate_yaml_key_is_a_parse_failure_not_last_one_wins(self):
        self.write(
            "rules/dup.yml",
            "title: t\nlevel: low\nlevel: critical\ndetection:\n  s: {A: b}\n  condition: s\n",
        )
        rc, problems = self.lint()
        self.assertEqual(rc, 1)
        self.assertIn("duplicate mapping key 'level'", problems)

    def test_yaml_merge_keys_expand_and_are_not_duplicates(self):
        self.write(
            "rules/merge.yml",
            "title: t\nbase: &b {A: b, C: d}\ndetection:\n  s:\n    <<: *b\n    C: e\n  condition: s\n",
        )
        (rule,) = P.load_rules(self.corpus)
        self.assertIsNone(rule["error"])
        self.assertEqual(rule["data"]["detection"]["s"], {"A": "b", "C": "e"})

    def test_non_list_tags_and_unhashable_vocabulary_values_do_not_crash(self):
        self.rule("scalar_tags", tags=5)
        self.rule("listy", status=["test"], level={"a": 1})
        rc, problems = self.conventions()
        self.assertEqual(rc, 1)
        self.assertIn("tags must be a list", problems)
        self.assertIn("status must be one of", problems)
        self.assertIn("level must be one of", problems)

    def test_intel_drop_that_is_not_an_object_is_a_problem(self):
        self.write("intel/null.json", "null")
        self.write("intel/list.json", "[1]")
        rc, problems = self.lint()
        self.assertEqual(rc, 1)
        self.assertEqual(problems.count("intel drop must be a JSON object"), 2)

    def test_bindings_must_point_at_a_rule_once(self):
        bound = self.rule("r")
        self.write(
            "deploy/bindings.json",
            {
                "bindings": [
                    {"id": bound["id"], "target": "t", "mode": "shadow"},
                    {"id": bound["id"], "target": "t", "mode": "shadow"},
                    {"id": "no-such-rule", "target": "t", "mode": "shadow"},
                ]
            },
        )
        rc, problems = self.lint()
        self.assertEqual(rc, 1)
        self.assertIn(f"rule {bound['id']} is bound twice", problems)
        self.assertIn("binds rule no-such-rule, which no file under rules/ carries", problems)

    def test_rule_file_stems_must_be_unique_because_fixtures_are_keyed_by_stem(self):
        self.rule("foo")
        self.write("rules/sub/foo.yml", json.dumps({**self.rule("other"), "id": str(uuid.uuid4())}))
        rc, problems = self.conventions()
        self.assertEqual(rc, 1)
        self.assertIn("rule file stem 'foo' also used by", problems)

    def test_logsource_product_cannot_name_a_path(self):
        self.rule("evil", logsource={"product": "../outside"})
        rc, problems = self.conventions()
        self.assertEqual(rc, 1)
        self.assertIn("logsource.product '../outside' must match", problems)

    def test_sweep_never_reads_outside_baselines_through_the_product(self):
        self.rule("evil", status="stable", logsource={"product": "../outside"})
        self.write("outside/ev.json", {"hit": True})  # would match if it were read
        rc, out = run(P.cmd_sweep, self.corpus, str(self.corpus / "sw.json"))
        self.assertEqual(rc, 1)
        self.assertIn("invalid logsource.product '../outside'", out)
        self.assertNotIn("matched", out)

    def test_a_symlinked_fixture_that_leaves_the_corpus_is_an_error_verdict(self):
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        secret = Path(outside.name) / "secret.json"
        secret.write_text('{"hit": true}')
        self.rule("r")
        link = self.corpus / "tests" / "r" / "positive" / "p.json"
        link.parent.mkdir(parents=True)
        os.symlink(secret, link)
        status, detail = P.replay_rule(self.corpus, self.load("r"))
        self.assertEqual(status, "error")
        self.assertIn("resolves outside the corpus", detail)

    def test_oversized_inputs_are_refused_with_the_file_named(self):
        with mock.patch.object(P, "MAX_FILE_BYTES", 8):
            big = self.write("ev.json", '{"a": "0123456789"}')
            with self.assertRaisesRegex(ValueError, "ev.json: larger than 8 bytes"):
                P.load_events_file(big)
            self.write("rules/big.yml", "title: " + "x" * 64 + "\n")
            self.assertIn("larger than 8 bytes", self.load("big")["error"])

    def test_a_crash_is_exit_two_with_an_error_report_not_a_failed_stage(self):
        report = self.corpus / "crash.json"
        with mock.patch.object(P, "cmd_lint", side_effect=RuntimeError("kaput")):
            rc, out = run(P.main, ["lint", str(self.corpus), "--report", str(report)])
        self.assertEqual(rc, 2)
        self.assertIn("::error::lint: internal error: RuntimeError: kaput", out)
        self.assertEqual(json.loads(report.read_text()), {"stage": "lint", "error": "RuntimeError: kaput"})

    def test_regex_guard_flags_nested_quantifiers_and_invalid_patterns(self):
        for bad in (
            r"(a+)+$",
            r"(\w+\s?)*x",
            r"(?:a*)*",
            r"(a{1,})+",
            r"((a)+)+$",
            r"((a|b)+)+$",
            r"(((a)+)+)+$",
            r"(a(b+)+)+$",
            r"((ab)+)+$",
            "[unclosed",
        ):
            with self.subTest(pattern=bad):
                self.assertIsNotNone(P.regex_problem(bad))
        for good in (
            r"evil[0-9]$",
            r"^(abc|def)\d+$",
            r"a+b",
            r"(?:ab)+c",
            r"((abc)+)$",
            r"(a(b)c)+d",
            r"(\d{4}-){3}\d{4}",
        ):
            with self.subTest(pattern=good):
                self.assertIsNone(P.regex_problem(good))

    def test_selection_items_walks_list_of_lists(self):
        data = {
            "detection": {
                "s": [
                    [{"CommandLine": "evil"}, {"User|re": "((a)+)+$"}],
                    [{"Image|fieldref": "ParentImage"}],
                ],
                "keywords": ["evil"],
                "condition": "1 of s",
            }
        }
        self.assertIn("User", P.rule_fields(data))
        self.assertIn("ParentImage", P.rule_fields(data))
        self.assertEqual(list(P.rule_regexes(data)), ["((a)+)+$"])
        self.assertIsNotNone(P.regex_problem("((a)+)+$"))

    def test_single_file_baseline_is_swept_like_the_directory_form(self):
        self.rule("r", status="stable")
        self.write("baselines/linux.json", [{"hit": True}, {"hit": False}])
        rc, out = run(P.cmd_sweep, self.corpus, str(self.corpus / "sw.json"))
        self.assertEqual(rc, 1)
        self.assertIn("matched 1/2 baseline events (stable rule", out)

    def test_coverage_scores_a_rule_whose_fixtures_fail_as_one_and_adds_packs(self):
        self.rule("broken", tags=["attack.t1059.004"])
        self.fixture("broken", "positive", "p.json", {"hit": False})  # must fire, does not
        self.fixture("broken", "negative", "n.json", {"hit": False})
        self.write("packs/linux/burst.json", {"tags": ["attack.credential-access", "attack.t1110.001"]})
        self.write("packs/schema/pack.schema.json", {"tags": ["attack.t9999"]})
        rc, _ = run(P.cmd_coverage, self.corpus, str(self.corpus / "cov.json"), False)
        self.assertEqual(rc, 0)
        report = self.report("cov.json")
        self.assertEqual(report["techniques"], {"T1059.004": 1, "T1110.001": 2})
        colors = {t["techniqueID"]: t["color"] for t in report["layer"]["techniques"]}
        self.assertEqual(colors, {"T1059.004": "#ef4444", "T1110.001": "#f59e0b"})


@requires_sigma
class RealHardeningTests(PipelineCase):
    """The same fixes against the actual pySigma SQLite backend."""

    def matches(self, detection, events):
        return P.matched_indices(self.rule("r", detection={**detection, "condition": "s"}), events)

    def test_absent_and_null_fields_are_null_not_empty_string(self):
        exists = {"s": {"A|exists": True}}
        self.assertEqual(self.matches(exists, [{"A": "x"}, {"B": "x"}, {"A": None}]), {0})
        is_null = {"s": {"N": None}}
        self.assertEqual(self.matches(is_null, [{"B": 1}, {"N": "x"}, {"N": ""}]), {0})

    def test_json_booleans_match_sigma_true_and_false(self):
        self.assertEqual(self.matches({"s": {"Flag": True}}, [{"Flag": True}, {"Flag": False}, {}]), {0})

    def test_numeric_comparison_is_numeric_not_lexicographic(self):
        events = [{"EventID": 10000}, {"EventID": "9999"}, {"EventID": 4624}, {"EventID": "1"}, {"EventID": "evil"}]
        self.assertEqual(self.matches({"s": {"EventID|gte": 4625}}, events), {0, 1})
        self.assertEqual(self.matches({"s": {"EventID|lt": 4625}}, events), {2, 3})

    def test_a_field_no_event_carries_is_a_non_match_not_an_error(self):
        self.assertEqual(self.matches({"s": {"CommandLine": "evil"}}, [{"Other": "evil"}]), set())
        self.assertEqual(
            self.matches({"s": {"Image|fieldref": "ParentImage"}}, [{"Image": "a"}]), set()
        )

    def test_field_named_rowid_cannot_misattribute_matches(self):
        events = [{"rowid": "zzz", "CommandLine": "benign"}, {"CommandLine": "evil"}]
        self.assertEqual(self.matches({"s": {"CommandLine": "evil"}}, events), {1})

    def test_field_names_differing_only_by_case_collapse_across_events_but_not_within_one(self):
        detection = {"s": {"CommandLine": "evil"}}
        self.assertEqual(self.matches(detection, [{"CommandLine": "evil"}, {"commandline": "evil"}]), {0, 1})
        with self.assertRaisesRegex(ValueError, "differ only by case"):
            self.matches(detection, [{"CommandLine": "benign", "commandline": "evil"}])

    def test_event_field_cannot_use_the_reserved_index_name(self):
        with self.assertRaisesRegex(ValueError, "reserved"):
            self.matches({"s": {"A": "x"}}, [{"__event_index__": 1, "A": "x"}])

    def test_too_many_distinct_fields_truncates_event_fields_not_batch(self):
        event = {f"f{i}": "x" for i in range(P.MAX_COLUMNS + 1)}
        event["A"] = "x"
        self.assertEqual(self.matches({"s": {"A": "x"}}, [event]), {0})

    def test_catastrophic_regex_is_refused_at_compile_and_at_match_time(self):
        data = self.rule("redos", detection={"s": {"CommandLine|re": "(a+)+$"}, "condition": "s"})
        rc, out = run(P.cmd_compile, self.corpus, None)
        self.assertEqual(rc, 1)
        self.assertIn("nests an unbounded quantifier", out)
        with self.assertRaises(ValueError):
            P.matched_indices(data, [{"CommandLine": "a" * 40 + "!"}])

    def test_list_of_lists_selection_absent_field_is_non_match_and_re_is_checked(self):
        detection = {"s": [[{"MissingField": "x"}], [{"CommandLine": "evil"}]], "condition": "s"}
        data = self.rule("nested", detection=detection)
        self.assertEqual(P.matched_indices(data, [{"CommandLine": "benign"}]), set())
        self.assertEqual(P.matched_indices(data, [{"CommandLine": "evil"}]), {0})
        self.rule(
            "nested_re",
            detection={"s": [[{"CommandLine|re": "((a)+)+$"}]], "condition": "s"},
        )
        rc, out = run(P.cmd_compile, self.corpus, None)
        self.assertEqual(rc, 1)
        self.assertIn("nests an unbounded quantifier", out)

    def test_evaluate_exits_one_when_a_batch_cannot_be_evaluated(self):
        rule = self.rule("r")
        pack = self.corpus
        self.write("deploy/bindings.json", {"bindings": [{"id": rule["id"], "target": "t", "mode": "live"}]})
        events = self.write("ev.jsonl", '{"CommandLine": "evil", "commandline": "x"}\n')
        rc, out = run(P.cmd_evaluate, pack, events, self.corpus / "v.jsonl")
        self.assertEqual(rc, 1)
        self.assertIn("differ only by case", out)


class Round2HardeningTests(PipelineCase):
    def test_pack_hash_refuses_symlinked_rule_outside_pack(self):
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        secret = Path(outside.name) / "secret.yml"
        secret.write_text("title: secret\n")
        os.symlink(secret, self.corpus / "rules" / "linked.yml")
        with self.assertRaisesRegex(ValueError, "resolves outside the pack"):
            P.pack_hash(self.corpus)

    def test_cell_preserves_numbers(self):
        self.assertEqual(P._cell(10000), 10000)
        self.assertIsInstance(P._cell(10000), int)
        self.assertEqual(P._cell(1.5), 1.5)
        self.assertEqual(P._cell(True), "true")

    def test_nested_repeat_parse_failure_is_fail_closed(self):
        try:
            import re._parser as re_parser
        except ImportError:
            self.skipTest("std lib regex parser unavailable")
        with mock.patch.object(re_parser, "parse", side_effect=RuntimeError("boom")):
            # Parser failure: flat heuristic only — flat quantifiers pass,
            # textually nested shapes still fail closed.
            self.assertFalse(P._has_nested_repeat("a+b"))
            self.assertFalse(P._has_nested_repeat("abc"))
            self.assertTrue(P._has_nested_repeat("(a+)+"))

    def test_pack_techniques_accepts_case_variants_and_bare_ids(self):
        self.write("packs/p.json", {"tags": ["Attack.T1059.004", "ATTACK.T1110", "T1003.001", "attack.execution"]})
        self.assertEqual(P.pack_techniques(self.corpus), {"T1059.004", "T1110", "T1003.001"})

    def test_lint_rejects_non_string_binding_id(self):
        self.rule("r")
        self.write("deploy/bindings.json", {"bindings": [{"id": 5, "target": "t", "mode": "live"}]})
        rc, _ = run(P.cmd_lint, self.corpus, str(self.corpus / "lint.json"))
        self.assertEqual(rc, 1)
        self.assertIn("entry 'id' must be a string", "\n".join(self.report("lint.json")["problems"]))

    def test_duplicate_key_inside_merged_source_is_rejected(self):
        self.write(
            "rules/dupmerge.yml",
            "title: t\ndetection:\n  s:\n    <<: {A: 1, A: 2}\n    B: c\n  condition: s\n",
        )
        (rule,) = P.load_rules(self.corpus)
        self.assertIn("duplicate mapping key", rule["error"] or "")

    def test_evaluate_report_written_on_data_error_and_success(self):
        self.patch_matcher()
        report = self.corpus / "ev.json"
        self.write("deploy/bindings.json", "{nope")
        events = self.write("ev.jsonl", "")
        rc, _ = run(P.cmd_evaluate, self.corpus, events, self.corpus / "v.jsonl", str(report))
        self.assertEqual(rc, 2)
        body = json.loads(report.read_text())
        self.assertEqual(body["stage"], "evaluate")
        self.assertIn("error", body)
        rule = self.rule("r")
        self.write("deploy/bindings.json", {"bindings": [{"id": rule["id"], "target": "t", "mode": "live"}]})
        events.write_text('{"hit": true}\n')
        rc, _ = run(P.cmd_evaluate, self.corpus, events, self.corpus / "v.jsonl", str(report))
        self.assertEqual(rc, 0)
        body = json.loads(report.read_text())
        self.assertEqual((body["stage"], body["verdicts_written"]), ("evaluate", 1))

    @requires_sigma
    def test_numeric_equality_and_in_are_not_lexicographic(self):
        data = self.rule("numeq", detection={"s": {"EventID": 4625}, "condition": "s"})
        self.assertEqual(
            P.matched_indices(data, [{"EventID": 4625}, {"EventID": "4625"}, {"EventID": 46250}]),
            {0},
        )
        data2 = self.rule("numin", detection={"s": {"EventID|in": [4625, 4626]}, "condition": "s"})
        self.assertEqual(P.matched_indices(data2, [{"EventID": 4626}, {"EventID": 46250}]), {0})

    def test_merge_sequence_overlap_and_layered_merge_use_precedence(self):
        self.write("rules/mseq.yml", "title: t\nbase_a: &a {A: 1, B: 2}\nbase_b: &b {B: 3, C: 4}\ndetection: {s: {<<: [*a, *b], D: 5}, condition: s}\n")
        self.write("rules/layered.yml", "title: t\ninner: &i {X: 1, Y: 2}\nbase: &base {<<: *i, X: 9}\ndetection: {s: {<<: *base, Y: 3}, condition: s}\n")
        rules = {r["stem"]: r for r in P.load_rules(self.corpus)}
        self.assertIsNone(rules["mseq"]["error"], rules["mseq"]["error"])
        self.assertEqual(rules["mseq"]["data"]["detection"]["s"], {"A": 1, "B": 2, "C": 4, "D": 5})
        self.assertIsNone(rules["layered"]["error"], rules["layered"]["error"])
        self.assertEqual(rules["layered"]["data"]["detection"]["s"], {"X": 9, "Y": 3})

    def test_self_referential_anchored_mapping_constructs(self):
        self.write("rules/selfref.yml", "title: t\ndetection: &d {s: {A: b}, condition: s, self: *d}\n")
        (rule,) = P.load_rules(self.corpus)
        self.assertIsNone(rule["error"])
        self.assertIs(rule["data"]["detection"]["self"], rule["data"]["detection"])

    def test_main_internal_error_with_unwritable_report_still_exits_two(self):
        report = self.corpus / "reportdir"
        report.mkdir()
        with mock.patch.object(P, "cmd_lint", side_effect=RuntimeError("kaput")):
            rc, out = run(P.main, ["lint", str(self.corpus), "--report", str(report)])
        self.assertEqual(rc, 2)
        self.assertIn("internal error: RuntimeError: kaput", out)

    def test_pack_techniques_skips_oversized_pack_files(self):
        self.write("packs/big.json", {"tags": ["attack.t9999"]})
        with mock.patch.object(P, "MAX_FILE_BYTES", 8):
            with self.assertRaises(ValueError):
                P.pack_techniques(self.corpus)

    def test_evaluate_late_failure_report_keeps_unloadable_and_missing_problems(self):
        self.patch_matcher()
        present = self.rule("present")
        missing_id = str(uuid.uuid5(uuid.NAMESPACE_DNS, "missing-bound"))
        self.write("rules/bad.yml", "title: t\ndetection: [unclosed\n")
        self.write(
            "deploy/bindings.json",
            {"bindings": [{"id": present["id"], "target": "t", "mode": "live"}, {"id": missing_id, "target": "t", "mode": "live"}]},
        )
        report = self.corpus / "ev.json"
        verdicts = self.corpus / "v.jsonl"
        events = self.corpus / "ev.jsonl"
        # Later UTF-8 failure: the one report must keep unloadable + missing.
        events.write_bytes(b"\xff\xfe\n")
        rc, _ = run(P.cmd_evaluate, self.corpus, events, verdicts, str(report))
        self.assertEqual(rc, 2)
        problems = "\n".join(json.loads(report.read_text())["problems"])
        self.assertIn("cannot load rule", problems)
        self.assertIn(f"binds rule {missing_id}", problems)
        self.assertIn("not UTF-8", problems)
        self.assertFalse(verdicts.exists())
        # Valid events: missing/unloadable recorded (rc 1, complete
        # problems) but the present rule still writes its verdict.
        events.write_text('{"hit": true}\n')
        rc, _ = run(P.cmd_evaluate, self.corpus, events, verdicts, str(report))
        self.assertEqual(rc, 1)
        body = json.loads(report.read_text())
        problems = "\n".join(body["problems"])
        self.assertIn("cannot load rule", problems)
        self.assertIn(f"binds rule {missing_id}", problems)
        self.assertEqual(body["verdicts_written"], 1)
        self.assertEqual(len(verdicts.read_text().splitlines()), 1)

    def test_evaluate_rejects_duplicate_binding_ids(self):
        self.patch_matcher()
        bound = self.rule("bound")
        self.write("deploy/bindings.json", {"bindings": [{"id": bound["id"], "target": "t1", "mode": "live"}, {"id": bound["id"], "target": "t2", "mode": "shadow"}]})
        events = self.write("ev.jsonl", '{"hit": true}\n')
        rc, out = run(P.cmd_evaluate, self.corpus, events, self.corpus / "v.jsonl")
        self.assertEqual(rc, 2)
        self.assertIn("bound twice", out)
        self.assertIn("duplicate", out)
        self.assertFalse((self.corpus / "v.jsonl").exists())

    def test_type_strict_ordering_rejects_non_numeric_text(self):
        self.assertEqual(P._ordering_compare(">=", "9999", 4625), 1)
        self.assertEqual(P._ordering_compare(">=", "1", 4625), 0)
        self.assertEqual(P._ordering_compare(">=", "evil", 4625), 0)
        self.assertEqual(P._ordering_compare("<", "evil", 4625), 0)
        self.assertIn("_ordering_ge", P._type_strict_ordering('SELECT * FROM logs WHERE ("EventID" >= 4625)'))

    @requires_sigma
    def test_query_without_select_star_fails_closed(self):
        data = self.rule("nosel", detection={"s": {"CommandLine": "evil"}, "condition": "s"})
        with mock.patch.object(P, "rule_queries", return_value=["SELECT CommandLine FROM logs"]):
            with self.assertRaisesRegex(ValueError, "SELECT \\*"):
                P.matched_indices(data, [{"rowid": "zzz", "CommandLine": "evil"}])


class Round5HardeningTests(PipelineCase):
    def test_product_rejects_trailing_and_consecutive_dots(self):
        for bad in ("a.", "a..b", "..", ".a", "a.."):
            self.assertIsNone(P.PRODUCT.match(bad), bad)
        for good in ("linux", "windows10", "a.b", "a-b_c"):
            self.assertIsNotNone(P.PRODUCT.match(good), good)

    def test_pack_techniques_only_excludes_top_level_schema_dir(self):
        self.write("packs/schema.json", {"tags": ["attack.t1001"]})
        self.write("packs/myschema/p.json", {"tags": ["attack.t1002"]})
        self.write("packs/foo/schema2.json", {"tags": ["attack.t1003"]})
        self.write("packs/schema/p.json", {"tags": ["attack.t9999"]})
        self.assertEqual(P.pack_techniques(self.corpus), {"T1001", "T1002", "T1003"})

    def test_overlapping_alternation_repeat_is_flagged(self):
        self.assertIsNotNone(P.regex_problem(r"(a|a)+$"))
        self.assertIsNotNone(P.regex_problem(r"(a|aa)+$"))
        self.assertIsNone(P.regex_problem(r"(a|b)+$"))

    def test_type_strict_ordering_leaves_arithmetic_operands_plain(self):
        self.assertNotIn("_ordering_ge", P._type_strict_ordering('SELECT * FROM logs WHERE ("a" + "b" >= 5)'))
        self.assertNotIn("_ordering_ge", P._type_strict_ordering('SELECT * FROM logs WHERE ("EventID" >= 5 + 1)'))
        self.assertIn("_ordering_ge", P._type_strict_ordering('SELECT * FROM logs WHERE ("EventID" >= 4625)'))

    def test_lint_numeric_rule_id_does_not_match_string_binding(self):
        self.write("rules/n.yml", "title: t\nid: 5\ndetection: {s: {A: x}, condition: s}\n")
        self.write("deploy/bindings.json", {"bindings": [{"id": "5", "target": "t", "mode": "live"}]})
        rc, _ = run(P.cmd_lint, self.corpus, str(self.corpus / "lint.json"))
        self.assertEqual(rc, 1)


class Round6HardeningTests(PipelineCase):
    def lint_problems(self):
        rc, _ = run(P.cmd_lint, self.corpus, str(self.corpus / "lint.json"))
        return rc, "\n".join(self.report("lint.json")["problems"])

    def test_lint_refuses_symlinked_intel_and_bindings_outside_corpus(self):
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        secret = Path(outside.name) / "secret.json"
        secret.write_text(json.dumps({"source": "s", "summary": "x", "techniques": []}))
        (self.corpus / "intel").mkdir()
        os.symlink(secret, self.corpus / "intel" / "drop.json")
        if Path("/dev/zero").exists():
            os.symlink("/dev/zero", self.corpus / "intel" / "zero.json")
        (self.corpus / "deploy").mkdir()
        os.symlink(secret, self.corpus / "deploy" / "bindings.json")
        rc, problems = self.lint_problems()
        self.assertEqual(rc, 1)
        self.assertIn("resolves outside the corpus (symlink)", problems)
        self.assertIn("bindings.json: resolves outside the corpus (symlink)", problems)

    def test_lint_refuses_oversized_intel_and_bindings(self):
        self.write("intel/big.json", {"source": "s", "summary": "x", "techniques": [], "pad": "x" * 64})
        self.write("deploy/bindings.json", {"bindings": [], "pad": "x" * 64})
        with mock.patch.object(P, "MAX_FILE_BYTES", 8):
            rc, problems = self.lint_problems()
        self.assertEqual(rc, 1)
        self.assertIn("larger than 8 bytes", problems)

    def test_broken_symlink_event_file_is_value_error(self):
        link_dir = self.corpus / "e"
        link_dir.mkdir()
        link = link_dir / "broken.json"
        os.symlink(link_dir / "missing.json", link)
        with self.assertRaises(ValueError):
            P.load_events_file(link)
        with self.assertRaises(ValueError):
            P.baseline_events(self.corpus, "linux") if False else P.load_events_file(link)

    def test_broken_symlink_baseline_scores_coverage_one(self):
        self.patch_matcher()
        self.rule("r")
        self.fixture("r", "positive", "p.json", {"hit": True})
        self.fixture("r", "negative", "n.json", {"hit": False})
        base = self.corpus / "baselines" / "linux"
        base.mkdir(parents=True)
        os.symlink(base / "missing.json", base / "broken.json")
        rc, _ = run(P.cmd_coverage, self.corpus, str(self.corpus / "cov.json"), False)
        report = self.report("cov.json")
        self.assertEqual(rc, 1)
        self.assertTrue(report["errors"])
        self.assertEqual(report["techniques"], {"T1059.004": 1})

    def test_broken_symlink_single_file_baseline_is_value_error(self):
        base = self.corpus / "baselines"
        base.mkdir(parents=True, exist_ok=True)
        os.symlink(base / "missing.json", base / "linux.json")
        with self.assertRaises(ValueError):
            P.baseline_events(self.corpus, "linux")

    def test_aggregation_fields_become_columns(self):
        data = {"detection": {"s": {"CommandLine": "evil"}, "condition": "s | count(TargetUser) >= 3"}}
        self.assertIn("TargetUser", P.rule_fields(data))
        data2 = {"detection": {"s": {"CommandLine": "evil"}, "condition": "s | count() by User, Computer > 2"}}
        self.assertIn("User", P.rule_fields(data2))
        self.assertIn("Computer", P.rule_fields(data2))
        data3 = {"detection": {"s": {"CommandLine": "evil"}, "condition": ["s | count() by User > 2"]}}
        self.assertIn("User", P.rule_fields(data3))

    @requires_sigma
    def test_aggregation_rule_with_absent_field_is_no_match_not_error(self):
        data = self.rule("agg", detection={"s": {"CommandLine": "evil"}, "condition": "s | count(TargetUser) >= 3"})
        self.assertEqual(P.matched_indices(data, [{"CommandLine": "evil"}, {"CommandLine": "evil"}]), set())

    def test_type_strict_ordering_preserves_multi_char_ops_and_rejects_adjacent(self):
        self.assertIn("||", P._type_strict_ordering('SELECT * FROM logs WHERE ("a" || "b" = \'x\')'))
        self.assertNotIn("_ordering_ge", P._type_strict_ordering('SELECT * FROM logs WHERE ("a" || "b" >= 5)'))
        self.assertNotIn("_ordering_ge", P._type_strict_ordering('SELECT * FROM logs WHERE ("a" << "b" >= 5)'))
        self.assertNotIn("_ordering_ge", P._type_strict_ordering('SELECT * FROM logs WHERE (~"a" >= 5)'))
        self.assertNotIn("_ordering_ge", P._type_strict_ordering('SELECT * FROM logs WHERE ("a" >= "b" >= 5)'))
        self.assertNotIn("_ordering_ge", P._type_strict_ordering('SELECT * FROM logs WHERE ("a" >= "b" COLLATE NOCASE)'))
        self.assertNotIn("_ordering_ge", P._type_strict_ordering('SELECT * FROM logs WHERE ("a" >= "b" || "c")'))
        self.assertIn("_ordering_ge", P._type_strict_ordering('SELECT * FROM logs WHERE ("EventID" >= 4625) AND ("a" || "b" = \'x\')'))

    def test_regex_overflow_and_deep_nesting_are_compile_failures(self):
        self.assertIsNotNone(P.regex_problem("a{10000000000}"))
        self.assertIsNotNone(P.regex_problem("(" * 300 + "a" + ")" * 300))
        self.rule("boomre", detection={"s": {"CommandLine|re": "a{10000000000}"}, "condition": "s"})
        rc, out = run(P.cmd_compile, self.corpus, None)
        self.assertEqual(rc, 1)
        self.assertIn("a{10000000000}", out)


class Round7HardeningTests(PipelineCase):
    def test_valid_product_rejects_ambiguous_names_but_allows_single_char_and_case(self):
        for bad in ("linux.json", "linux.JSONL", "a.json"):
            self.assertFalse(P._valid_product(bad), bad)
        for good in ("a", "A", "Windows", "linux", "windows10", "a.b", "a-b_c"):
            self.assertTrue(P._valid_product(good), good)

    def test_branch_overlap_first_set_shapes(self):
        for bad in (r"(a|ab)+$", r"([a-z]|a)+$", r"(a|a?)+$", r"(.*|x)+$"):
            with self.subTest(pattern=bad):
                self.assertIsNotNone(P.regex_problem(bad))
        self.assertIsNone(P.regex_problem(r"(a|b)+$"))
        self.assertIsNone(P.regex_problem(r"([0-9]|a)+$"))

    def test_sql_tokens_skip_comments_and_read_blob_literals(self):
        toks = P._sql_tokens("SELECT /* >= */ X'0a' -- >=\n, 'a>=b'")
        texts = [t for _, t in toks]
        self.assertNotIn(">=", texts)
        self.assertIn("X'0a'", texts)

    def test_numeric_operand_rejects_overflow_to_infinity(self):
        self.assertIsNone(P._numeric_operand("1e999"))
        self.assertEqual(P._numeric_operand("1e10"), 1e10)

    def test_malformed_pack_is_a_named_error_not_dropped(self):
        self.write("packs/bad.json", "{nope")
        with self.assertRaisesRegex(ValueError, "malformed pack"):
            P.pack_techniques(self.corpus)

    def test_bounded_read_refuses_oversized_file(self):
        p = self.write("big.txt", "x" * 64)
        with mock.patch.object(P, "MAX_FILE_BYTES", 8):
            with self.assertRaisesRegex(ValueError, "larger than 8 bytes"):
                P._read_bytes_bounded(p)

    def test_main_crash_report_shape_includes_problems(self):
        report = self.corpus / "crash.json"
        with mock.patch.object(P, "cmd_lint", side_effect=RuntimeError("kaput")):
            rc, _ = run(P.main, ["lint", str(self.corpus), "--report", str(report)])
        self.assertEqual(rc, 2)
        self.assertEqual(
            json.loads(report.read_text()),
            {"stage": "lint", "error": "RuntimeError: kaput", "problems": ["RuntimeError: kaput"]},
        )


class Round8HardeningTests(PipelineCase):
    def test_read_bytes_inside_falls_back_without_proc(self):
        p = self.write("data.txt", "hello")
        with mock.patch.object(os, "readlink", side_effect=OSError("no proc")):
            self.assertEqual(P._read_bytes_inside(p, self.corpus), b"hello")

    def test_duplicate_key_different_int_spellings(self):
        self.write("rules/dup.yml", "title: t\ndetection:\n  s:\n    1: a\n    0x1: b\n  condition: s\n")
        (rule,) = P.load_rules(self.corpus)
        self.assertIn("duplicate mapping key", rule["error"] or "")

    def test_possessive_repeat_is_not_flagged(self):
        import re as _re
        try:
            _re.compile(r"(a++)+$")
        except _re.error:
            self.skipTest("possessive quantifiers unsupported")
        self.assertIsNone(P.regex_problem(r"(a++)+$"))

    def test_unterminated_sql_comment_is_an_error(self):
        with self.assertRaisesRegex(ValueError, "unterminated"):
            P._sql_tokens("SELECT /* >= ")

    def test_malformed_pack_blocks_coverage_write(self):
        self.rule("r", tags=["attack.t1001"])
        self.write("packs/bad.json", "{nope")
        rc, _ = run(P.cmd_coverage, self.corpus, str(self.corpus / "cov.json"), True)
        self.assertEqual(rc, 1)
        self.assertFalse((self.corpus / "coverage" / "navigator-layer.json").exists())

    def test_main_recursion_error_writes_report(self):
        report = self.corpus / "crash.json"
        with mock.patch.object(P, "cmd_lint", side_effect=RecursionError("deep")):
            rc, _ = run(P.main, ["lint", str(self.corpus), "--report", str(report)])
        self.assertEqual(rc, 2)
        self.assertEqual(json.loads(report.read_text())["stage"], "lint")

    def test_windows_product_baseline_is_read(self):
        self.write("baselines/Windows/ev.json", [{"n": 1}])
        self.assertEqual(P.baseline_events(self.corpus, "Windows"), [{"n": 1}])


if __name__ == "__main__":
    unittest.main()
