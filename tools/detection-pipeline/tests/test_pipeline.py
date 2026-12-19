"""Unit tests for tools/detection-pipeline/pipeline.py (stdlib unittest only)."""

import contextlib
import importlib.util
import io
import json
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
        self.rule("r")
        self.write("intel/drop.json", {"source": "s", "summary": "x", "techniques": []})
        self.write("deploy/bindings.json", {"bindings": [{"id": "x", "target": "t", "mode": "shadow"}]})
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
            tags=["attack.execution"],  # a tactic-only attack.* tag still satisfies the mapping rule
        )
        rc, problems = self.problems()
        self.assertEqual(rc, 1)
        self.assertIn("missing required field 'author'", problems)
        self.assertIn("missing required field 'falsepositives'", problems)
        self.assertIn("status must be one of", problems)
        self.assertIn("level must be one of", problems)
        self.assertNotIn("no attack.* tag", problems)

    def test_attack_tag_is_mandatory(self):
        self.rule("none", tags=["cve.2024.1", 42])
        self.rule("missing", drop=("tags",))
        rc, problems = self.problems()
        self.assertEqual(rc, 1)
        self.assertEqual(problems.count("no attack.* tag"), 2)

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

    def test_malformed_baseline_degrades_to_quality_two(self):
        self.make_covered_rule("r")
        self.write("baselines/linux/bad.json", "{nope")
        rc, out, report = self.coverage()
        self.assertEqual(rc, 0)
        self.assertEqual(report["techniques"], {"T1059.004": 2})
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

    def test_bindings_naming_absent_rules_warn(self):
        self.bindings([{"id": "ghost", "target": "t", "mode": "live"}])
        self.events.write_text("")
        rc, out = self.evaluate()
        self.assertEqual(rc, 0)
        self.assertIn("::warning::bindings name rules the pack does not contain", out)

    def test_conversion_failure_skips_rule_with_warning(self):
        self.patch_matcher(boom_matcher)
        bound = self.rule("bound")
        self.bindings([{"id": bound["id"], "target": "t", "mode": "live"}])
        self.events.write_text('{"hit": true}\n')
        rc, out = self.evaluate()
        self.assertEqual(rc, 0)
        self.assertIn("cannot convert for evaluation: boom", out)
        self.assertIn("verdicts_written=0", out)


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


if __name__ == "__main__":
    unittest.main()
