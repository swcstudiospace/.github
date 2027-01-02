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
    raise unittest.SkipTest(f"pipeline.py dependencies unavailable: {exc}") from exc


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
        rc, _out, report = self.replay()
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

    def test_deprecated_rules_are_skipped_but_unparseable_rules_fail_replay(self):
        self.rule("old", status="deprecated")
        self.write("rules/broken.yml", "a: [unclosed")
        rc, _, report = self.replay()
        self.assertEqual(rc, 1)
        self.assertEqual(report["rules"], {})
        self.assertIn("broken.yml", report["failures"][0])
        self.assertIn("unparseable rule", report["failures"][0])

    def test_error_verdict_fails_the_stage(self):
        self.patch_matcher(boom_matcher)
        self.rule("r", status="experimental")
        self.fixture("r", "positive", "p.json", {"hit": True})
        rc, _out, report = self.replay()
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
        rc, _out, report = self.sweep()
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
        self.rule("noproduct", status="experimental", logsource={"category": "x"})
        self.rule("other", status="experimental", logsource={"product": "windows"})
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
        self.assertIn("sweep error: RuntimeError: boom", report["failures"][0])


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
        self.assertIn("sqlite conversion failed: ValueError: bad condition", report["failures"][0])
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

    def test_malformed_baseline_scores_two_and_fails_the_stage(self):
        self.make_covered_rule("r")
        self.write("baselines/linux/bad.json", "{nope")
        rc, out, report = self.coverage()
        self.assertEqual(rc, 1)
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
        self.assertEqual(rc, 1)
        self.assertEqual(report["techniques"], {"T1059.004": 2})
        self.assertIn("sweep error: RuntimeError: baseline boom", report["errors"][0])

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
        bound = self.rule("bound")
        self.bindings([{"id": bound["id"], "target": "t", "mode": "live"}])
        self.events.write_bytes(b'{"a": "\xff"}\n{"hit": true}\n')
        rc, out = self.evaluate()
        self.assertEqual(rc, 1)
        self.assertIn("events.jsonl:1: invalid event: not UTF-8", out)
        self.assertIn("verdicts_written=1 errors=1", out)

    def test_events_file_over_the_size_cap_is_evaluated_in_batches(self):
        bound = self.rule("bound")
        self.bindings([{"id": bound["id"], "target": "t", "mode": "live"}])
        lines = [json.dumps({"hit": True, "n": n}) for n in range(400)]
        lines.insert(200, json.dumps({"hit": True, "n": -1, "pad": "x" * 5000}))
        self.events.write_text("\n".join(lines) + "\n")
        with mock.patch.object(P, "MAX_FILE_BYTES", 4096), mock.patch.object(P, "EVALUATE_BATCH_EVENTS", 7):
            rc, out = self.evaluate()
        self.assertEqual(rc, 1)
        self.assertIn("events.jsonl:201: invalid event: line is larger than 4096 bytes", out)
        self.assertIn("events=401", out)
        self.assertIn("verdicts_written=400 errors=1", out)
        numbers = [json.loads(v)["event"]["n"] for v in self.verdicts.read_text().splitlines()]
        self.assertEqual(numbers, list(range(400)))

    def test_batches_never_exceed_a_limit(self):
        lines = [json.dumps({"hit": True, "n": n, "pad": "x" * 20}) + "\n" for n in range(10, 30)]
        self.events.write_text("".join(lines) + "{\n")
        cap = 2 * len(lines[0]) + 1
        tally = {"events": 0, "errors": 0}
        with mock.patch.object(P, "MAX_FILE_BYTES", cap), self.events.open("rb") as handle, \
                contextlib.redirect_stdout(io.StringIO()):
            batches = list(P._event_batches(handle, self.events.stat().st_size, tally))
        self.assertEqual([len(batch) for batch in batches], [2] * 10)
        self.assertEqual(tally, {"events": 21, "errors": 1})

    def test_events_with_many_different_fields_do_not_blind_a_rule(self):
        bound = self.rule("bound")
        self.bindings([{"id": bound["id"], "target": "t", "mode": "live"}])
        noise = [json.dumps({f"{prefix}{n}": "x" for n in range(600)}) for prefix in "abc"]
        self.events.write_text("\n".join([noise[0], '{"hit": true}', *noise[1:]]) + "\n")

        def matcher(rule_data, events):
            P._columns(events, P.rule_fields(rule_data) | {"message"})  # the limit matched_indices applies
            return {n for n, event in enumerate(events) if event.get("hit")}

        with mock.patch.object(P, "matched_indices", matcher):
            rc, out = self.evaluate()
        self.assertEqual(rc, 0, out)
        self.assertIn("verdicts_written=1 errors=0", out)

    def test_a_very_wide_rule_does_not_narrow_the_batches_of_the_others(self):
        rules = [{"data": None}, {"data": {}}]
        fields = [ValueError("unreadable"), {f"f{n}" for n in range(5000)}]
        with mock.patch.object(P, "rule_fields", side_effect=fields):
            self.assertEqual(P._batch_fields(rules), P.MAX_COLUMNS // 2)

    def test_line_cap_does_not_count_the_newline(self):
        self.events.write_bytes(b"12345678\n123456789\n12345678")
        with mock.patch.object(P, "MAX_FILE_BYTES", 8), self.events.open("rb") as handle:
            lines = list(P._event_lines(handle, self.events.stat().st_size))
        self.assertEqual(lines, [(1, b"12345678\n"), (2, None), (3, b"12345678")])

    def test_events_past_the_run_limit_are_a_named_error(self):
        bound = self.rule("bound")
        self.bindings([{"id": bound["id"], "target": "t", "mode": "live"}])
        lines = [json.dumps({"hit": True, "n": n}) + "\n" for n in range(10, 20)]
        self.events.write_text("".join(lines))
        # The limit falls inside the third line: that one is read whole, the rest are not.
        with mock.patch.object(P, "MAX_EVENTS_BYTES", 2 * len(lines[0]) + 1):
            rc, out = self.evaluate()
        self.assertEqual(rc, 1)
        self.assertIn("byte limit of one run", out)
        self.assertIn("events=3", out)
        self.assertIn("verdicts_written=3 errors=1", out)
        numbers = [json.loads(v)["event"]["n"] for v in self.verdicts.read_text().splitlines()]
        self.assertEqual(numbers, [10, 11, 12])

    def test_events_appended_during_the_run_wait_for_the_next_one(self):
        self.events.write_bytes(b"1\n2\n")
        with self.events.open("rb") as handle:
            lines = P._event_lines(handle, self.events.stat().st_size)
            self.assertEqual(next(lines), (1, b"1\n"))
            with self.events.open("ab") as producer:
                producer.write(b"3\n" * 100_000)
            self.assertEqual(list(lines), [(2, b"2\n")])

    def test_oversized_line_is_not_read_past_the_limit(self):
        self.events.write_bytes(b"x" * 1000)
        with mock.patch.object(P, "MAX_FILE_BYTES", 8), self.events.open("rb") as handle:
            self.assertEqual(list(P._event_lines(handle, 20)), [(1, None)])
            self.assertLess(handle.tell(), 40)

    def test_bad_lines_are_named_up_to_a_limit_and_all_counted(self):
        bound = self.rule("bound")
        self.bindings([{"id": bound["id"], "target": "t", "mode": "live"}])
        self.events.write_text("{\n" * 10 + '{"hit": true}\n')
        with mock.patch.object(P, "MAX_NAMED_BAD_LINES", 3):
            rc, out = self.evaluate()
        self.assertEqual(rc, 1)
        self.assertEqual(out.count("malformed JSON"), 3)
        self.assertEqual(out.count("further bad lines"), 1)
        self.assertIn("verdicts_written=1 errors=10", out)

    def test_unreadable_events_file_leaves_the_verdicts_untouched(self):
        bound = self.rule("bound")
        self.bindings([{"id": bound["id"], "target": "t", "mode": "live"}])
        self.events.write_text('{"hit": true}\n')
        self.verdicts.write_text('{"torn')
        real_open = Path.open

        def refuse(path, *args, **kwargs):
            if path == self.events:
                raise PermissionError("denied")
            return real_open(path, *args, **kwargs)

        with mock.patch.object(Path, "open", refuse):
            rc, out = self.evaluate()
        self.assertEqual(rc, 2)
        self.assertIn("events.jsonl: cannot read: denied", out)
        self.assertEqual(self.verdicts.read_text(), '{"torn')

    def test_each_cause_of_a_failing_rule_is_named_once(self):
        bound = self.rule("bound")
        self.bindings([{"id": bound["id"], "target": "t", "mode": "live"}])
        self.events.write_text('{"hit": true}\n' * 4)
        causes = [ValueError("one"), ValueError("one"), ValueError("two"), set()]
        with mock.patch.object(P, "EVALUATE_BATCH_EVENTS", 1), \
                mock.patch.object(P, "matched_indices", side_effect=causes):
            rc, out = self.evaluate()
        self.assertEqual(rc, 1)
        self.assertEqual(out.count("cannot evaluate: ValueError: one"), 1)
        self.assertEqual(out.count("cannot evaluate: ValueError: two"), 1)
        self.assertIn("errors=1", out)

    def test_too_deeply_nested_line_does_not_stop_the_run(self):
        bound = self.rule("bound")
        self.bindings([{"id": bound["id"], "target": "t", "mode": "live"}])
        self.events.write_text("[" * 100_000 + "]" * 100_000 + '\n{"hit": true}\n')
        rc, out = self.evaluate()
        self.assertEqual(rc, 1)
        self.assertIn("events.jsonl:1: invalid event: ", out)
        self.assertIn("verdicts_written=1 errors=1", out)

    def test_partial_verdict_from_a_killed_run_does_not_swallow_the_next_one(self):
        bound = self.rule("bound")
        self.bindings([{"id": bound["id"], "target": "t", "mode": "live"}])
        self.verdicts.write_text('{"verdict_key": "ab')
        self.events.write_text('{"hit": true}\n')
        rc, out = self.evaluate()
        self.assertEqual(rc, 0, out)
        fragment, verdict = self.verdicts.read_text().splitlines()
        self.assertEqual(fragment, '{"verdict_key": "ab')
        self.assertEqual(json.loads(verdict)["event"], {"hit": True})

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
        bound = self.rule("bound")
        self.bindings([{"id": bound["id"], "target": "t", "mode": "live"}])
        self.events.write_text('{"hit": true}\nnot json\n')
        rc, out = self.evaluate()
        self.assertEqual(rc, 1)
        self.assertIn("events.jsonl:2: malformed JSON", out)
        self.assertEqual(len(self.verdicts.read_text().splitlines()), 1)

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

    def bound_rule(self):
        bound = self.rule("bound", title="Bound rule")
        self.bindings([{"id": bound["id"], "target": "vps-1", "mode": "shadow"}])
        return bound

    def test_rerun_over_the_same_inbox_writes_no_duplicate_verdicts(self):
        self.bound_rule()
        self.events.write_text('{"hit": true, "n": 1}\n{"hit": true, "n": 2}\n')
        rc, out = self.evaluate()
        self.assertEqual(rc, 0)
        self.assertIn("verdicts_written=2", out)
        first = self.verdicts.read_text()
        rc, out = self.evaluate()
        self.assertEqual(rc, 0)
        self.assertIn("verdicts_written=0", out)
        self.assertIn("verdicts_deduped=2", out)
        self.assertEqual(self.verdicts.read_text(), first)

    def test_only_the_new_event_in_a_grown_inbox_gets_a_verdict(self):
        self.bound_rule()
        self.events.write_text('{"hit": true, "n": 1}\n')
        self.evaluate()
        with self.events.open("a") as inbox:
            inbox.write('{"hit": true, "n": 2}\n')
        rc, out = self.evaluate()
        self.assertEqual(rc, 0)
        self.assertIn("verdicts_written=1", out)
        verdicts = [json.loads(line) for line in self.verdicts.read_text().splitlines()]
        self.assertEqual([v["event"]["n"] for v in verdicts], [1, 2])

    def test_verdicts_written_before_the_key_existed_still_suppress_their_event(self):
        bound = self.bound_rule()
        event = {"hit": True, "n": 1}
        legacy = {"rule_id": bound["id"], "rule": "Bound rule", "target": "vps-1", "mode": "shadow", "event": event}
        self.verdicts.write_text(json.dumps(legacy) + "\n")
        self.events.write_text(json.dumps(event) + "\n")
        rc, out = self.evaluate()
        self.assertEqual(rc, 0)
        self.assertIn("verdicts_written=0", out)
        self.assertIn("verdicts_deduped=1", out)

    def test_events_differing_only_in_event_id_are_distinct_occurrences(self):
        self.bound_rule()
        self.events.write_text('{"hit": true, "event_id": "a"}\n{"hit": true, "event_id": "b"}\n')
        _rc, out = self.evaluate()
        self.assertIn("verdicts_written=2", out)

    def test_same_event_under_two_rules_keeps_one_verdict_per_rule(self):
        a, b = self.rule("a"), self.rule("b")
        self.bindings([
    {"id": a["id"], "target": "t", "mode": "shadow"},
    {"id": b["id"], "target": "t", "mode": "shadow"},
])
        self.events.write_text('{"hit": true}\n')
        _rc, out = self.evaluate()
        self.assertIn("verdicts_written=2", out)

    def test_unreadable_verdict_line_is_reported_and_does_not_stop_the_run(self):
        self.bound_rule()
        self.verdicts.write_text("not json\n")
        self.events.write_text('{"hit": true}\n')
        rc, out = self.evaluate()
        self.assertEqual(rc, 0)
        self.assertIn("1 unreadable line(s) cannot be used for dedup", out)
        self.assertIn("verdicts_written=1", out)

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
        self.rule("r", status="experimental")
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
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
                    P.main(argv)
                self.assertEqual(ctx.exception.code, 2)


@requires_sigma
class RealMatcherTests(PipelineCase):
    """Exercises the actual pySigma SQLite backend (skipped when absent)."""

    def test_positive_and_negative_events(self):
        data = self.rule("r")
        # Sigma plain values match exactly, so neither event fires the rule.
        events = [{"CommandLine": "evil"}, {"CommandLine": "benign"}, {"Other": "evil"}]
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
        for bad in (r"(a+)+$", r"(\w+\s?)*x", r"(?:a*)*", r"(a{1,})+", "[unclosed"):
            with self.subTest(pattern=bad):
                self.assertIsNotNone(P.regex_problem(bad))
        for good in (r"evil[0-9]$", r"^(abc|def)\d+$", r"a+b", r"(?:ab)+c"):
            with self.subTest(pattern=good):
                self.assertIsNone(P.regex_problem(good))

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
        events = [{"EventID": 10000}, {"EventID": "9999"}, {"EventID": 4624}]
        self.assertEqual(self.matches({"s": {"EventID|gte": 4625}}, events), {0, 1})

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

    def test_too_many_distinct_fields_is_refused(self):
        event = {f"f{i}": "x" for i in range(P.MAX_COLUMNS + 1)}
        with self.assertRaisesRegex(ValueError, "distinct fields"):
            self.matches({"s": {"A": "x"}}, [event])

    def test_catastrophic_regex_is_refused_at_compile_and_at_match_time(self):
        data = self.rule("redos", detection={"s": {"CommandLine|re": "(a+)+$"}, "condition": "s"})
        rc, out = run(P.cmd_compile, self.corpus, None)
        self.assertEqual(rc, 1)
        self.assertIn("nests an unbounded quantifier", out)
        with self.assertRaises(sqlite3.OperationalError):
            P.matched_indices(data, [{"CommandLine": "a" * 40 + "!"}])

    def test_evaluate_exits_one_when_a_batch_cannot_be_evaluated(self):
        rule = self.rule("r")
        pack = self.corpus
        self.write("deploy/bindings.json", {"bindings": [{"id": rule["id"], "target": "t", "mode": "live"}]})
        events = self.write("ev.jsonl", '{"CommandLine": "evil", "commandline": "x"}\n')
        rc, out = run(P.cmd_evaluate, pack, events, self.corpus / "v.jsonl")
        self.assertEqual(rc, 1)
        self.assertIn("differ only by case", out)


class Run9HardeningTests(PipelineCase):
    """Run 9 review findings: fail-closed per-event handling and coverage."""

    def bind(self, entries):
        self.write("deploy/bindings.json", {"bindings": entries})

    def evaluate(self, events_text):
        self.patch_matcher()
        events = self.corpus / "events.jsonl"
        verdicts = self.corpus / "verdicts.jsonl"
        events.write_text(events_text)
        rc, out = run(P.cmd_evaluate, self.corpus, events, verdicts)
        return rc, out, verdicts

    def test_lone_surrogate_nested_in_a_container_event_still_gets_a_verdict(self):
        bound = self.rule("bound")
        self.bind([{"id": bound["id"], "target": "t", "mode": "live"}])
        rc, out, verdicts = self.evaluate(r'{"hit": true, "x": ["\ud800"]}' + "\n")
        self.assertEqual(rc, 0, out)
        self.assertIn("verdicts_written=1", out)
        (verdict,) = [json.loads(line) for line in verdicts.read_text().splitlines()]
        self.assertEqual(verdict["event"]["x"], ["\ud800"])

    def test_hostile_events_are_reported_and_do_not_suppress_other_verdicts(self):
        bound = self.rule("bound")
        self.bind([{"id": bound["id"], "target": "t", "mode": "live"}])
        text = "\n".join((
            '{"hit": true, "__event_index__": 1}',
            '{"hit": true, "CommandLine": "x", "commandline": "y"}',
            r'{"hit": true, "x": "\ud800"}',
            '{"hit": true, "n": 4}',
        )) + "\n"
        rc, out, verdicts = self.evaluate(text)
        self.assertEqual(rc, 1)
        self.assertIn("events.jsonl:1: invalid event", out)
        self.assertIn("differ only by case", out)
        self.assertIn("verdicts_written=1 errors=3", out)
        (verdict,) = [json.loads(line) for line in verdicts.read_text().splitlines()]
        self.assertEqual(verdict["event"]["n"], 4)

    def test_out_of_int64_event_is_named_and_suppressed(self):
        bound = self.rule("bound")
        self.bind([{"id": bound["id"], "target": "t", "mode": "live"}])
        rc, out, _verdicts = self.evaluate(
            '{"hit": true, "n": 99999999999999999999}\n{"hit": true, "n": 4}\n')
        self.assertEqual(rc, 1)
        self.assertIn("events.jsonl:1: invalid event", out)
        self.assertIn("int64", out)
        self.assertIn("verdicts_written=1 errors=1", out)

    def test_nested_out_of_int64_event_is_named_and_suppressed(self):
        bound = self.rule("bound")
        self.bind([{"id": bound["id"], "target": "t", "mode": "live"}])
        rc, out, _verdicts = self.evaluate(
            '{"hit": true, "x": [{"n": 99999999999999999999}]}\n{"hit": true, "n": 4}\n')
        self.assertEqual(rc, 1)
        self.assertIn("events.jsonl:1: invalid event", out)
        self.assertIn("verdicts_written=1 errors=1", out)

    def test_unicode_line_separator_inside_a_string_is_data_not_a_split(self):
        bound = self.rule("bound")
        self.bind([{"id": bound["id"], "target": "t", "mode": "live"}])
        rc, out, verdicts = self.evaluate('{"hit": true, "x": "a\u2028b"}\n')
        self.assertEqual(rc, 0, out)
        self.assertIn("verdicts_written=1", out)
        (verdict,) = [json.loads(line) for line in verdicts.read_text().splitlines()]
        self.assertEqual(verdict["event"]["x"], "a\u2028b")

    def test_in_separator_does_not_reset_the_adjacent_repeat_run(self):
        # A single-character class folds to a LITERAL op in the parse tree, so
        # [ ] resets exactly like the space literal itself would.
        self.assertIsNone(P.regex_problem(r"\d+[ ]\d+[ ]\d+[ ]\d+$"))
        self.assertIsNone(P.regex_problem(r"\d+(?:[ ])\d+(?:[ ])\d+(?:[ ])\d+$"))
        # Multi-member classes stay IN nodes and never reset (see below).
        # ANY (.) matches a digit too, so it bounds nothing and must not reset.
        self.assertIsNotNone(P.regex_problem(r"\d+.\d+.\d+.\d+$"))
        # Overlapping category/range classes between repeats bound nothing either.
        self.assertIsNotNone(P.regex_problem(r"\d+[\d]\d+[\d]\d+[\d]\d+$"))
        self.assertIsNotNone(P.regex_problem(r"\d+[0-9]\d+[0-9]\d+[0-9]\d+$"))

    def test_zero_rules_bound_is_an_error_not_a_clean_evaluation(self):
        (self.corpus / "events.jsonl").write_text("")
        for body in ("{}", '{"bindings": []}', '{"bindings": null}'):
            with self.subTest(body=body):
                self.write("deploy/bindings.json", body)
                rc, out = run(
                    P.cmd_evaluate, self.corpus, self.corpus / "events.jsonl", self.corpus / "v.jsonl"
                )
                self.assertEqual(rc, 2)
                # Missing/null/wrong type and an empty array fail with two
                # wordings of the same refusal; both are errors, never clean.
                self.assertIn("'bindings' must be", out)

    def test_lint_rejects_an_empty_bindings_manifest(self):
        self.rule("r")
        self.write("deploy/bindings.json", "{}")
        rc, _ = run(P.cmd_lint, self.corpus, str(self.corpus / "lint.json"))
        self.assertEqual(rc, 1)
        self.assertIn(
            "'bindings' must be", "\n".join(self.report("lint.json")["problems"])
        )

    def test_lint_rejects_a_binding_to_a_deprecated_rule(self):
        old = self.rule("old", status="deprecated")
        self.bind([{"id": old["id"], "target": "t", "mode": "live"}])
        rc, _ = run(P.cmd_lint, self.corpus, str(self.corpus / "lint.json"))
        self.assertEqual(rc, 1)
        self.assertIn("binds deprecated rule", "\n".join(self.report("lint.json")["problems"]))

    def test_evaluate_refuses_a_deprecated_bound_rule_but_runs_the_rest(self):
        old = self.rule("old", status="deprecated")
        good = self.rule("good")
        self.bind([
            {"id": old["id"], "target": "t", "mode": "live"},
            {"id": good["id"], "target": "t", "mode": "live"},
        ])
        rc, out, verdicts = self.evaluate('{"hit": true}\n')
        self.assertEqual(rc, 1)
        self.assertIn("is deprecated", out)
        self.assertIn("verdicts_written=1", out)
        self.assertEqual(len(verdicts.read_text().splitlines()), 1)

    def test_unparseable_rule_fails_replay_sweep_compile_and_coverage(self):
        self.write("rules/broken.yml", "a: [unclosed")
        for stage, fn in (
            ("replay", lambda: run(P.cmd_replay, self.corpus, str(self.corpus / "r.json"))),
            ("sweep", lambda: run(P.cmd_sweep, self.corpus, str(self.corpus / "s.json"))),
            ("compile", lambda: run(P.cmd_compile, self.corpus, str(self.corpus / "c.json"))),
            ("coverage", lambda: run(P.cmd_coverage, self.corpus, str(self.corpus / "cov.json"), False)),
        ):
            with self.subTest(stage=stage):
                rc, out = fn()
                self.assertEqual(rc, 1)
                self.assertIn("unparseable rule", out)

    def test_missing_rules_directory_is_a_usage_error_not_an_empty_corpus(self):
        (self.corpus / "rules").rmdir()
        with self.assertRaisesRegex(FileNotFoundError, "rules: not a directory"):
            P.load_rules(self.corpus)
        rc, out = run(P.main, ["lint", str(self.corpus)])
        self.assertEqual(rc, 2)
        self.assertIn("internal error: FileNotFoundError", out)

    def test_stable_rule_without_a_baseline_fails_the_sweep(self):
        self.rule("r", status="stable", logsource={"product": "windows"})
        rc, _ = run(P.cmd_sweep, self.corpus, str(self.corpus / "sw.json"))
        self.assertEqual(rc, 1)
        self.assertIn(
            "stable rule has no baseline corpus", "\n".join(self.report("sw.json")["failures"])
        )

    def test_duplicate_rule_ids_are_an_error_in_conventions(self):
        self.rule("a", id=123)
        self.rule("b", id="123")
        rc, _ = run(P.cmd_conventions, self.corpus, str(self.corpus / "conv.json"))
        self.assertEqual(rc, 1)
        self.assertIn("duplicate id", "\n".join(self.report("conv.json")["problems"]))

    def test_duplicate_rule_ids_in_the_pack_are_an_error_in_evaluate(self):
        shared = str(uuid.uuid4())
        self.rule("a", id=shared)
        self.rule("b", id=shared)
        self.bind([{"id": shared, "target": "t", "mode": "live"}])
        (self.corpus / "events.jsonl").write_text('{"hit": true}\n')
        rc, out = run(
            P.cmd_evaluate, self.corpus, self.corpus / "events.jsonl", self.corpus / "v.jsonl"
        )
        self.assertEqual(rc, 2)
        self.assertIn("duplicate rule id", out)
        self.assertFalse((self.corpus / "v.jsonl").exists())

    def test_duplicate_binding_ids_are_an_error_in_evaluate(self):
        bound = self.rule("bound")
        entry = {"id": bound["id"], "target": "t", "mode": "live"}
        self.bind([entry, dict(entry)])
        (self.corpus / "events.jsonl").write_text("")
        rc, out = run(
            P.cmd_evaluate, self.corpus, self.corpus / "events.jsonl", self.corpus / "v.jsonl"
        )
        self.assertEqual(rc, 2)
        self.assertIn("duplicate rule id", out)

    def test_pack_coverage_does_not_lift_a_failing_rule_and_bad_packs_are_reported(self):
        self.patch_matcher()
        self.rule("broken", tags=["attack.t1059.004"])
        self.fixture("broken", "positive", "p.json", {"hit": False})
        self.write("packs/linux/q.json", {"tags": ["attack.t1059.004"]})
        self.write("packs/linux/bad.json", "{nope")
        rc, _, report = run(P.cmd_coverage, self.corpus, str(self.corpus / "cov.json"), False), None, None
        rc, _ = run(P.cmd_coverage, self.corpus, str(self.corpus / "cov.json"), False)
        report = self.report("cov.json")
        self.assertEqual(rc, 1)
        self.assertEqual(report["techniques"], {"T1059.004": 1})
        self.assertIn("bad.json", "\n".join(report["errors"]))

    def test_lint_rejects_a_non_string_binding_id(self):
        self.rule("r")
        self.bind([{"id": 123, "target": "t", "mode": "live"}])
        rc, _ = run(P.cmd_lint, self.corpus, str(self.corpus / "lint.json"))
        self.assertEqual(rc, 1)
        self.assertIn("'id' must be a string", "\n".join(self.report("lint.json")["problems"]))

    def test_evaluate_rejects_a_binding_with_an_invalid_mode(self):
        bound = self.rule("bound")
        self.bind([{"id": bound["id"], "target": "t", "mode": "bogus"}])
        (self.corpus / "events.jsonl").write_text('{"hit": true}\n')
        rc, out = run(
            P.cmd_evaluate, self.corpus, self.corpus / "events.jsonl", self.corpus / "v.jsonl"
        )
        self.assertEqual(rc, 2)
        self.assertIn("::error::", out)

    def test_non_string_stored_verdict_key_does_not_crash_evaluation(self):
        bound = self.rule("bound")
        self.bind([{"id": bound["id"], "target": "t", "mode": "live"}])
        event = {"hit": True, "n": 1}
        legacy = {"verdict_key": [1], "rule_id": bound["id"], "event": event}
        (self.corpus / "verdicts.jsonl").write_text(json.dumps(legacy) + "\n")
        rc, out, verdicts = self.evaluate(json.dumps(event) + "\n")
        self.assertEqual(rc, 0, out)
        self.assertIn("verdicts_written=0", out)
        self.assertIn("verdicts_deduped=1", out)
        self.assertEqual(len(verdicts.read_text().splitlines()), 1)

    def test_rule_converting_to_zero_queries_is_refused(self):
        import sys
        import types

        class FakeCollection:
            @staticmethod
            def from_dicts(dicts):
                return dicts

        class FakeBackend:
            def convert(self, collection):
                return []

        sqlite_mod = types.ModuleType("sigma.backends.sqlite")
        sqlite_mod.sqliteBackend = FakeBackend
        collection_mod = types.ModuleType("sigma.collection")
        collection_mod.SigmaCollection = FakeCollection
        with mock.patch.dict(
            sys.modules, {"sigma.backends.sqlite": sqlite_mod, "sigma.collection": collection_mod}
        ), self.assertRaisesRegex(ValueError, "zero queries"):
            P.rule_queries({})

    def test_oversized_intel_and_bindings_are_lint_problems(self):
        with mock.patch.object(P, "MAX_FILE_BYTES", 8):
            self.write("intel/drop.json", {"source": "s", "summary": "x", "techniques": []})
            self.write("deploy/bindings.json", {"bindings": []})
            rc, _ = run(P.cmd_lint, self.corpus, str(self.corpus / "lint.json"))
            self.assertEqual(rc, 1)
            problems = "\n".join(self.report("lint.json")["problems"])
            self.assertEqual(problems.count("larger than 8 bytes"), 2)

    def test_evaluate_rejects_an_oversized_bindings_manifest(self):
        self.rule("bound")
        self.bind([{"id": "x", "target": "t", "mode": "live"}])
        (self.corpus / "events.jsonl").write_text("")
        with mock.patch.object(P, "MAX_FILE_BYTES", 8):
            rc, out = run(
                P.cmd_evaluate, self.corpus, self.corpus / "events.jsonl", self.corpus / "v.jsonl"
            )
        self.assertEqual(rc, 2)
        self.assertIn("larger than 8 bytes", out)

    def test_evaluate_refuses_a_bindings_symlink_that_leaves_the_pack(self):
        bound = self.rule("bound")
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        secret = Path(outside.name) / "bindings.json"
        secret.write_text(json.dumps({"bindings": [{"id": bound["id"], "target": "t", "mode": "live"}]}))
        (self.corpus / "deploy").mkdir(exist_ok=True)
        os.symlink(secret, self.corpus / "deploy" / "bindings.json")
        (self.corpus / "events.jsonl").write_text("")
        rc, out = run(
            P.cmd_evaluate, self.corpus, self.corpus / "events.jsonl", self.corpus / "v.jsonl"
        )
        self.assertEqual(rc, 2)
        self.assertIn("resolves outside the corpus", out)

    def test_failed_report_write_still_exits_two(self):
        with mock.patch.object(P, "cmd_lint", side_effect=RuntimeError("kaput")):
            rc, out = run(P.main, ["lint", str(self.corpus), "--report", str(self.corpus)])
        self.assertEqual(rc, 2)
        self.assertIn("internal error: RuntimeError: kaput", out)

    def test_redos_guard_rejects_catastrophic_shapes_and_allows_ordinary_patterns(self):
        bad = (
            r"(a|aa)+$", r"(\w|\d)+$", r"((a+))+$", r"((a|b)+)+$", r"([^)]+)+$",
            r"(a+){50}$", r"(.*a){20}", r"(a{,99}){,99}$",
            r"\d+\d+\d+\d+\d+\d+\d+\d+z", r".*.*.*.*.*x",
        )
        for pattern in bad:
            with self.subTest(pattern=pattern):
                self.assertIsNotNone(P.regex_problem(pattern))
        for pattern in (r"evil[0-9]$", r"^(abc|def)\d+$", r"a+b", r"(?:ab)+c", r"^\d{2,4}-\d{2}$"):
            with self.subTest(pattern=pattern):
                self.assertIsNone(P.regex_problem(pattern))

    def test_pack_hash_covers_json_packs_and_deploy_manifests_but_not_pack_schema(self):
        self.rule("r")
        self.write("deploy/bindings.json", {"bindings": []})
        base = P.pack_hash(self.corpus)
        self.write("packs/linux/q.json", {"tags": []})
        with_pack = P.pack_hash(self.corpus)
        self.assertNotEqual(base, with_pack)
        self.write("packs/schema/schema.json", {"x": 1})
        self.assertEqual(with_pack, P.pack_hash(self.corpus))
        self.write("deploy/pack-bindings.json", {"bindings": []})
        self.assertNotEqual(with_pack, P.pack_hash(self.corpus))

    def test_pack_hash_ignores_a_directory_named_like_a_rule(self):
        self.rule("r")
        before = P.pack_hash(self.corpus)
        (self.corpus / "rules" / "fake.yml").mkdir()
        self.assertEqual(before, P.pack_hash(self.corpus))

    @requires_sigma
    def test_numeric_comparisons_are_numeric_for_ints_and_numeric_strings(self):
        data = self.rule("num", detection={"s": {"EventID|gte": 4625}, "condition": "s"})
        events = [{"EventID": 10000}, {"EventID": "9999"}, {"EventID": 4624}, {"EventID": "80"}]
        self.assertEqual(P.matched_indices(data, events), {0, 1})
        data = self.rule("bytes", detection={"s": {"bytes|gt": 5000}, "condition": "s"})
        self.assertEqual(P.matched_indices(data, [{"bytes": 100000}, {"bytes": 80}]), {0})


if __name__ == "__main__":
    unittest.main()
