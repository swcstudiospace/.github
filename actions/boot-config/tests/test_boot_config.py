#!/usr/bin/env python3
"""Fixture-based tests for the boot-config resolver.

Positive: the repo's real config/ tree resolves all three legs.
Negative: each fixture tree under tests/fixtures/ carries exactly one
defect and must abort loudly (non-zero exit, nothing resolved on
stdout, the offending key named on stderr).

Run: python3 -m unittest discover -s actions/boot-config/tests -v
"""
import json
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ACTION = HERE.parent
REPO = ACTION.parent.parent
REAL_CONFIG = REPO / "config"
FIX = HERE / "fixtures"
RESOLVE = ACTION / "resolve.py"


def run_resolve(config_dir, *args):
    return subprocess.run(
        [sys.executable, str(RESOLVE), "--config-dir", str(config_dir), *args],
        capture_output=True, text=True, timeout=60)


class PositiveTests(unittest.TestCase):
    def test_validate_only_passes_on_real_config(self):
        r = run_resolve(REAL_CONFIG, "--validate-only")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(json.loads(r.stdout)["valid"])

    def test_all_three_legs_resolve(self):
        for leg in ("muse", "qwen", "openrouter"):
            with self.subTest(leg=leg):
                r = run_resolve(REAL_CONFIG, "--leg", leg)
                self.assertEqual(r.returncode, 0, r.stderr)
                resolved = json.loads(r.stdout)
                self.assertEqual(resolved["leg"], leg)
                seq = resolved["bootSequence"]
                self.assertEqual([e["bootOrder"] for e in seq],
                                 sorted(e["bootOrder"] for e in seq))
                self.assertEqual({e["tool"] for e in seq},
                                 {"ultrathink", "swarm", "substrate",
                                  "trex", "kb", "core", "security"})

    def test_honest_transports_are_data(self):
        # FORENSIC-W3 truths, encoded as data: substrate=snapshot,
        # core=off, kb=off for every leg.
        for leg in ("muse", "qwen", "openrouter"):
            with self.subTest(leg=leg):
                resolved = json.loads(run_resolve(REAL_CONFIG, "--leg", leg).stdout)
                modes = {e["tool"]: e["transport"]
                         for e in resolved["bootSequence"]}
                self.assertEqual(modes["substrate"], "snapshot")
                self.assertEqual(modes["core"], "off")
                self.assertEqual(modes["kb"], "off")
                self.assertEqual(modes["ultrathink"], "live")

    def test_openrouter_default_model_single_owner(self):
        resolved = json.loads(run_resolve(REAL_CONFIG, "--leg", "openrouter").stdout)
        self.assertEqual(resolved["model"], "meta/muse-ember-1.1:free")

    def test_unknown_leg_fails_closed(self):
        r = run_resolve(REAL_CONFIG, "--leg", "bogus")
        self.assertEqual(r.returncode, 2)
        self.assertIn("bogus", r.stderr)
        self.assertEqual(r.stdout, "")


class NegativeFixtureTests(unittest.TestCase):
    # fixture dir -> (leg to resolve, substring that must be named)
    CASES = {
        "malformed-json": ("muse", "legs.muse"),
        "missing-leg": ("qwen", "qwen"),
        "missing-required-key": ("muse", "model"),
        "unknown-tool": ("muse", "nosuchtool"),
        "secret-shaped-value": ("muse", "credentialRef"),
        "wrong-schema-version": ("muse", "schemaVersion"),
    }

    def test_each_fixture_aborts_loudly_naming_the_key(self):
        for name, (leg, needle) in self.CASES.items():
            with self.subTest(fixture=name):
                r = run_resolve(FIX / name, "--leg", leg)
                self.assertEqual(r.returncode, 2,
                                 f"{name}: expected fail-closed, got "
                                 f"{r.returncode}: {r.stdout} {r.stderr}")
                self.assertEqual(r.stdout, "",
                                 f"{name}: resolved config must not be "
                                 f"printed on failure")
                self.assertIn(needle, r.stderr,
                              f"{name}: stderr must name the offending "
                              f"key ({needle}): {r.stderr}")


if __name__ == "__main__":
    unittest.main()
