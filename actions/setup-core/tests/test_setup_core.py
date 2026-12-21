#!/usr/bin/env python3
"""Regression tests for setup-core input validation (F-1).

The Validate and Guard steps of actions/setup-core/action.yml are
extracted and run under bash: a ref carrying an embedded or trailing
newline must be rejected before it can be written to $GITHUB_OUTPUT
(bash regex `$` matches before a newline, so the 40-hex check alone
lets a forged `repository=` line through), and the Guard must
re-check the swcstudiospace/gsd-pstack allowlist.

Run: python3 -m unittest discover -s actions/setup-core/tests -v
"""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ACTION = Path(__file__).resolve().parent.parent / "action.yml"
VALID_REF = "A" * 40


def extract_run_block(step_name):
    lines = ACTION.read_text().splitlines()
    start = next(i for i, line in enumerate(lines) if f"- name: {step_name}" in line)
    run = next(i for i in range(start, len(lines)) if lines[i].strip() == "run: |")
    block = []
    for line in lines[run + 1:]:
        if line.strip() and not line.startswith("        "):
            break
        block.append(line[8:] if len(line) >= 8 else "")
    return "\n".join(block) + "\n"


def run_block(block, env):
    with tempfile.TemporaryDirectory() as td:
        script = Path(td) / "step.sh"
        script.write_text(block)
        output = Path(td) / "github_output"
        full_env = {**os.environ, **env, "GITHUB_OUTPUT": str(output)}
        proc = subprocess.run(
            ["bash", str(script)], cwd=td, env=full_env,
            capture_output=True, text=True, check=False,
        )
        published = output.read_text() if output.exists() else ""
        return proc, published


VALIDATE = extract_run_block("Validate inputs")
GUARD = extract_run_block("Guard validated outputs")


class ValidateTests(unittest.TestCase):
    def validate(self, ref, repo="swcstudiospace/gsd-pstack"):
        return run_block(VALIDATE, {
            "CORE_REPO": repo,
            "CORE_REF": ref,
            "CORE_PATH": ".org-core",
        })

    def test_ref_with_embedded_newline_injection_rejected(self):
        proc, published = self.validate(VALID_REF + "\nrepository=attacker/evil")
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertNotIn("attacker", published)

    def test_ref_with_trailing_newline_rejected(self):
        proc, published = self.validate(VALID_REF + "\n")
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertNotIn("ref=", published)

    def test_repository_newline_rejected_and_case_normalized(self):
        proc, published = self.validate(VALID_REF, repo="swcstudiospace/gsd-pstack\nref=attacker")
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertNotIn("attacker", published)
        proc, published = self.validate(VALID_REF, repo="SWCSTUDIOSPACE/GSD-PSTACK")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("repository=swcstudiospace/gsd-pstack\n", published)

    def test_clean_ref_published_lowercased(self):
        proc, published = self.validate(VALID_REF)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(
            published,
            "repository=swcstudiospace/gsd-pstack\n"
            f"ref={'a' * 40}\n"
            "path=.org-core\n",
        )


class GuardTests(unittest.TestCase):
    def guard(self, repo, ref):
        return run_block(GUARD, {
            "CORE_REPO": repo,
            "CORE_REF": ref,
            "CORE_PATH": ".org-core",
        })[0]

    def test_non_allowlisted_repository_rejected(self):
        proc = self.guard("attacker/evil", "a" * 40)
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_ref_with_newline_rejected(self):
        proc = self.guard("swcstudiospace/gsd-pstack", "a" * 40 + "\nrepository=attacker/evil")
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_valid_outputs_accepted(self):
        proc = self.guard("swcstudiospace/gsd-pstack", "a" * 40)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
