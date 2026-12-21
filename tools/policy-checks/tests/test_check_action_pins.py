#!/usr/bin/env python3
"""Fixture tests for the SHA-pin policy guard (SPE-47674, review finding F-4).

Run: python3 -m unittest discover -s tools/policy-checks/tests -v
"""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent / "check_action_pins.py"
sys.path.insert(0, str(HERE.parent))
import check_action_pins as pins  # noqa: E402

SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1"
DIGEST = "a" * 64
PLACEHOLDER = "org/repo/.github/workflows/x.yml@REPLACE-WITH-ORG-CI-RELEASE-SHA"


class CheckRefTests(unittest.TestCase):
    def test_full_sha_is_accepted(self):
        self.assertIsNone(pins.check_ref(f"actions/checkout@{SHA}"))

    def test_mutable_tag_and_branch_are_rejected(self):
        for ref in ("actions/checkout@v4", "actions/checkout@main", "actions/checkout@v4.2.1"):
            with self.subTest(ref=ref):
                self.assertIn("not a full 40-hex", pins.check_ref(ref))

    def test_short_or_uppercase_sha_is_rejected(self):
        self.assertIsNotNone(pins.check_ref(f"actions/checkout@{SHA[:39]}"))
        self.assertIsNotNone(pins.check_ref(f"actions/checkout@{SHA.upper()}"))

    def test_missing_ref_is_rejected(self):
        self.assertIn("no @ref", pins.check_ref("actions/checkout"))

    def test_local_actions_are_accepted(self):
        self.assertIsNone(pins.check_ref("./actions/setup-core"))
        self.assertIsNone(pins.check_ref("../shared/action"))

    def test_docker_requires_a_64_hex_digest(self):
        self.assertIsNone(pins.check_ref(f"docker://alpine@sha256:{DIGEST}"))
        self.assertIn("docker", pins.check_ref("docker://alpine:3.20"))
        self.assertIn("docker", pins.check_ref("docker://alpine@sha256:abc"))

    def test_placeholder_only_inside_templates(self):
        self.assertIsNone(pins.check_ref(PLACEHOLDER, in_templates=True))
        self.assertIn("outside workflow-templates", pins.check_ref(PLACEHOLDER, in_templates=False))


class CliTests(unittest.TestCase):
    def run_guard(self, files):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel, body in files.items():
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(body)
            proc = subprocess.run(
                [sys.executable, str(SCRIPT), str(root)],
                capture_output=True, text=True, check=False,
            )
        return proc.returncode, proc.stdout

    def test_clean_tree_passes(self):
        code, out = self.run_guard({
            ".github/workflows/ok.yml": f"jobs:\n  a:\n    steps:\n      - uses: actions/checkout@{SHA} # v7\n",
            "actions/x/action.yml": "runs:\n  using: composite\n  steps:\n    - uses: ./local\n",
        })
        self.assertEqual(code, 0, out)
        self.assertIn("SHA-pin check OK", out)

    def test_mutable_ref_fails_with_file_and_line(self):
        code, out = self.run_guard({
            ".github/workflows/bad.yml": "jobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n",
        })
        self.assertEqual(code, 1)
        self.assertIn(".github/workflows/bad.yml:4", out)

    def test_placeholder_in_a_real_workflow_fails_but_passes_in_a_template(self):
        body = f"jobs:\n  a:\n    uses: {PLACEHOLDER}\n"
        bad_code, bad_out = self.run_guard({".github/workflows/real.yml": body})
        self.assertEqual(bad_code, 1)
        self.assertIn("outside workflow-templates", bad_out)
        ok_code, ok_out = self.run_guard({"workflow-templates/tpl.yml": body})
        self.assertEqual(ok_code, 0, ok_out)


STEP = "jobs:\n  a:\n    steps:\n      - "
COMPOSITE = "runs:\n  using: composite\n  steps:\n    - uses: "


class PlaceholderShapeTests(unittest.TestCase):
    def test_placeholder_on_anything_but_a_reusable_workflow_ref_is_rejected_in_templates(self):
        for ref in (
            "attacker/action@REPLACE-WITH-ORG-CI-RELEASE-SHA",
            "docker://attacker/img:REPLACE-WITH-ORG-CI-RELEASE-SHA",
        ):
            with self.subTest(ref=ref):
                self.assertIsNotNone(pins.check_ref(ref, in_templates=True))


class YamlShapeTests(unittest.TestCase):
    run_guard = CliTests.run_guard

    def test_uses_key_is_checked_in_every_yaml_style(self):
        shapes = {
            "flow mapping step": STEP + "{uses: evil/action@main}\n",
            "ref on the next line": STEP + "uses:\n          evil/action@main\n",
            "escaped key": STEP + '"u\\x73es": evil/action@main\n',
            "explicit key": STEP + "? uses\n        : evil/action@main\n",
            "flow-style caller job": "jobs:\n  call: {uses: evil/repo/.github/workflows/x.yml@main}\n",
        }
        for name, body in shapes.items():
            with self.subTest(shape=name):
                code, out = self.run_guard({".github/workflows/bad.yml": body})
                self.assertEqual(code, 1, out)
                self.assertIn("evil/", out)

    def test_uses_value_that_is_not_a_string_fails(self):
        code, out = self.run_guard({".github/workflows/bad.yml": STEP + "uses: [evil/action@main]\n"})
        self.assertEqual(code, 1, out)
        self.assertIn("not a plain string", out)

    def test_text_after_the_sha_is_part_of_the_ref(self):
        code, out = self.run_guard({".github/workflows/bad.yml": STEP + f"uses: evil/action@{SHA}#x\n"})
        self.assertEqual(code, 1, out)
        self.assertIn("#x", out)

    def test_unparseable_file_is_a_violation(self):
        code, out = self.run_guard({".github/workflows/bad.yml": "jobs: [unclosed\n"})
        self.assertEqual(code, 1, out)
        self.assertIn("does not parse", out)

    def test_tree_without_any_file_to_scan_fails(self):
        code, out = self.run_guard({})
        self.assertEqual(code, 1, out)


class ScanScopeTests(unittest.TestCase):
    run_guard = CliTests.run_guard

    def test_action_directory_named_workflow_templates_gets_no_placeholder_exemption(self):
        code, out = self.run_guard({
            ".github/actions/workflow-templates/action.yml": COMPOSITE + PLACEHOLDER + "\n",
        })
        self.assertEqual(code, 1, out)
        self.assertIn("outside workflow-templates", out)

    def test_local_action_outside_the_action_directories_is_scanned(self):
        code, out = self.run_guard({
            ".github/workflows/w.yml": STEP + "uses: ./tools/build\n",
            "tools/build/action.yml": COMPOSITE + "evil/action@main\n",
        })
        self.assertEqual(code, 1, out)
        self.assertIn("tools/build/action.yml:4", out)

    def test_org_ci_checkout_ref_is_followed_into_this_repo(self):
        code, out = self.run_guard({
            ".github/workflows/w.yml": STEP + "uses: ./.org-ci/tools/build\n",
            "tools/build/action.yml": COMPOSITE + "evil/action@main\n",
        })
        self.assertEqual(code, 1, out)
        self.assertIn("tools/build/action.yml:4", out)

    def test_root_action_file_is_scanned(self):
        code, out = self.run_guard({"action.yml": COMPOSITE + "evil/action@main\n"})
        self.assertEqual(code, 1, out)
        self.assertIn("action.yml:4", out)


class ImageTests(unittest.TestCase):
    run_guard = CliTests.run_guard

    def test_docker_action_image_requires_a_digest(self):
        code, out = self.run_guard({
            "actions/x/action.yml": "runs:\n  using: docker\n  image: docker://attacker/img:latest\n",
        })
        self.assertEqual(code, 1, out)
        self.assertIn("docker://attacker/img:latest", out)

    def test_job_container_and_service_images_require_a_digest(self):
        shapes = {
            "container scalar": "    container: node:latest\n",
            "container mapping": "    container:\n      image: node:latest\n",
            "service": "    services:\n      db:\n        image: node:latest\n",
        }
        for name, block in shapes.items():
            with self.subTest(shape=name):
                body = "jobs:\n  a:\n" + block + "    steps:\n      - run: echo hi\n"
                code, out = self.run_guard({".github/workflows/bad.yml": body})
                self.assertEqual(code, 1, out)
                self.assertIn("node:latest", out)

    def test_digest_pinned_images_and_a_local_dockerfile_pass(self):
        workflow = (
            f"jobs:\n  a:\n    container: node@sha256:{DIGEST}\n"
            f"    services:\n      db:\n        image: postgres@sha256:{DIGEST}\n"
            "    steps:\n      - run: echo hi\n"
        )
        code, out = self.run_guard({
            ".github/workflows/ok.yml": workflow,
            "actions/x/action.yml": "runs:\n  using: docker\n  image: Dockerfile\n",
        })
        self.assertEqual(code, 0, out)


if __name__ == "__main__":
    unittest.main()
