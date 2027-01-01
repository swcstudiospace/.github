"""Where the fix lanes may hold the Muse credential (needs PyYAML)."""

import unittest
from pathlib import Path

import yaml

WORKFLOWS = Path(__file__).resolve().parents[3] / ".github" / "workflows"
LANES = ("muse-bug-fix.yml", "muse-dependabot-fix.yml")
INSTALL = ["Install Muse binary", "Install Muse credentials"]
MODEL = "Muse proposes a fix"


def jobs(lane):
    return yaml.safe_load((WORKFLOWS / lane).read_text(encoding="utf-8"))["jobs"]


class CredentialTests(unittest.TestCase):
    def test_the_credential_exists_only_around_the_model_step(self):
        for lane in LANES:
            with self.subTest(lane):
                steps = jobs(lane)["attempt"]["steps"]
                names = [step["name"] for step in steps]
                model = names.index(MODEL)
                self.assertEqual(names[model - 2:model], INSTALL)
                self.assertLess(names.index("Run setup command"), model - 2)
                self.assertLess(names.index("Discard changes made before the model runs"), model - 2)
                removal = steps[model + 1]
                self.assertEqual((removal["if"], removal["run"]),
                                 ("always()", 'rm -f "$HOME/.config/muse/auth.json"'))

    def test_only_the_attempt_job_receives_the_secret(self):
        for lane in LANES:
            with self.subTest(lane):
                holders = [name for name, job in jobs(lane).items() if "secrets." in str(job)]
                self.assertEqual(holders, ["attempt"])

    def test_the_initial_failure_is_captured_without_secrets_or_write_access(self):
        lane = jobs("muse-dependabot-fix.yml")
        self.assertEqual(lane["reproduce"]["permissions"], {"contents": "read"})
        self.assertIn("reproduce", lane["attempt"]["needs"])
        runs_tests = [name for name, job in lane.items()
                      if any('bash -c "$TEST_COMMAND"' in step.get("run", "") for step in job["steps"])]
        self.assertEqual(runs_tests, ["reproduce", "verify"])


class VerifyLogTests(unittest.TestCase):
    def test_the_log_of_a_cut_off_test_run_reaches_the_publish_job(self):
        for lane in LANES:
            with self.subTest(lane):
                steps = {step["name"]: step for job in ("verify", "publish") for step in jobs(lane)[job]["steps"]}
                self.assertEqual(steps["Upload the test log"]["if"], "always()")
                self.assertEqual(steps["Download verify-log"]["if"], "needs.verify.result != 'skipped'")
                self.assertIs(steps["Download verify-log"]["continue-on-error"], True)


if __name__ == "__main__":
    unittest.main()
