#!/usr/bin/env python3
"""Fixture-based tests for provider-select: classifier + selection flow.

Run: python3 -m unittest discover -s actions/provider-select/tests -v
     (or python3 actions/provider-select/tests/test_provider_select.py)
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ACTION = HERE.parent
FIX = ACTION / "fixtures"
sys.path.insert(0, str(ACTION))
from classify import classify  # noqa: E402


def fx(name):
    return (FIX / name).read_text()


class ClassifierTests(unittest.TestCase):
    def test_muse_ok(self):
        self.assertEqual(classify("muse", fx("muse-ok.txt"), 0)["classification"], "ok")

    def test_muse_usage_exhausted(self):
        r = classify("muse", fx("muse-usage-exhausted.txt"), 1)
        self.assertEqual((r["classification"], r["action"]), ("usage-exhausted", "advance"))

    def test_muse_auth_invalid(self):
        self.assertEqual(classify("muse", fx("muse-auth-invalid.txt"), 1)["classification"], "auth-invalid")

    def test_muse_subscription_inactive(self):
        self.assertEqual(
    classify("muse", fx("muse-subscription-inactive.txt"), 1)["classification"],
    "subscription-inactive")

    def test_muse_outage(self):
        self.assertEqual(classify("muse", fx("muse-outage.txt"), 1)["classification"], "provider-outage")

    def test_muse_malformed(self):
        self.assertEqual(classify("muse", fx("muse-malformed.txt"), 1)["classification"], "malformed-output")

    def test_unknown_is_never_usage_exhausted(self):
        r = classify("muse", fx("muse-unknown.txt"), 1)
        self.assertIn(r["classification"], ("malformed-output", "provider-outage"))
        self.assertNotEqual(r["classification"], "usage-exhausted")
        r2 = classify("qwen", "", 1)
        self.assertEqual(r2["classification"], "provider-outage")

    def test_qwen_classes(self):
        self.assertEqual(classify("qwen", fx("qwen-usage-exhausted.txt"), 1)["classification"], "usage-exhausted")
        self.assertEqual(classify("qwen", fx("qwen-auth-invalid.txt"), 1)["classification"], "auth-invalid")
        self.assertEqual(classify("qwen", fx("qwen-outage.txt"), 1)["classification"], "provider-outage")

    def test_spawn_failure_family_is_leg_failure_never_exhaustion(self):
        # E2BIG incident (2026-12-11): local launch failures classify as
        # provider-outage (leg failure), never usage-exhausted, never ok.
        cases = [
            ("qwen", "qwen-spawn-e2big.txt", "spawn-failure:e2big"),
            ("openrouter", "openrouter-spawn-e2big.txt", "spawn-failure:e2big"),
            ("qwen", "qwen-spawn-enoent.txt", "spawn-failure:enoent"),
            ("openrouter", "openrouter-spawn-eacces.txt", "spawn-failure:eacces"),
        ]
        for provider, name, matched in cases:
            r = classify(provider, fx(name), 127)
            self.assertEqual(r["classification"], "provider-outage", name)
            self.assertEqual(r["matched_pattern"], matched, name)
            self.assertEqual(r["action"], "retry-once-then-fail", name)

    def test_spawn_phrases_at_exit_zero_are_not_spawn_failures(self):
        # F-2 guard (PR #42): a successful (exit 0) provider response that
        # merely quotes spawn-shaped phrases is a provider response, never
        # a spawn failure - it must not classify as provider-outage.
        for text in ("permission denied while reading config",
                     "no such file or directory in cache, continuing",
                     "command not found in PATH listing, using default"):
            r = classify("qwen", text, 0)
            self.assertEqual(r["classification"], "ok", text)
            self.assertFalse(r["matched_pattern"].startswith("spawn-failure:"), text)

    def test_spawn_text_with_quota_wording_is_not_exhaustion(self):
        # A spawn error echoing quota wording must not advance the hierarchy.
        r = classify("qwen", fx("spawn-quota-wording-trap.txt"), 127)
        self.assertEqual(r["classification"], "provider-outage")
        self.assertTrue(r["matched_pattern"].startswith("spawn-failure:"))

    def test_http_status_string_and_garbage_are_safe(self):
        # F-11 (PR #48): http_status arrives as a string from the action
        # inputs; a numeric string works, garbage is ignored (no raise)
        # and classification falls through to the spawn/text rules.
        r = classify("muse", "permission denied", 1, http_status="403")
        self.assertEqual(r["classification"], "auth-invalid")
        r = classify("qwen", "argument list too long", 127, http_status="n/a")
        self.assertEqual(r["classification"], "provider-outage")
        self.assertTrue(r["matched_pattern"].startswith("spawn-failure:"))

    def test_http_status_beats_spawn_shaped_text(self):
        # F-8/F-12 (PR #42): a result carrying an explicit HTTP status is a
        # provider response even when its text contains spawn-shaped
        # phrases; the HTTP map, not the spawn family, decides it.
        r = classify("muse", "permission denied", 1, http_status=403)
        self.assertEqual((r["classification"], r["matched_pattern"]), ("auth-invalid", "http-403"))
        r = classify("openrouter", "argument list too long", 1, http_status=402)
        self.assertEqual((r["classification"], r["matched_pattern"]), ("usage-exhausted", "http-402"))
        # Without an HTTP status the E2BIG guard is unchanged.
        r = classify("qwen", "argument list too long", 127)
        self.assertEqual(r["classification"], "provider-outage")
        self.assertTrue(r["matched_pattern"].startswith("spawn-failure:"))

    def test_openrouter_http_signals(self):
        self.assertEqual(classify("openrouter", "", 1, http_status=402)["classification"], "usage-exhausted")
        self.assertEqual(classify("openrouter", "", 1, http_status=429)["classification"], "usage-exhausted")
        self.assertEqual(classify("openrouter", fx("openrouter-usage-402.txt"), 1)["classification"], "usage-exhausted")
        self.assertEqual(classify("openrouter", fx("openrouter-usage-429.txt"), 1)["classification"], "usage-exhausted")
        self.assertEqual(classify("openrouter", fx("openrouter-outage.txt"), 1)["classification"], "provider-outage")
        self.assertEqual(classify("openrouter", "", 1, http_status=401)["classification"], "auth-invalid")

    def test_claude_and_deepseek_classify_every_class(self):
        # F-13: claude/deepseek go through the same provider-agnostic
        # patterns and HTTP map as muse/qwen/openrouter, per class.
        for provider in ("claude", "deepseek"):
            with self.subTest(provider=provider):
                self.assertEqual(classify(provider, "usage limit reached", 1)["classification"], "usage-exhausted")
                self.assertEqual(classify(provider, "invalid api key", 1)["classification"], "auth-invalid")
                self.assertEqual(classify(provider, "service unavailable", 1)["classification"], "provider-outage")
                self.assertEqual(classify(provider, "not valid json", 1)["classification"], "malformed-output")
                self.assertEqual(classify(provider, "subscription expired", 1)["classification"], "subscription-inactive")
                self.assertEqual(classify(provider, "", 1, http_status=402)["classification"], "usage-exhausted")
                self.assertEqual(classify(provider, "", 1, http_status=429)["classification"], "usage-exhausted")
                self.assertEqual(classify(provider, "", 1, http_status=401)["classification"], "auth-invalid")
                self.assertEqual(classify(provider, "", 1, http_status=503)["classification"], "provider-outage")
                self.assertEqual(classify(provider, "anything", 0)["classification"], "ok")


def run_select(env_extra):
    with tempfile.TemporaryDirectory() as td:
        sel = str(Path(td) / "sel.json")
        bin_dir = Path(td) / "bin"
        bin_dir.mkdir()
        gh = bin_dir / "gh"
        # F-2: production code ignores ACTOR_PERMISSION and always calls
        # `gh api .../permission`; this fake gh is that API's stand-in.
        # FAKE_GH_PERMISSION (or legacy ACTOR_PERMISSION in older cases,
        # translated here into the fake's answer only) sets its reply.
        # FAKE_GH_EXIT=1 simulates gh unavailable/non-zero exit.
        # Default reply discriminates by actor in the URL: boss=admin, else write.
        # Strict fake gh (F-1/F-6): 404s any actor that is not a real
        # GitHub login, so a forged "boss\n::error::forged" actor can
        # never read as admin; ACTOR_PERMISSION is NOT translated into
        # the reply -- only FAKE_GH_PERMISSION (or boss=admin) decides.
        gh.write_text(f"#!{sys.executable}\n"
                      "import os, re, sys\n"
                      "if os.environ.get('FAKE_GH_EXIT'): sys.exit(int(os.environ['FAKE_GH_EXIT']))\n"
                      "m = re.search(r'/collaborators/([^/]+)/permission', ' '.join(sys.argv))\n"
                      "actor = m.group(1) if m else ''\n"
                    "if not re.fullmatch(r'(?=[A-Za-z0-9-]{1,39}(?:\\[bot\\])?\\Z)"
                    "[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*(?:\\[bot\\])?', actor): sys.exit(1)\n"
                      "print(os.environ.get('FAKE_GH_PERMISSION') or ('admin' if actor == 'boss' else 'write'))\n")
        gh.chmod(0o755)
        env = {**os.environ, "BACKOFF_SECONDS": "0", "SELECTION_FILE": sel,
               "GITHUB_OUTPUT": "", "GITHUB_STEP_SUMMARY": "",
               "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
               "REPOSITORY": "swcstudiospace/.github", **env_extra}
        # Pop provider-select variables inherited from the ambient env by
        # default, so a stray FORCE_PROVIDER/PROVIDER_ORDER/ACTOR/MUSE_MODEL
        # etc. in the invoking environment cannot leak into a case and make
        # it pass/fail for the wrong reason (or mask unset-vs-empty).
        # Variables set above (BACKOFF_SECONDS/SELECTION_FILE/GITHUB_OUTPUT/
        # GITHUB_STEP_SUMMARY/PATH/REPOSITORY) are intentional defaults.
        for _k in ("FORCE_PROVIDER", "PROVIDER_ORDER", "ACTOR", "MUSE_MODEL",
                   "CLAUDE_MODEL", "DEEPSEEK_MODEL",
                   "QWEN_MODEL", "OPENROUTER_MODEL", "MUSE_USAGE_OUTPUT_FILE",
                   "CLAUDE_PROBE_OUTPUT_FILE", "DEEPSEEK_PROBE_OUTPUT_FILE",
                   "QWEN_PROBE_OUTPUT_FILE", "OPENROUTER_PROBE_OUTPUT_FILE",
                   "MUSE_HTTP_STATUS", "CLAUDE_HTTP_STATUS", "DEEPSEEK_HTTP_STATUS",
                   "QWEN_HTTP_STATUS", "OPENROUTER_HTTP_STATUS",
                   "MUSE_PROBE_EXIT_CODE", "CLAUDE_PROBE_EXIT_CODE", "DEEPSEEK_PROBE_EXIT_CODE",
                   "QWEN_PROBE_EXIT_CODE",
                   "OPENROUTER_PROBE_EXIT_CODE", "MUSE_USAGE_COMMAND",
                   "PAYLOAD_SIZE_BYTES", "PAYLOAD_CHANNEL", "ACTOR_PERMISSION",
                   "DEPRECATED_ACTOR", "GITHUB_ACTOR", "GITHUB_REPOSITORY",
                   "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT",
                   "FAKE_GH_PERMISSION", "FAKE_GH_EXIT"):
            if _k not in env_extra:
                env.pop(_k, None)
        for k, v in env_extra.items():  # None means explicitly unset
            if v is None:
                env.pop(k, None)
        p = subprocess.run([sys.executable, str(ACTION / "select_provider.py")],
                           capture_output=True, text=True, env=env, check=False)
        data = json.loads(Path(sel).read_text()) if Path(sel).exists() else None
        return p, data


class SelectionTests(unittest.TestCase):
    def test_muse_available(self):
        p, d = run_select({"MUSE_USAGE_OUTPUT_FILE": str(FIX / "muse-ok.txt")})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual((d["provider"], d["reason"]), ("muse", "available"))

    def test_muse_exhausted_advances_to_claude_tentative(self):
        p, d = run_select({"MUSE_USAGE_OUTPUT_FILE": str(FIX / "muse-usage-exhausted.txt")})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(d["provider"], "claude")
        self.assertEqual(d["model"], "claude-haiku-5-5")
        self.assertEqual(d["evidence"][0]["classification"], "usage-exhausted")
        # Claude (Anthropic API) has no preflight -> tentative selection.
        self.assertEqual(d["evidence"][1]["matched_pattern"], "no-probe-supplied")

    def test_muse_claude_exhausted_advances_to_deepseek_tentative(self):
        p, d = run_select({"MUSE_USAGE_OUTPUT_FILE": str(FIX / "muse-usage-exhausted.txt"),
                           "CLAUDE_PROBE_OUTPUT_FILE": str(FIX / "claude-usage-exhausted.txt")})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(d["provider"], "deepseek")
        self.assertEqual(d["model"], "deepseek-v4-flash-vision-exp")

    def test_muse_claude_deepseek_exhausted_advances_to_qwen(self):
        p, d = run_select({"MUSE_USAGE_OUTPUT_FILE": str(FIX / "muse-usage-exhausted.txt"),
                           "CLAUDE_PROBE_OUTPUT_FILE": str(FIX / "claude-usage-exhausted.txt"),
                           "DEEPSEEK_PROBE_OUTPUT_FILE": str(FIX / "deepseek-usage-exhausted.txt")})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(d["provider"], "qwen")
        self.assertEqual(d["model"], "qwen4-max")
        self.assertEqual(d["evidence"][3]["matched_pattern"], "no-preflight-by-design")

    def test_muse_claude_deepseek_qwen_exhausted_advances_to_openrouter(self):
        p, d = run_select({"MUSE_USAGE_OUTPUT_FILE": str(FIX / "muse-usage-exhausted.txt"),
                           "CLAUDE_PROBE_OUTPUT_FILE": str(FIX / "claude-usage-exhausted.txt"),
                           "DEEPSEEK_PROBE_OUTPUT_FILE": str(FIX / "deepseek-usage-exhausted.txt"),
                           "QWEN_PROBE_OUTPUT_FILE": str(FIX / "qwen-usage-exhausted.txt")})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(d["provider"], "openrouter")
        self.assertEqual(d["model"], "meta/muse-ember-1.1:free")

    def test_all_exhausted_fails_closed(self):
        p, d = run_select({"MUSE_USAGE_OUTPUT_FILE": str(FIX / "muse-usage-exhausted.txt"),
                           "CLAUDE_PROBE_OUTPUT_FILE": str(FIX / "claude-usage-exhausted.txt"),
                           "DEEPSEEK_PROBE_OUTPUT_FILE": str(FIX / "deepseek-usage-exhausted.txt"),
                           "QWEN_PROBE_OUTPUT_FILE": str(FIX / "qwen-usage-exhausted.txt"),
                           "OPENROUTER_PROBE_OUTPUT_FILE": str(FIX / "openrouter-usage-402.txt")})
        self.assertEqual(p.returncode, 3, p.stderr)
        self.assertEqual((d["provider"], d["reason"]), ("", "all-providers-usage-exhausted"))

    def test_claude_http_401_auth_invalid_retries_then_fails_loudly(self):
        p, d = run_select({"MUSE_USAGE_OUTPUT_FILE": str(FIX / "muse-usage-exhausted.txt"),
                           "CLAUDE_HTTP_STATUS": "401"})
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertEqual(d["provider"], "")
        attempts = [e for e in d["evidence"]
                    if e["provider"] == "claude" and e["classification"] == "auth-invalid"]
        self.assertEqual(len(attempts), 2)  # initial + exactly one retry

    def test_claude_http_429_usage_exhausted_advances_to_deepseek(self):
        p, d = run_select({"MUSE_USAGE_OUTPUT_FILE": str(FIX / "muse-usage-exhausted.txt"),
                           "CLAUDE_HTTP_STATUS": "429"})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(d["provider"], "deepseek")

    def test_deepseek_http_402_usage_exhausted_advances_to_qwen(self):
        p, d = run_select({"MUSE_USAGE_OUTPUT_FILE": str(FIX / "muse-usage-exhausted.txt"),
                           "CLAUDE_PROBE_OUTPUT_FILE": str(FIX / "claude-usage-exhausted.txt"),
                           "DEEPSEEK_HTTP_STATUS": "402"})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(d["provider"], "qwen")

    def test_auth_invalid_retries_once_then_fails_loudly_no_downgrade(self):
        p, d = run_select({"MUSE_USAGE_OUTPUT_FILE": str(FIX / "muse-auth-invalid.txt")})
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertEqual(d["provider"], "")
        attempts = [e for e in d["evidence"] if e["classification"] == "auth-invalid"]
        self.assertEqual(len(attempts), 2)  # initial + exactly one retry

    def test_payload_size_and_channel_recorded_per_attempt(self):
        p, d = run_select({"MUSE_USAGE_OUTPUT_FILE": str(FIX / "muse-ok.txt"),
                           "PAYLOAD_SIZE_BYTES": "216257", "PAYLOAD_CHANNEL": "stdin"})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(d["payload"], {"size_bytes": 216257, "channel": "stdin"})
        self.assertEqual(d["evidence"][0]["payload_size_bytes"], 216257)
        self.assertEqual(d["evidence"][0]["payload_channel"], "stdin")

    def test_payload_channel_only_records_no_null_size(self):
        # F-9 (PR #42): enrich() must not write payload_size_bytes: null
        # when only the channel was supplied.
        p, d = run_select({"MUSE_USAGE_OUTPUT_FILE": str(FIX / "muse-ok.txt"),
                           "PAYLOAD_CHANNEL": "file"})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(d["payload"], {"channel": "file"})
        self.assertEqual(d["evidence"][0]["payload_channel"], "file")
        self.assertNotIn("payload_size_bytes", d["evidence"][0])

    def test_non_numeric_payload_size_is_dropped(self):
        # F-9 (PR #42): a non-numeric size is stored nowhere, not as a
        # raw string in the payload block or any evidence entry.
        p, d = run_select({"MUSE_USAGE_OUTPUT_FILE": str(FIX / "muse-ok.txt"),
                           "PAYLOAD_SIZE_BYTES": "huge", "PAYLOAD_CHANNEL": "stdin"})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(d["payload"], {"channel": "stdin", "size_bytes_invalid": "huge"})
        self.assertNotIn("payload_size_bytes", d["evidence"][0])

    def test_override_requires_admin(self):
        p, _ = run_select({"FORCE_PROVIDER": "qwen", "ACTOR_PERMISSION": "write", "ACTOR": "someone"})
        self.assertEqual(p.returncode, 2)
        p, d = run_select({"FORCE_PROVIDER": "qwen", "ACTOR_PERMISSION": "admin", "ACTOR": "boss"})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(d["override"]["used"])
        self.assertEqual(d["override"]["forced_provider"], "qwen")


class ProviderOrderTests(unittest.TestCase):
    def test_order_reorders_hierarchy(self):
        # Qwen has no preflight: first in the order, it is selected as available.
        # F-2: a non-muse-first order deviates from the default hierarchy and
        # requires the same repo-admin gate as force_provider.
        p, d = run_select({"PROVIDER_ORDER": "qwen,muse", "ACTOR_PERMISSION": "admin", "ACTOR": "boss"})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual((d["provider"], d["reason"]), ("qwen", "available"))

    def test_nondefault_order_recorded_in_selection_and_summary(self):
        # F-2: an admin-approved non-default order must be auditable in
        # the selection file and job summary, not only in ::notice:: stdout
        # (override stays unused when force_provider is unset).
        fd, summary_path = tempfile.mkstemp(suffix=".md")
        os.close(fd)
        try:
            p, d = run_select({"PROVIDER_ORDER": "qwen,muse", "ACTOR_PERMISSION": "admin",
                               "ACTOR": "boss", "GITHUB_STEP_SUMMARY": summary_path})
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(d["provider_order"], ["qwen", "muse"])
            self.assertTrue(d["provider_order_gate"]["approved"])
            self.assertEqual(d["provider_order_gate"]["order"], ["qwen", "muse"])
            self.assertFalse(d["override"]["used"])
            summary = Path(summary_path).read_text()
            self.assertIn("Provider order: `qwen,muse`", summary)
            self.assertIn("non-default order approved by repo admin", summary)
        finally:
            Path(summary_path).unlink(missing_ok=True)

    def test_default_order_recorded_without_gate(self):
        p, d = run_select({"MUSE_USAGE_OUTPUT_FILE": str(FIX / "muse-ok.txt")})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(d["provider_order"], ["muse", "claude", "deepseek", "qwen", "openrouter"])
        self.assertNotIn("provider_order_gate", d)

    def test_non_muse_first_order_requires_admin(self):
        # F-2: any non-default order -- reordering qwen first, trimming
        # muse entirely, or a muse-first skip/reorder/trim such as
        # muse,openrouter / muse,openrouter,qwen / muse -- must not
        # silently downgrade the reviewer without admin approval.
        for order in ("qwen,muse", "openrouter,muse", "claude,muse", "qwen",
                      "muse,openrouter", "muse,openrouter,qwen", "muse", "muse,qwen",
                      "muse,qwen,openrouter"):
            p, d = run_select({"PROVIDER_ORDER": order, "ACTOR_PERMISSION": "write", "ACTOR": "someone"})
            self.assertEqual(p.returncode, 2, (order, p.stderr))
            self.assertIsNone(d)

    def test_single_provider_exhausted_fails_closed(self):
        p, d = run_select(
    {"PROVIDER_ORDER": "muse", "ACTOR_PERMISSION": "admin", "ACTOR": "boss",
     "MUSE_USAGE_OUTPUT_FILE": str(FIX / "muse-usage-exhausted.txt")})
        self.assertEqual(p.returncode, 3, p.stderr)
        self.assertEqual(d["reason"], "all-providers-usage-exhausted")
        # F-1: message names the configured hierarchy, not a hard-coded three.
        self.assertIn("all configured providers (muse)", p.stderr)
        self.assertNotIn("all three providers", p.stderr)

    def test_unknown_provider_is_a_configuration_error(self):
        p, d = run_select({"PROVIDER_ORDER": "muse,gemini"})
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIsNone(d)

    def test_empty_provider_order_is_a_configuration_error(self):
        # F-1: explicitly empty must fail (exit 2), not fall back to the default.
        p, d = run_select({"PROVIDER_ORDER": ""})
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIsNone(d)

    def test_empty_segment_is_a_configuration_error(self):
        # F-1: empty comma segments (doubled/leading/trailing commas) are rejected.
        for order in ("muse,,qwen", "muse,", ",muse", "muse, ,qwen"):
            p, d = run_select({"PROVIDER_ORDER": order})
            self.assertEqual(p.returncode, 2, (order, p.stderr))
            self.assertIsNone(d)

    def test_duplicate_provider_is_a_configuration_error(self):
        p, d = run_select({"PROVIDER_ORDER": "muse,muse"})
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIsNone(d)

    def test_forced_nondefault_order_gate_is_evaluated_and_logged(self):
        # F-2: forced + non-default order must hit the order-deviation
        # gate (before the forced fast path), not bypass it silently.
        p, d = run_select({"PROVIDER_ORDER": "qwen,muse", "FORCE_PROVIDER": "qwen",
                           "ACTOR_PERMISSION": "write", "ACTOR": "someone"})
        self.assertEqual(p.returncode, 2)
        self.assertIn("provider_order 'qwen,muse' deviates", p.stderr)
        self.assertIsNone(d)
        p, d = run_select({"PROVIDER_ORDER": "qwen,muse", "FORCE_PROVIDER": "qwen",
                           "ACTOR_PERMISSION": "admin", "ACTOR": "boss"})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("non-default provider_order 'qwen,muse' approved by repo admin", p.stdout)
        self.assertTrue(d["override"]["used"])

    def test_forced_provider_must_be_in_order(self):
        p, d = run_select({"PROVIDER_ORDER": "muse,qwen", "FORCE_PROVIDER": "openrouter",
                           "ACTOR_PERMISSION": "admin", "ACTOR": "boss"})
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIsNone(d)


class AdminGateTrustTests(unittest.TestCase):
    def test_caller_supplied_actor_permission_is_never_trusted(self):
        # F-2: ACTOR_PERMISSION=admin alone must not pass when gh says write,
        # for either force_provider or a non-default provider_order.
        p, d = run_select({"FORCE_PROVIDER": "qwen", "ACTOR_PERMISSION": "admin",
                           "FAKE_GH_PERMISSION": "write", "ACTOR": "boss"})
        self.assertEqual(p.returncode, 2)
        self.assertIsNone(d)
        p, d = run_select({"PROVIDER_ORDER": "qwen,muse", "ACTOR_PERMISSION": "admin",
                           "FAKE_GH_PERMISSION": "write", "ACTOR": "boss"})
        self.assertEqual(p.returncode, 2)
        self.assertIsNone(d)
        # And gh=admin passes even when the caller claims write.
        p, d = run_select({"FORCE_PROVIDER": "qwen", "ACTOR_PERMISSION": "write",
                           "FAKE_GH_PERMISSION": "admin", "ACTOR": "boss"})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(d["override"]["used"])
        # gh unavailable (non-zero exit) fails closed despite claimed admin.
        p, d = run_select({"FORCE_PROVIDER": "qwen", "ACTOR_PERMISSION": "admin",
                           "FAKE_GH_EXIT": "1", "ACTOR": "boss"})
        self.assertEqual(p.returncode, 2)
        self.assertIsNone(d)

    def test_composite_actor_wins_over_github_actor_env(self):
        # F-1: ACTOR (composite ${{ github.actor }}) wins over the mutable
        # GITHUB_ACTOR env var; job-level GITHUB_ACTOR=<admin> must not
        # pass a non-admin ACTOR, nor block an admin ACTOR (boss=admin).
        p, d = run_select({"FORCE_PROVIDER": "qwen", "ACTOR": "someone",
                           "GITHUB_ACTOR": "boss"})
        self.assertEqual(p.returncode, 2)
        self.assertIsNone(d)
        p, d = run_select({"FORCE_PROVIDER": "qwen", "ACTOR": "boss",
                           "GITHUB_ACTOR": "someone"})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(d["override"]["used"])
        # Direct script use: empty ACTOR falls back to GITHUB_ACTOR.
        p, d = run_select({"FORCE_PROVIDER": "qwen", "ACTOR": "",
                           "GITHUB_ACTOR": "boss"})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(d["override"]["used"])

    def test_admin_gate_detail_is_escaped_at_creation(self):
        # F-1: a forged actor ("boss\n::error::forged") is not a real
        # GitHub login: production check_admin rejects it before gh and
        # the fake gh 404s it, so the gate fails closed (exit 2, no
        # selection file) instead of encoding a bypass.
        p, d = run_select({"FORCE_PROVIDER": "qwen", "ACTOR": "boss\n::error::forged",
                           "FAKE_GH_PERMISSION": "admin"})
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIsNone(d)
        self.assertNotIn("\n::error::forged", p.stdout + p.stderr)
        errors = [ln for ln in (p.stdout + p.stderr).splitlines() if ln.startswith("::error::")]
        self.assertEqual(len(errors), 1, p.stdout + p.stderr)

    def test_dot_only_or_leading_dot_repository_segments_fail_closed(self):
        # F-3: '.'/'..' (or any leading-dot / '..'-bearing) owner or repo
        # segment must be rejected as invalid before the gh api path is
        # built, even when gh would otherwise answer admin for boss.
        # Exception: '.github' is a legitimate repo name (see below).
        for repo in ("../..", "a/..", "./repo", ".owner/repo", "owner/.",
                     "owner/..", "owner/.repo", "ow..ner/repo", "owner/re..po"):
            p, d = run_select({"FORCE_PROVIDER": "qwen", "ACTOR": "boss",
                               "FAKE_GH_PERMISSION": "admin", "REPOSITORY": repo})
            self.assertEqual(p.returncode, 2, (repo, p.stderr))
            self.assertIsNone(d)
            self.assertIn("invalid repository", p.stderr)

    def test_dot_github_repository_name_passes_admin_gate(self):
        # F-1: swcstudiospace/.github is a legitimate repository, so a
        # leading-dot repo name must not fail the admin gate closed.
        p, d = run_select({"FORCE_PROVIDER": "qwen", "ACTOR": "boss",
                           "FAKE_GH_PERMISSION": "admin",
                           "REPOSITORY": "swcstudiospace/.github"})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(d["override"]["used"])

    def test_selection_file_actor_is_stored_raw(self):
        # F-1: workflow-command escaping is for ::error:: lines only;
        # the JSON audit fields store the raw actor (no %25 corruption).
        p, d = run_select({"MUSE_USAGE_OUTPUT_FILE": str(FIX / "muse-ok.txt"),
                           "ACTOR": "bo%ss"})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(d["actor"], "bo%ss")

    def test_bot_actor_suffix_passes_admin_gate(self):
        # F-1: bot logins (dependabot[bot]/muse-code-review[bot]) are valid
        # actors; gh is still queried and decides admin vs not.
        for actor in ("dependabot[bot]", "muse-code-review[bot]"):
            p, d = run_select({"FORCE_PROVIDER": "qwen", "ACTOR": actor,
                               "FAKE_GH_PERMISSION": "admin"})
            self.assertEqual(p.returncode, 0, (actor, p.stderr))
            self.assertTrue(d["override"]["used"])
            self.assertEqual(d["actor"], actor)
            self.assertIn(actor, d["override"]["gate"])

    def test_gate_detail_is_raw_not_workflow_escaped(self):
        # F-2: check_admin returns the raw detail (%/newline intact) so the
        # JSON audit fields store it verbatim; escaping is emission-only.
        import select_provider
        orig_run = select_provider.subprocess.run

        class _R:
            returncode = 0
            stdout = "admin%\nforged\n"

        try:
            select_provider.subprocess.run = lambda *a, **k: _R()
            ok, detail = select_provider.check_admin(
                {"actor": "boss", "repository": "swcstudiospace/.github"})
        finally:
            select_provider.subprocess.run = orig_run
        self.assertFalse(ok)
        self.assertIn("%", detail)
        self.assertIn("\nforged", detail)
        self.assertNotIn("%25", detail)
        self.assertNotIn("%0A", detail)

    def test_ambient_provider_env_does_not_leak_into_run_select(self):
        # F-3: stray ambient provider-select vars must not leak into a case.
        keys = ("PROVIDER_ORDER", "FORCE_PROVIDER", "ACTOR", "MUSE_MODEL",
                "ACTOR_PERMISSION", "FAKE_GH_PERMISSION")
        saved = {k: os.environ.get(k) for k in keys}
        try:
            os.environ.update({"PROVIDER_ORDER": "qwen", "FORCE_PROVIDER": "qwen",
                               "ACTOR": "boss", "MUSE_MODEL": "evil%model",
                               "ACTOR_PERMISSION": "admin", "FAKE_GH_PERMISSION": "admin"})
            p, d = run_select({"MUSE_USAGE_OUTPUT_FILE": str(FIX / "muse-ok.txt")})
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(d["provider"], "muse")
        self.assertEqual(d["provider_order"], ["muse", "claude", "deepseek", "qwen", "openrouter"])
        self.assertEqual(d["model"], "muse-ember-1.1")
        self.assertFalse(d["override"]["used"])

    def test_github_output_values_are_raw_heredoc(self):
        # F-2: $GITHUB_OUTPUT uses heredoc format with raw values, so a
        # model containing %/newline round-trips literally instead of
        # arriving downstream as %25/%0A-escaped text.
        fd, out_path = tempfile.mkstemp(suffix=".out")
        os.close(fd)
        try:
            model = "evil\nline2%25x"
            p, d = run_select({"MUSE_USAGE_OUTPUT_FILE": str(FIX / "muse-ok.txt"),
                               "MUSE_MODEL": model, "GITHUB_OUTPUT": out_path})
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(d["model"], model)
            lines = Path(out_path).read_text().splitlines()
            outputs, i = {}, 0
            while i < len(lines):
                if "<<" in lines[i]:
                    key, delim = lines[i].split("<<", 1)
                    buf = []
                    i += 1
                    while i < len(lines) and lines[i] != delim:
                        buf.append(lines[i])
                        i += 1
                    outputs[key] = "\n".join(buf)
                i += 1
            self.assertEqual(outputs["model"], model)
            self.assertEqual(outputs["provider"], "muse")
        finally:
            Path(out_path).unlink(missing_ok=True)

    def test_forced_and_actor_newlines_cannot_forge_workflow_command(self):
        # F-3: raw forced/actor values must not break out of ::error:: lines.
        p, _d = run_select({"FORCE_PROVIDER": "qwen\n::error::forged", "ACTOR": "boss",
                           "GITHUB_ACTOR": "boss", "FAKE_GH_PERMISSION": "admin"})
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertNotIn("\n::error::forged", p.stderr)
        p, _d = run_select({"FORCE_PROVIDER": "qwen", "ACTOR": "eve\n::error::forged",
                           "GITHUB_ACTOR": "eve\n::error::forged", "FAKE_GH_PERMISSION": "write"})
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertNotIn("\n::error::forged", p.stderr)
        self.assertEqual(len([ln for ln in p.stderr.splitlines() if ln.startswith("::error::")]), 1, p.stderr)

    def test_model_and_selection_file_newlines_cannot_forge_summary_or_stdout(self):
        # F-1: model/selection_file values are flattened to one line in the job
        # summary Provider line and the 'selected ...' stdout line (no %-escaping there).
        fd, summary_path = tempfile.mkstemp(suffix=".md")
        os.close(fd)
        try:
            p, _d = run_select({"MUSE_USAGE_OUTPUT_FILE": str(FIX / "muse-ok.txt"),
                               "MUSE_MODEL": "evil\n::error::forged",
                               "GITHUB_STEP_SUMMARY": summary_path})
            self.assertEqual(p.returncode, 0, p.stderr)
            summary = Path(summary_path).read_text()
            self.assertNotIn("\n::error::forged", p.stdout)
            self.assertNotIn("\n::error::forged", summary)
            self.assertNotIn("%0A", p.stdout)
            self.assertNotIn("%0A", summary)
            self.assertIn("evil ::error::forged", p.stdout)
            self.assertIn("evil ::error::forged", summary)
        finally:
            Path(summary_path).unlink(missing_ok=True)
        sel = str(Path(tempfile.gettempdir()) / "ps-sel-\n::error::forged.json")
        try:
            p, _ = run_select({"MUSE_USAGE_OUTPUT_FILE": str(FIX / "muse-ok.txt"),
                               "SELECTION_FILE": sel})
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertNotIn("\n::error::forged", p.stdout)
            self.assertIn("ps-sel- ::error::forged.json", p.stdout)
        finally:
            Path(sel).unlink(missing_ok=True)

    def test_provider_order_newline_cannot_forge_workflow_command(self):
        # F-4: raw provider_order must not break out of the ::error:: line.
        p, d = run_select({"PROVIDER_ORDER": "muse\n::error::forged"})
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIsNone(d)
        self.assertNotIn("\n::error::forged", p.stderr)
        self.assertIn("%0A", p.stderr)
        error_lines = [ln for ln in p.stderr.splitlines() if ln.startswith("::error::")]
        self.assertEqual(len(error_lines), 1, p.stderr)

    def test_force_provider_error_lists_providers_plainly(self):
        # F-2: the allowed-provider list reads as a plain comma list, not a Python repr.
        p, _ = run_select({"FORCE_PROVIDER": "nope"})
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIn("force_provider must be one of muse, claude, deepseek, qwen, openrouter", p.stderr)
        self.assertNotIn("['", p.stderr)

    def test_actor_with_consecutive_hyphens_is_not_a_login(self):
        # F-3: GitHub logins have no consecutive hyphen; the admin gate refuses it before gh is asked.
        p, _ = run_select({"FORCE_PROVIDER": "qwen", "ACTOR": "a--b",
                           "GITHUB_ACTOR": "a--b", "FAKE_GH_PERMISSION": "admin"})
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIn("invalid actor login", p.stderr)


class SetupCoreGuardTests(unittest.TestCase):
    def test_checkout_guarded_against_empty_validated_outputs(self):
        # F-2: checkout with empty validate outputs would clean the
        # workspace root; a guard step must fail before checkout.
        candidates = [ACTION.parent / "setup-core" / "action.yml",
                      ACTION.parent.parent.parent / "actions" / "setup-core" / "action.yml"]
        path = next((p for p in candidates if p.exists()), None)
        self.assertIsNotNone(path, candidates)
        yml = path.read_text()
        guard, checkout = yml.index("- name: Guard validated outputs"), yml.index("- name: Check out Core")
        self.assertLess(guard, checkout)
        block = yml[guard:checkout]
        self.assertIn('-n "$CORE_REPO"', block)
        self.assertIn('-n "$CORE_REF"', block)
        self.assertIn('"$CORE_PATH" == ".org-core"', block)

    def test_run_steps_pin_workspace_working_directory(self):
        # F-3: Validate/Guard/Prove use workspace-relative paths, so a
        # caller defaults.run.working-directory must not redirect them.
        candidates = [ACTION.parent / "setup-core" / "action.yml",
                      ACTION.parent.parent.parent / "actions" / "setup-core" / "action.yml"]
        path = next((p for p in candidates if p.exists()), None)
        self.assertIsNotNone(path, candidates)
        yml = path.read_text()
        for name in ("Validate inputs", "Guard validated outputs", "Prove Core entry points run"):
            start = yml.index(f"- name: {name}")
            rest = yml[start + 1:]
            nxt = rest.find("\n    - name: ")
            block = rest if nxt == -1 else rest[:nxt]
            self.assertIn("working-directory: ${{ github.workspace }}", block, name)


def _declared_defaults(text):
    # F-15: line-based parse -- each input's own default line within its
    # block, never a non-greedy cross-block regex that can capture a
    # neighbouring input's default when one has none.
    declared = text.split("\ninputs:\n", 1)[1].split("\noutputs:\n", 1)[0]
    defaults, current = {}, None
    for line in declared.splitlines():
        m = re.match(r"^  (\w+):\s*$", line)
        if m:
            current = m.group(1)
            continue
        m = re.match(r'^    default:\s*"([^"]*)"\s*$', line)
        if m and current is not None:
            defaults[current] = m.group(1)
            current = None
    return defaults


def composite_env(**inputs):
    """The env the composite hands the script, with GitHub's input defaulting applied."""
    text = (ACTION / "action.yml").read_text()
    defaults = _declared_defaults(text)
    # F-15: any indent / inner spacing, not exactly 8 spaces.
    wired = re.findall(r"(?m)^\s+([A-Z_]+):\s*\$\{\{\s*inputs\.(\w+)\s*\}\}\s*$", text)
    # run_select points SELECTION_FILE into its own temp dir; keep it.
    return {name: inputs.get(source, defaults[source]) for name, source in wired if source != "selection_file"}


class CompositeProbeExitCodeTests(unittest.TestCase):
    TRAP = str(FIX / "spawn-quota-wording-trap.txt")

    def assert_outage(self, provider, **inputs):
        p, d = run_select(composite_env(backoff_seconds="0", **inputs))
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertEqual(d["reason"], "failed-provider-outage")
        self.assertEqual(d["evidence"][-1]["provider"], provider)

    def test_captured_invocation_without_exit_code_never_advances_on_spawn_text(self):
        self.assert_outage("claude", muse_usage_output_file=str(FIX / "muse-usage-exhausted.txt"),
                           claude_probe_output_file=self.TRAP)

    def test_caller_exit_code_input_is_pinned_and_cannot_forge_success(self):
        # F-1: the composite pins *_PROBE_EXIT_CODE to "", so a forged 0
        # cannot turn spawn/quota trap text into a successful response.
        self.assert_outage("claude", muse_usage_output_file=str(FIX / "muse-usage-exhausted.txt"),
                           claude_probe_output_file=self.TRAP, claude_probe_exit_code="0")

    def test_non_numeric_exit_code_fails_closed_instead_of_crashing(self):
        # F-2: direct script use with garbage exit codes classifies as a
        # failed call (provider-outage on trap text), never a ValueError.
        for raw in ("abc", "1.0", " 1 "):
            with self.subTest(raw=raw):
                p, d = run_select({"MUSE_USAGE_OUTPUT_FILE": str(FIX / "muse-usage-exhausted.txt"),
                                   "CLAUDE_PROBE_OUTPUT_FILE": self.TRAP,
                                   "CLAUDE_PROBE_EXIT_CODE": raw})
                self.assertEqual(p.returncode, 2, p.stderr)
                self.assertEqual(d["reason"], "failed-provider-outage")

    def test_missing_capture_file_is_not_a_success(self):
        self.assert_outage("muse", muse_usage_output_file=str(FIX / "does-not-exist.txt"))

    def test_directory_as_capture_file_is_a_failed_call_not_a_crash(self):
        # F-8: read_text on a directory raises OSError; that must classify
        # as not-captured (provider-outage), never crash the selector.
        self.assert_outage("muse", muse_usage_output_file=str(FIX))

    def test_qwen_capture_succeeds_with_2xx_http_status_through_composite(self):
        # F-51: _file_exit requires a 2xx status to prove a qwen capture
        # succeeded, so the composite must wire qwen_http_status (it was
        # pinned to "" with no input, making those proofs unreachable).
        fd, benign = tempfile.mkstemp(suffix=".txt")
        try:
            os.write(fd, b"review complete\n")
            os.close(fd)
            p, d = run_select(composite_env(
                backoff_seconds="0",
                muse_usage_output_file=str(FIX / "muse-usage-exhausted.txt"),
                claude_probe_output_file=str(FIX / "claude-usage-exhausted.txt"),
                deepseek_probe_output_file=str(FIX / "deepseek-usage-exhausted.txt"),
                qwen_probe_output_file=benign, qwen_http_status="200"))
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(d["provider"], "qwen")
            self.assertEqual(d["evidence"][-1]["classification"], "ok")
        finally:
            Path(benign).unlink(missing_ok=True)

    def test_qwen_http_status_sole_signal_classifies_through_composite(self):
        # F-51: without a capture file, a sole qwen_http_status must
        # classify (402 advances to openrouter; 200 selects qwen), not
        # fall through to the no-preflight tentative selection.
        base = dict(backoff_seconds="0",
                    muse_usage_output_file=str(FIX / "muse-usage-exhausted.txt"),
                    claude_probe_output_file=str(FIX / "claude-usage-exhausted.txt"),
                    deepseek_probe_output_file=str(FIX / "deepseek-usage-exhausted.txt"))
        p, d = run_select(composite_env(**base, qwen_http_status="402"))
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(d["provider"], "openrouter")
        p, d = run_select(composite_env(**base, qwen_http_status="200"))
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(d["provider"], "qwen")

    def test_malformed_http_status_sole_signal_fails_closed(self):
        # F-14/F-20: a non-numeric status as the only signal is a
        # malformed failed call for every provider, not a tentative-ok
        # (claude "no probe supplied", qwen no-preflight-by-design).
        p, d = run_select({"MUSE_USAGE_OUTPUT_FILE": str(FIX / "muse-usage-exhausted.txt"),
                           "CLAUDE_HTTP_STATUS": "abc"})
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertEqual(d["reason"], "failed-malformed-output")
        p, d = run_select({"MUSE_USAGE_OUTPUT_FILE": str(FIX / "muse-usage-exhausted.txt"),
                           "CLAUDE_PROBE_OUTPUT_FILE": str(FIX / "claude-usage-exhausted.txt"),
                           "DEEPSEEK_PROBE_OUTPUT_FILE": str(FIX / "deepseek-usage-exhausted.txt"),
                           "QWEN_HTTP_STATUS": "abc"})
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertEqual(d["reason"], "failed-malformed-output")
        p, d = run_select({"MUSE_HTTP_STATUS": "abc"})
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertEqual(d["reason"], "failed-malformed-output")

    def test_malformed_http_status_beside_probe_file_fails_closed(self):
        # F-29/F-41: a non-numeric status beside an ok probe file vetoes
        # success (malformed-output, built directly -- not via pattern
        # matching), but a genuine failure classification from the capture
        # (claude usage-exhausted) is preserved, not discarded in favour
        # of malformed-output.
        p, d = run_select({"MUSE_USAGE_OUTPUT_FILE": str(FIX / "muse-ok.txt"),
                           "MUSE_HTTP_STATUS": "abc"})
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertEqual(d["reason"], "failed-malformed-output")
        p, d = run_select({"MUSE_USAGE_OUTPUT_FILE": str(FIX / "muse-usage-exhausted.txt"),
                           "CLAUDE_PROBE_OUTPUT_FILE": str(FIX / "claude-usage-exhausted.txt"),
                           "CLAUDE_HTTP_STATUS": "abc", "DEEPSEEK_PROBE_OUTPUT_FILE": str(FIX / "deepseek-usage-exhausted.txt")})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(d["provider"], "qwen")
        self.assertTrue(any(e["provider"] == "claude" and e["classification"] == "usage-exhausted"
                            for e in d["evidence"]))

    def test_classify_cli_missing_output_file_classifies_not_crashes(self):
        p = subprocess.run([sys.executable, str(ACTION / "classify.py"), "--provider", "claude",
                            "--exit-code", "1", "--output-file", str(FIX / "does-not-exist.txt")],
                           capture_output=True, text=True, check=False)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)["classification"], "provider-outage")
        self.assertNotIn("Traceback", p.stderr)

    def test_classify_cli_missing_output_file_without_exit_code_is_outage(self):
        # F-30: no --exit-code (default 0) and an explicit 0 must not read
        # a missing capture as ok; both force a failed call (provider-outage).
        for extra in ([], ["--exit-code", "0"]):
            with self.subTest(extra=extra):
                p = subprocess.run([sys.executable, str(ACTION / "classify.py"), "--provider", "claude",
                                    *extra, "--output-file", str(FIX / "does-not-exist.txt")],
                                   capture_output=True, text=True, check=False)
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertEqual(json.loads(p.stdout)["classification"], "provider-outage")
                self.assertNotIn("Traceback", p.stderr)

    def test_classify_cli_accepts_every_provider(self):
        for provider in ("muse", "claude", "deepseek", "qwen", "openrouter"):
            with self.subTest(provider=provider):
                p = subprocess.run([sys.executable, str(ACTION / "classify.py"), "--provider", provider,
                                    "--exit-code", "1", "--http-status", "429"],
                                   capture_output=True, text=True, check=False)
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertEqual(json.loads(p.stdout)["classification"], "usage-exhausted")


class CompositeWiringTests(unittest.TestCase):
    """F-5: pin the composite boundary, where GH applies input defaults."""

    @classmethod
    def setUpClass(cls):
        cls.yml = (ACTION / "action.yml").read_text()

    def _input_default(self, name):
        defaults = _declared_defaults(self.yml)
        self.assertIn(name, defaults)
        return defaults[name]

    def _order_env_expr(self):
        m = re.search(r"(?m)^\s+PROVIDER_ORDER:\s*(\$\{\{.*\}\})\s*$", self.yml)
        self.assertIsNotNone(m)
        return m.group(1)

    def test_omitted_provider_order_uses_composite_default(self):
        # Caller omits the input -> GH applies the action default, so the
        # env arrives as the default string (never unset) in the composite.
        default = self._input_default("provider_order")
        self.assertEqual(default, "muse,claude,deepseek,qwen,openrouter")
        p, d = run_select({"PROVIDER_ORDER": default,
                           "MUSE_USAGE_OUTPUT_FILE": str(FIX / "muse-ok.txt")})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual((d["provider"], d["reason"]), ("muse", "available"))

    def test_explicit_empty_through_composite_fails_closed(self):
        self.assertEqual(self._order_env_expr(), "${{ inputs.provider_order }}")
        p, d = run_select({"PROVIDER_ORDER": ""})
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIsNone(d)
        p, d = run_select({"PROVIDER_ORDER": None,
                           "MUSE_USAGE_OUTPUT_FILE": str(FIX / "muse-ok.txt")})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(d["provider"], "muse")

    def test_composite_wires_actor_permission_as_deprecated_only(self):
        # F-3: actor_permission exists only as a deprecated, ignored
        # input wired to ACTOR_PERMISSION (script warns, never trusts).
        self.assertIn("actor_permission:", self.yml)
        m = re.search(r"(?m)^\s+ACTOR_PERMISSION:\s*(\$\{\{.*\}\})\s*$", self.yml)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), "${{ inputs.actor_permission }}")

    def test_composite_declares_provider_order_output(self):
        # F-1: select_provider writes provider_order to $GITHUB_OUTPUT, so
        # the composite must map it or callers silently read empty.
        pattern = (
    r"(?ms)^outputs:.*?^\s+provider_order:.*?^\s+value:\s*"
    r"(\$\{\{ steps\.select\.outputs\.provider_order \}\})\s*$")
        m = re.search(pattern, self.yml)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), "${{ steps.select.outputs.provider_order }}")

    def test_composite_pins_probe_exit_codes_to_empty(self):
        # F-1: no *_probe_exit_code input is wired into the step env.
        for var, source in (("MUSE_PROBE_EXIT_CODE", "muse_probe_exit_code"),
                            ("CLAUDE_PROBE_EXIT_CODE", "claude_probe_exit_code"),
                            ("DEEPSEEK_PROBE_EXIT_CODE", "deepseek_probe_exit_code"),
                            ("QWEN_PROBE_EXIT_CODE", "qwen_probe_exit_code"),
                            ("OPENROUTER_PROBE_EXIT_CODE", "openrouter_probe_exit_code")):
            self.assertIn(f'{var}: ""', self.yml)
            self.assertNotIn(f"${{{{ inputs.{source} }}}}", self.yml)

    def test_composite_wires_qwen_http_status_unpinned(self):
        # F-51: like claude/deepseek/openrouter, qwen_http_status is a
        # declared input wired into the step env -- never pinned to "".
        self.assertEqual(self._input_default("qwen_http_status"), "")
        m = re.search(r"(?m)^\s+QWEN_HTTP_STATUS:\s*(\$\{\{.*\}\})\s*$", self.yml)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), "${{ inputs.qwen_http_status }}")
        self.assertNotIn('QWEN_HTTP_STATUS: ""', self.yml)

    def test_composite_wires_actor_to_github_actor_only(self):
        m = re.search(r"(?m)^\s+ACTOR:\s*(\$\{\{.*\}\})\s*$", self.yml)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), "${{ github.actor }}")
        # inputs.actor is wired only to DEPRECATED_ACTOR (warned/ignored).
        self.assertEqual(self.yml.count("${{ inputs.actor }}"), 1)
        self.assertIn("DEPRECATED_ACTOR: ${{ inputs.actor }}", self.yml)


if __name__ == "__main__":
    unittest.main(verbosity=2)
