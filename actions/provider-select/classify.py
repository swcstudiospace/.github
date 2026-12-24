#!/usr/bin/env python3
"""Failure classifier for the provider-select composite action.

Classifies one provider probe / invocation result into exactly one of:

  ok                    the provider can serve
  usage-exhausted       ONLY class that advances the hierarchy
  auth-invalid          retry once with backoff, then fail loudly
  subscription-inactive retry once with backoff, then fail loudly
  provider-outage       retry once with backoff, then fail loudly
  malformed-output      retry once with backoff, then fail loudly

Spawn failures (E2BIG, ENOENT, EACCES, exit 126/127 launch failures)
classify as provider-outage -- a local launch failure is not a provider
response and must never be read as usage-exhaustion, even if its text
contains quota wording. Ordering: an explicit HTTP status is checked
first (F-8/F-12) because it proves a provider responded; spawn failures
never carry one. The spawn family is checked before all text patterns.

Conservative rule (programme requirement): an unknown / unmatched failure
is NEVER usage-exhausted. Unmatched output that looks like text the
provider emitted classifies as malformed-output; an empty result with a
non-zero exit classifies as provider-outage.

No secret handling: evidence excerpts are truncated to 200 chars and this
script only ever reads text the caller passes in (probe output files).

The text patterns and HTTP map are provider-agnostic: every provider in
PROVIDERS (muse, claude, deepseek, qwen, openrouter) classifies through
the same rules, so a new provider's patterns cannot silently fall through.
"""
import argparse
import json
import re
import sys

PROVIDERS = ("muse", "claude", "deepseek", "qwen", "openrouter")

CLASSES = ["usage-exhausted", "auth-invalid", "subscription-inactive",
           "provider-outage", "malformed-output"]

# Ordered: first match wins. Subscription is checked before auth because
# e.g. "subscription expired" also contains expiry wording.
PATTERNS = [
    ("subscription-inactive", [
        r"subscription (is )?(inactive|expired|cancelled|canceled|suspended)",
        r"no active subscription", r"subscription required",
        r"plan (is )?(inactive|expired|cancelled|canceled)",
    ]),
    ("usage-exhausted", [
        r"usage (limit|quota)[^\n]{0,40}(reached|exceeded|exhausted)",
        r"(weekly|daily|monthly) (usage )?limit (reached|exceeded|exhausted)",
        r"usage exhausted", r"out of usage", r"insufficient (usage|credits|quota|balance)",
        r"quota (exceeded|exhausted)", r"credits (exhausted|depleted)",
        r"payment required", r"rate limit (reached|exceeded|exhausted)",
    ]),
    ("auth-invalid", [
        r"unauthori[sz]ed", r"\b401\b", r"invalid (credentials|api[- ]?key|token)",
        r"authentication (failed|error|required)", r"not logged in",
        r"token (expired|invalid|revoked)", r"credentials (invalid|expired|not found)",
        r"please (log in|login|sign in)",
    ]),
    ("provider-outage", [
        r"\b50[234]\b", r"service unavailable", r"bad gateway",
        r"gateway timeout", r"connection (refused|reset|error|timed out)",
        r"\btimed out\b", r"\btimeout\b", r"network (error|unreachable)",
        r"temporarily unavailable", r"overloaded", r"internal server error",
        r"\bdns\b[^\n]{0,30}(fail|error)",
    ]),
    ("malformed-output", [
        r"invalid json", r"malformed", r"parse (error|failed)",
        r"unexpected (output|response|token|end)", r"not valid json",
        r"could not parse", r"unparseable",
    ]),
]

# Spawn-failure family (E2BIG incident, 2026-12-11): a LOCAL process-launch
# failure is never a provider response. These are checked FIRST, before the
# HTTP map and before every text pattern, so a spawn error whose text happens
# to contain quota/auth wording can never masquerade as usage-exhaustion (or
# any provider class) and wrongly advance the hierarchy. Every member lands
# in provider-outage (a leg failure: retry once, then fail loudly).
SPAWN_PATTERNS = [
    ("e2big", [r"e2big", r"argument list too long"]),
    ("enoent", [r"enoent", r"no such file or directory", r"command not found"]),
    ("eacces", [r"eacces", r"permission denied", r"operation not permitted"]),
    ("spawn", [r"posix_spawn", r"spawn .*failed", r"failed to spawn",
               r"could not spawn", r"cannot spawn"]),
]


def spawn_failure(low, exit_code):
    """Return the spawn-failure kind for local launch failures, else None."""
    # A successful launch (exit 0) is a provider response, never a spawn
    # failure - its text may legitimately quote phrases like "permission
    # denied" (review finding F-2 on PR #42). Every real spawn-failure
    # path arrives non-zero: subprocess returncode, the exception path's
    # exit 1, or the shell's 126/127.
    if exit_code == 0:
        return None
    for kind, pats in SPAWN_PATTERNS:
        for pat in pats:
            if re.search(pat, low):
                return kind
    # Shell-level launch failures: 126 = found but not executable,
    # 127 = not found / spawn throw surfaced by the runner (Bun.spawnSync
    # E2BIG/ENOENT land here with the OS error text, handled above; a bare
    # 126/127 with spawn-shaped text is the same family).
    if exit_code in (126, 127) and ("spawn" in low or "exec" in low):
        return f"exit-{exit_code}"
    return None


# HTTP status overrides / supplements text patterns, per provider.
# OpenRouter (via Omp): 402 and 429 are its documented exhaustion signals.
HTTP_MAP = {402: "usage-exhausted", 429: "usage-exhausted",
            401: "auth-invalid", 403: "auth-invalid",
            500: "provider-outage", 502: "provider-outage",
            503: "provider-outage", 504: "provider-outage"}


def classify(provider, text, exit_code=0, http_status=None):
    low = (text or "").lower()
    # HTTP status wins over spawn patterns (F-8/F-12, PR #42): an explicit
    # HTTP status is proof a provider actually responded, and a genuine
    # provider response may legitimately contain spawn-shaped phrases
    # ("permission denied", "no such file or directory"). A local spawn
    # failure never carries an HTTP status, so checking the HTTP map first
    # cannot weaken the E2BIG guard below.
    # http_status is a TRANSPORT-supplied value in this codebase (the
    # composite action's *_http_status inputs, set by the caller workflow
    # from the HTTP response), never parsed out of provider text. Coerce
    # defensively (F-11): a non-numeric status is ignored, not raised on.
    status = None
    if http_status is not None:
        try:
            status = int(http_status)
        except (TypeError, ValueError):
            status = None
    if status is not None and status in HTTP_MAP:
        cls = HTTP_MAP[status]
        return result(provider, cls, f"http-{status}", text)
    kind = spawn_failure(low, exit_code)
    if kind is not None:
        return result(provider, "provider-outage", f"spawn-failure:{kind}", text)
    if exit_code == 0 and not low.strip():
        return result(provider, "ok", "exit-0-empty", text)
    for cls, pats in PATTERNS:
        for pat in pats:
            if re.search(pat, low):
                return result(provider, cls, pat, text)
    if exit_code == 0:
        # A successful probe with unmatched, non-empty output: for a usage
        # preflight that is a pass (the provider answered); invocation
        # callers pass exit_code != 0 for failures, so this stays ok.
        return result(provider, "ok", "exit-0", text)
    # Conservative fallback: never usage-exhausted.
    if low.strip():
        return result(provider, "malformed-output", "unknown-unmatched-output", text)
    return result(provider, "provider-outage", "unknown-empty-output", text)


def result(provider, cls, matched, text):
    action = {"usage-exhausted": "advance", "ok": "select"}.get(cls, "retry-once-then-fail")
    return {"provider": provider, "classification": cls, "action": action,
            "matched_pattern": matched,
            "evidence_excerpt": (text or "").strip()[:200]}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--provider", required=True, choices=PROVIDERS)
    ap.add_argument("--exit-code", type=int, default=0)
    ap.add_argument("--http-status", type=int, default=None)
    ap.add_argument("--output-file", default=None)
    ap.add_argument("--output-text", default="")
    a = ap.parse_args()
    text = a.output_text
    exit_code = a.exit_code
    if a.output_file:
        # F-8: a missing/unreadable/directory capture is a failed call,
        # classified (spawn-shaped OSError text -> provider-outage),
        # never a traceback crash.
        try:
            with open(a.output_file, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as exc:
            text = f"probe failed: {exc}"
            # F-30: nothing was captured, so a caller-supplied/default 0
            # must never read as success (cf. select_provider._file_exit
            # forcing 1 when not captured) -- force a failed call.
            exit_code = exit_code or 1
    print(json.dumps(classify(a.provider, text, exit_code, a.http_status), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
