#!/usr/bin/env python3
"""Provider selection for the provider-select composite action.

Hierarchy (strict, never parallel): muse -> claude -> deepseek -> qwen -> openrouter by default;
the provider_order input reorders or trims it.
Only a `usage-exhausted` classification advances the hierarchy. Every
other failure class is retried once (after `backoff_seconds`) and then
fails loudly (exit 2) -- it never silently downgrades to a weaker
provider. If all configured providers are usage-exhausted, selection fails
closed (exit 3): no provider is selected and no review may run.

Probes
  muse       `muse usage` preflight output (command run here, or an
             injected output file via muse_usage_output_file).
  claude     API-key provider (ANTHROPIC_API_KEY): no reliable preflight
             exists. Unless a probe output file or HTTP status is injected,
             claude is selected tentatively and its first real invocation
             must be classified by the caller with classify.py.
  deepseek   API-key provider (DEEPSEEK_API_KEY): same as claude; HTTP
             402/429 and quota wording classify as usage-exhausted.
  qwen       NO reliable preflight signal exists (short-lived token, a
             probe could race host rotation -- see qwen-auth). Unless a
             probe output file or HTTP status is injected, qwen is
             selected tentatively
             when muse is exhausted and its first real invocation must be
             classified by the caller with classify.py (plan n6 default).
  openrouter Optional injected probe output / HTTP status. HTTP 402/429
             and quota wording classify as usage-exhausted.

Writes the job-scoped selection file BEFORE any review step runs and,
when GITHUB_OUTPUT / GITHUB_STEP_SUMMARY are set, the step outputs and a
job-summary block. A forced override (force_provider) requires the
caller's actor to be a repo admin (checked here via
`gh api repos/<repo>/collaborators/<actor>/permission`; a caller-supplied
actor_permission value is never trusted) and is recorded in the log, the
summary and the selection file.
"""
import json
import os
import re
import shlex
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from classify import PROVIDERS, classify, result as classify_result

DEFAULT_ORDER = ",".join(PROVIDERS)
DEFAULT_MODELS = {"muse": "muse-ember-1.1", "claude": "claude-haiku-5-5",
                  "deepseek": "deepseek-v4-flash-vision-exp", "qwen": "qwen4-max",
                  "openrouter": "meta/muse-ember-1.1:free"}
RETRYABLE = {"auth-invalid", "subscription-inactive", "provider-outage", "malformed-output"}


def single_line(value):
    """Flatten CR and LF to spaces for the job summary and plain stdout (not workflow-command escaping)."""
    return re.sub(r"[\r\n]+", " ", str(value))


def escape_workflow_value(value):
    """Escape a value for safe interpolation into a ::error::/::notice:: line."""
    return str(value).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def resolve_order(raw):
    """Parse provider_order: an ordered, non-empty, duplicate-free subset of the known providers.

    Unset (None) means the default order. An explicitly set empty or
    malformed value -- empty string, empty comma segments (leading,
    trailing or doubled commas), duplicates, unknown names -- is a
    configuration error (ValueError -> exit 2), never silently
    normalized to the default. Segments are trimmed and lowercased
    before comparison, so 'MUSE, QWEN' resolves to muse,qwen; a value
    that normalizes to the default order is the default order for the
    admin gate (the resulting order is identical either way).
    """
    if raw is None:
        raw = DEFAULT_ORDER
    segments = raw.split(",")
    if any(not p.strip() for p in segments):
        raise ValueError(
            f"provider_order must be a non-empty, duplicate-free list from {sorted(DEFAULT_MODELS)} "
            f"with no empty segments, got '{escape_workflow_value(raw)}'")
    names = [p.strip().lower() for p in segments]
    if len(set(names)) != len(names) or set(names) - set(DEFAULT_MODELS):
        raise ValueError(
            f"provider_order must be a non-empty, duplicate-free list from {sorted(DEFAULT_MODELS)}, "
            f"got '{escape_workflow_value(raw)}'")
    return names


def env(name, default=""):
    return os.environ.get(name, default)


def probe(provider, cfg):
    """Return a classify() result for one probe attempt."""
    file_key = {"muse": "muse_usage_output_file", "claude": "claude_probe_output_file",
                "deepseek": "deepseek_probe_output_file", "qwen": "qwen_probe_output_file",
                "openrouter": "openrouter_probe_output_file"}[provider]
    http_key = {"muse": "muse_http_status", "claude": "claude_http_status",
                "deepseek": "deepseek_http_status", "qwen": "qwen_http_status",
                "openrouter": "openrouter_http_status"}[provider]
    raw_http = cfg.get(http_key)
    http_invalid = False
    try:
        http = int(str(raw_http).strip()) if raw_http not in ("", None) else None
    except (TypeError, ValueError):
        http = None  # same non-numeric guard classify() applies (F-11)
        http_invalid = raw_http not in ("", None)
    path = cfg.get(file_key)
    if path:
        # F-8: a capture that vanished, is a directory, or is unreadable
        # is a failed call, never a crash -- classify it as not captured.
        try:
            text = Path(path).read_text(encoding="utf-8", errors="replace")
            captured = True
        except OSError:
            text, captured = "", False
        exit_code = _file_exit(cfg, provider, http) if captured else 1  # nothing captured is never a success
        genuine = classify(provider, text, exit_code=exit_code, http_status=http)
        if http_invalid and genuine["classification"] == "ok":
            # F-41: a malformed status vetoes success but must not discard
            # a genuine failure signal (usage-exhausted, auth-invalid, ...)
            # from the capture; construct malformed-output directly rather
            # than relying on synthesized text matching a pattern.
            return classify_result(provider, "malformed-output", "malformed-http-status",
                                   f"malformed http status: {raw_http!r}")
        return genuine
    if http_invalid:
        # F-14/F-20/F-41: as the sole signal a malformed status fails
        # closed (malformed-output) for every provider -- not "no probe
        # supplied" or qwen's no-preflight tentative selection -- built
        # directly, not via pattern-matching synthesized text.
        return classify_result(provider, "malformed-output", "malformed-http-status",
                               f"malformed http status: {raw_http!r}")
    if provider == "muse":
        exe = cfg.get("muse_usage_command", "muse usage")
        try:
            p = subprocess.run(shlex.split(exe), capture_output=True, text=True, timeout=60, check=False)
            return classify(provider, (p.stdout or "") + (p.stderr or ""), p.returncode, http)
        except Exception as exc:  # missing CLI etc. -> outage, never exhaustion
            return classify(provider, f"probe failed: {exc}", 1, http)
    if http is not None:
        # A supplied HTTP status is a real signal for every provider,
        # qwen included: F-51 wired qwen_http_status through the
        # composite, so a sole qwen status classifies here (402/429
        # advance, 401 fails) instead of being ignored by the
        # no-preflight tentative selection below.
        return classify(provider, "", http_status=http)
    if provider == "qwen":
        return {"provider": "qwen", "classification": "ok", "action": "select",
                "matched_pattern": "no-preflight-by-design",
                "evidence_excerpt": ("qwen has no reliable preflight; classification deferred to first real "
                                    "invocation (see README)")}
    # claude/deepseek/openrouter: API-key providers with no preflight signal
    # -- selected tentatively; the first real invocation is classified.
    return {"provider": provider, "classification": "ok", "action": "select",
            "matched_pattern": "no-probe-supplied", "evidence_excerpt": ""}


def _file_exit(cfg, provider, http):
    """Exit code of the call behind an injected probe file.

    Trust boundary: the composite action pins every *_PROBE_EXIT_CODE env
    var to "" (step env beats job env / $GITHUB_ENV), so a caller-supplied
    exit code can never forge success through the composite. Only direct
    script use may supply one, and there a non-numeric value ('abc',
    '1.0', ...) fails closed to the default below instead of raising.
    Without an explicit code, a captured invocation counts as failed, so a
    local launch failure is never read as a provider response; success is
    proven only by a 2xx HTTP status, and the `muse usage` preflight keeps
    0 (its normal output matches no pattern).
    """
    raw = cfg.get(f"{provider}_probe_exit_code", "")
    if raw not in ("", None):
        try:
            return int(str(raw).strip())
        except (TypeError, ValueError):
            pass  # fall through to the fail-closed default
    return 0 if provider == "muse" or (http is not None and 200 <= http < 300) else 1


def check_admin(cfg):
    # F-2: never trust a caller-supplied permission value (actor_permission /
    # ACTOR_PERMISSION env): any step that can set it could claim admin.
    # The gate is always the gh api collaborator-permission check.
    actor, repo = cfg.get("actor", ""), cfg.get("repository", "")
    if not actor or not repo:
        return False, "no actor/repository available for the admin check"
    # A real GitHub login / owner-name pair only: anything else (e.g. an
    # actor carrying a newline + forged workflow command, settable only
    # by direct script use) can never be a collaborator, so fail closed
    # here instead of building a collaborator URL gh would 404 anyway.
    # Bot actors carry a literal "[bot]" suffix (e.g. dependabot[bot],
    # muse-code-review[bot]) and are valid collaborator logins, so allow
    # that suffix; gh is still queried for them and 404s cleanly if absent.
    # GitHub login rules: alphanumerics with single hyphens, at most 39 characters.
    # Detail strings here are RAW: callers escape only at ::error::/
    # ::notice:: emission, so the JSON audit record is never corrupted.
    if not re.fullmatch(
        r"(?=[A-Za-z0-9-]{1,39}(?:\[bot\])?\Z)[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*(?:\[bot\])?", actor
    ) or ".." in actor:
        return False, f"invalid actor login for the admin check: {actor}"
    if not re.fullmatch(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+", repo):
        return False, f"invalid repository for the admin check: {repo}"
    owner, repo_name = repo.split("/", 1)
    # '.github' is a legitimate GitHub repository name (e.g.
    # swcstudiospace/.github, this repo) and must pass; other
    # leading-dot names and '.'/'..' segments still fail closed.
    if (
    owner.startswith(".")
    or (repo_name.startswith(".") and repo_name.lower() != ".github")
    or ".." in owner or ".." in repo_name
):
        return False, f"invalid repository for the admin check: {repo}"
    try:
        p = subprocess.run(["gh", "api", f"repos/{repo}/collaborators/{actor}/permission",
                            "--jq", ".permission"], capture_output=True, text=True, timeout=30, check=False)
        perm = (p.stdout or "").strip()
        if p.returncode != 0:
            return False, f"gh api collaborator permission for {actor} on {repo} unavailable (exit {p.returncode})"
        return perm == "admin", f"gh api collaborator permission for {actor} on {repo} = {perm or 'unavailable'}"
    except Exception as exc:
        return False, f"admin check failed: {exc}"


def main():
    cfg = {k: env(k.upper()) for k in [
        "force_provider", "actor", "repository", "backoff_seconds",
        "selection_file", "muse_model", "claude_model", "deepseek_model", "qwen_model",
        "openrouter_model", "muse_usage_output_file", "claude_probe_output_file",
        "deepseek_probe_output_file", "qwen_probe_output_file", "openrouter_probe_output_file",
        "muse_http_status", "claude_http_status", "deepseek_http_status", "qwen_http_status",
        "openrouter_http_status", "muse_probe_exit_code", "claude_probe_exit_code",
        "deepseek_probe_exit_code", "qwen_probe_exit_code", "openrouter_probe_exit_code",
        "muse_usage_command", "payload_size_bytes", "payload_channel"]}
    # E2BIG observability: when the caller knows the review payload's size
    # and delivery channel (file/stdin/argv), every attempt's evidence and
    # the selection file record them, so a size incident is visible in the
    # artifact instead of requiring log archaeology.
    payload = {}
    if cfg.get("payload_size_bytes") not in ("", None):
        try:
            payload["size_bytes"] = int(cfg["payload_size_bytes"])
        except ValueError:
            # F-9 (PR #42) + F-12 (PR #48): a non-numeric size is not
            # evidence, but dropping it silently hides a misconfiguration.
            # Record the malformed-input signal in the selection payload
            # only; per-attempt entries simply omit the size field.
            payload["size_bytes_invalid"] = cfg["payload_size_bytes"]
    if cfg.get("payload_channel"):
        payload["channel"] = cfg["payload_channel"]

    def enrich(entry):
        # F-9 (PR #42): record only the payload fields actually supplied;
        # a missing field must not be written as an explicit null.
        if payload:
            out = dict(entry)
            if "size_bytes" in payload:
                out["payload_size_bytes"] = payload["size_bytes"]
            if "channel" in payload:
                out["payload_channel"] = payload["channel"]
            return out
        return entry
    # Composite-wired ACTOR (${{ github.actor }}) wins: GITHUB_ACTOR is a
    # mutable env var a workflow/job env or earlier step can set, so it
    # must never override the wired value. It is only a fallback for
    # direct script use where ACTOR is unset/empty.
    cfg["actor"] = cfg["actor"] or env("GITHUB_ACTOR")
    cfg["repository"] = cfg["repository"] or env("GITHUB_REPOSITORY")
    # Deprecated caller inputs (actor / actor_permission): accepted at
    # the composite boundary for compatibility but never trusted --
    # warn loudly instead of silently ignoring them (migration: drop
    # the inputs; the gate always checks github.actor via gh).
    if env("ACTOR_PERMISSION"):
        print("::warning::provider-select: actor_permission input is deprecated and ignored; "
              "the repo-admin gate always checks github.actor via gh api. Remove the input.", file=sys.stderr)
    if env("DEPRECATED_ACTOR"):
        print("::warning::provider-select: actor input is deprecated and ignored; "
              "the repo-admin gate always checks github.actor via gh api. Remove the input.", file=sys.stderr)
    # Single source for provider_order: cfg carries the raw env value
    # (None when unset) so unset (-> default order) stays distinguishable
    # from explicitly set-but-empty ("" -> configuration error, exit 2);
    # the value resolved below is the cfg value, never a second env read.
    cfg["provider_order"] = os.environ.get("PROVIDER_ORDER")
    try:
        order = resolve_order(cfg["provider_order"])
    except ValueError as exc:
        print(f"::error::provider-select: {exc}", file=sys.stderr)
        return 2
    backoff = float(cfg.get("backoff_seconds") or 5)
    models = {p: cfg.get(f"{p}_model") or DEFAULT_MODELS[p] for p in DEFAULT_MODELS}
    selection_file = cfg.get("selection_file") or "provider-selection.json"
    evidence: list[dict[str, Any]] = []
    override: dict[str, Any] = {"used": False}
    order_gate_detail = None  # set below when a non-default order passes the admin gate

    def write_selection(provider, reason):
        model = models.get(provider, "")
        data = {"provider": provider, "model": model,
                "reason": reason, "evidence": evidence, "override": override,
                "provider_order": list(order),
                **({"provider_order_gate": {"order": list(order), "approved": True,
                                             "actor": cfg["actor"],
                                             "detail": order_gate_detail}}
                   if order_gate_detail is not None else {}),
                **({"payload": payload} if payload else {}),
                "run_id": env("GITHUB_RUN_ID"), "run_attempt": env("GITHUB_RUN_ATTEMPT"),
                "repository": cfg["repository"], "actor": cfg["actor"],
                "schema": "provider-selection/v1"}
        Path(selection_file).write_text(json.dumps(data, indent=2) + "\n")
        out = env("GITHUB_OUTPUT")
        if out:
            # $GITHUB_OUTPUT has its own heredoc protocol; values are
            # written raw (never workflow-command-escaped) so downstream
            # steps receive the real model/path, newlines included.
            delim = "gho-" + uuid.uuid4().hex
            with open(out, "a") as fh:
                for key, value in (("provider", provider), ("model", model),
                                   ("reason", reason), ("selection_file", selection_file),
                                   ("provider_order", ",".join(order)),
                                   ("override_used", str(override['used']).lower())):
                    fh.write(f"{key}<<{delim}\n{value}\n{delim}\n")
        summary = env("GITHUB_STEP_SUMMARY")
        if summary:
            with open(summary, "a") as fh:
                fh.write(f"## Provider selection\n\n- Provider: **{provider}** ({single_line(model)})\n"
                         f"- Reason: `{reason}`\n- Provider order: `{','.join(order)}`"
                         + (
    f" (non-default order approved by repo admin: {single_line(order_gate_detail)})"
    if order_gate_detail is not None else "")
                         + f"\n- Override used: {override['used']}"
                         + (
    f" (force_provider={single_line(override.get('forced_provider'))}, "
    f"actor={single_line(cfg['actor'])})"
    if override["used"] else "")
                         + "\n- Evidence: " + json.dumps(evidence) + "\n")
        print(f"provider-select: selected {provider} ({single_line(model)}); reason={reason}; "
              f"selection written to {single_line(selection_file)}")
        return data

    # Any deviation from the default order -- a reorder (including a
    # muse-first reorder such as muse,openrouter,qwen) or a trim
    # (including muse-first trims such as muse,openrouter or muse alone)
    # -- would otherwise be an ungated equivalent of force_provider: it
    # can skip a stronger tier on exhaustion and select a weaker one
    # with no admin approval. Deviating from the default hierarchy
    # therefore requires the same repo-admin gate as force_provider.
    # This gate runs BEFORE forced handling, so a forced run with a
    # non-default order is evaluated and logged here (not skipped by
    # the forced fast path), and its result is reused below.
    order_gate_detail = None
    if order != DEFAULT_ORDER.split(","):
        ok, detail = check_admin(cfg)
        if not ok:
            print(
    f"::error::provider-select: provider_order '{escape_workflow_value(','.join(order))}' "
    f"deviates from the default hierarchy '{escape_workflow_value(DEFAULT_ORDER)}'; "
    f"only a repository admin may reorder or trim the default hierarchy "
    f"(repo-admin gate failed: {escape_workflow_value(detail)}).",
    file=sys.stderr)
            return 2
        order_gate_detail = detail
        print(f"::notice::provider-select: non-default provider_order '{escape_workflow_value(','.join(order))}' "
              f"approved by repo admin ({escape_workflow_value(detail)}).")

    forced = (cfg.get("force_provider") or "").strip().lower()
    if forced:
        if forced not in order:
            print(
    f"::error::force_provider must be one of {escape_workflow_value(', '.join(order))}, "
    f"got '{escape_workflow_value(forced)}'.", file=sys.stderr)
            return 2
        if order_gate_detail is not None:
            detail = order_gate_detail
        else:
            ok, detail = check_admin(cfg)
            if not ok:
                print(f"::error::force_provider refused: repo-admin gate failed ({escape_workflow_value(detail)}). "
                      "Only a repository admin may force a provider.", file=sys.stderr)
                return 2
        override = {"used": True, "forced_provider": forced, "actor": cfg["actor"], "gate": detail}
        print(f"::notice::provider-select OVERRIDE: force_provider={escape_workflow_value(forced)} used by actor "
              f"{escape_workflow_value(cfg['actor'])} (repo-admin gate passed: "
                f"{escape_workflow_value(detail)}). This run is an override run.")
        evidence.append(enrich({"provider": forced, "classification": "forced-override",
                                "matched_pattern": "force_provider input", "evidence_excerpt": detail}))
        write_selection(forced, "forced-override")
        return 0

    for idx, provider in enumerate(order):
        attempt = 0
        while True:
            attempt += 1
            res = probe(provider, cfg)
            evidence.append(enrich({**res, "attempt": attempt}))
            cls = res["classification"]
            if cls == "ok":
                write_selection(provider, "available" if idx == 0 else "previous-provider-usage-exhausted")
                return 0
            if cls == "usage-exhausted":
                if idx == len(order) - 1:
                    write_selection("", "all-providers-usage-exhausted")
                    print(
    f"::error::provider-select: all configured providers "
    f"({escape_workflow_value(', '.join(order))}) are usage-exhausted; "
    "failing closed -- no review will run and nothing merges.",
    file=sys.stderr)
                    return 3
                print(f"provider-select: {provider} usage-exhausted; advancing to {order[idx + 1]}.")
                break
            if cls in RETRYABLE and attempt == 1:
                print(f"provider-select: {provider} classified {cls}; retrying once after {backoff}s backoff "
                      "(this class never advances the hierarchy).")
                if backoff > 0:
                    time.sleep(backoff)
                continue
            print(
    f"::error::provider-select: {escape_workflow_value(provider)} failed with "
    f"{escape_workflow_value(cls)} after one retry; failing loudly. "
    "This failure class does NOT fall back to a weaker provider.",
    file=sys.stderr)
            write_selection("", f"failed-{cls}")
            return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
