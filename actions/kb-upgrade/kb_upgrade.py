#!/usr/bin/env python3
"""KB incremental upgrade orchestrator (KB programme Phase C, SPE-48000).

Runs in the kb-upgrade caller workflow after a merge to main:

  config -> changed-set -> store-restore -> embed-preflight -> updater
  -> publish -> post-publish verify

Store (plan node n3, confirmed design): generations are IMMUTABLE
release assets under one dedicated pre-release tag per repo (config:
literals.upgrade.releaseTag); the pointer JSON (generations.json, the
updater core's own contract) is the ONLY mutable artefact, plus the
history log (kb-history.json) which records every attempt — a failed
attempt is a skipped generation with its reason. Actions cache is an
accelerator only; the release is the source of truth and the local
store dir is reconciled to the pointer after restore.

Changed set: derived from the git range diff (ground truth) and
cross-checked against the GitHub compare API file list. On mismatch the
git set wins and the mismatch is recorded in the result, the history
entry and the job summary — never silently.

Degradation (n3): a missing store degrades to a full build (bootstrap)
at the current HEAD — never to skipping the upgrade. A wrong-base apply
(the pointer's head is not the run's base, e.g. a missed run) also
degrades to a full build, with the reason recorded.

Embed constraint (SPE-48135, stated plainly): the production embed
endpoint is VPS-loopback TEI, unreachable from a GitHub-hosted runner.
Production resolves the endpoint from the env var NAMED by the kb
config (literals.embedUrlEnv); when it is unset or unreachable this
script fails at the embed stage with the named error
KB_EMBED_UNREACHABLE — visibly, on all three failure surfaces (red run,
tracking issue, pointer-history entry). No subscription-LLM endpoint is
ever substituted. The TEST-ONLY stub (embed_stub.py) may be used only
when the target repo name contains "scratch"; anywhere else it is
refused with KB_STUB_FORBIDDEN.

Failure surfaces: (1) this process exits non-zero (red run); (2) a
tracking issue in the repo (rolling, labelled per config) is opened or
commented (--file-issue); (3) a failure entry is appended to the
history asset in the store. A failed upgrade never blocks or reverts
the merge: this workflow runs on push, after the merge has landed.

Credentials: the workflow's own token with contents:write (release
assets) + issues:write (failure issue) on THIS repo only. No VPS,
Substrate or cross-repo credential is introduced (n3). Secrets are
referenced by name only and never echoed.

Stdlib Python only. Exit codes: 0 published (or not participating),
1 upgrade failed (see result JSON), 2 usage/config failure.
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent

ZERO_SHA = "0" * 40
PARTICIPATION_MODES = ("on-merge-to-main", "off")
SECRET_SHAPED_MARKERS = (
    "-----BEGIN", "ghp_", "gho_", "github_pat_", "sk-live", "sk-proj-",
    "AKIA", "xoxb-", "xoxp-",
)


class KbError(Exception):
    """A named, staged upgrade failure."""

    def __init__(self, code, stage, message):
        super().__init__(message)
        self.code = code
        self.stage = stage
        self.message = message


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


# ---------------------------------------------------------------- config

REQUIRED_UPGRADE_KEYS = (
    "participation", "releaseTag", "pointerFile", "historyFile",
    "updaterRepo", "updaterRef", "oversizeFraction", "retainedGenerations",
    "reconciliation", "failureIssueLabel", "failureIssueTitlePrefix",
)
REQUIRED_RECONCILIATION_KEYS = (
    "driftProbeOverlapThreshold", "maxMergesBetweenReconciliations",
    "maxDaysBetweenReconciliations", "onBuilderVersionChange",
)


def load_upgrade_config(config_path):
    """Load config/tools/kb.json and return its literals.upgrade object.

    FAIL CLOSED, zero defaults: every key the upgrade needs must be
    present and sane in the fragment (PR #43 fragment conventions), or
    this raises KbError naming the key. Secret-shaped values anywhere
    in the fragment are refused.
    """
    try:
        raw = Path(config_path).read_text(encoding="utf-8")
    except FileNotFoundError:
        raise KbError("KB_CONFIG_MISSING", "config",
                      f"kb config file not found: {config_path}")
    try:
        fragment = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise KbError("KB_CONFIG_MALFORMED", "config",
                      f"kb config is not valid JSON ({config_path}): {exc}")
    for marker in SECRET_SHAPED_MARKERS:
        if marker in raw:
            raise KbError("KB_CONFIG_SECRET_SHAPED", "config",
                          f"kb config contains a secret-shaped value "
                          f"(marker {marker!r}); config carries names only")
    literals = fragment.get("literals")
    if not isinstance(literals, dict):
        raise KbError("KB_CONFIG_MISSING_KEY", "config",
                      "kb config key 'literals' is missing or not an object")
    upgrade = literals.get("upgrade")
    if not isinstance(upgrade, dict):
        raise KbError("KB_CONFIG_MISSING_KEY", "config",
                      "kb config key 'literals.upgrade' is missing or not "
                      "an object (Phase C adds it; see SPE-48000)")
    for key in REQUIRED_UPGRADE_KEYS:
        if key not in upgrade:
            raise KbError("KB_CONFIG_MISSING_KEY", "config",
                          f"kb config key 'literals.upgrade.{key}' is missing")
    if upgrade["participation"] not in PARTICIPATION_MODES:
        raise KbError("KB_CONFIG_BAD_VALUE", "config",
                      f"literals.upgrade.participation must be one of "
                      f"{PARTICIPATION_MODES}, got {upgrade['participation']!r}")
    fraction = upgrade["oversizeFraction"]
    if not isinstance(fraction, (int, float)) or not 0 < float(fraction) <= 1:
        raise KbError("KB_CONFIG_BAD_VALUE", "config",
                      f"literals.upgrade.oversizeFraction must be in (0, 1], "
                      f"got {fraction!r}")
    retained = upgrade["retainedGenerations"]
    if not isinstance(retained, int) or retained < 0:
        raise KbError("KB_CONFIG_BAD_VALUE", "config",
                      f"literals.upgrade.retainedGenerations must be an "
                      f"integer >= 0, got {retained!r}")
    reconciliation = upgrade["reconciliation"]
    if not isinstance(reconciliation, dict):
        raise KbError("KB_CONFIG_MISSING_KEY", "config",
                      "kb config key 'literals.upgrade.reconciliation' is "
                      "not an object")
    for key in REQUIRED_RECONCILIATION_KEYS:
        if key not in reconciliation:
            raise KbError("KB_CONFIG_MISSING_KEY", "config",
                          f"kb config key "
                          f"'literals.upgrade.reconciliation.{key}' is missing")
    for name_key in ("embedUrlEnv", "embedModelEnv"):
        if name_key not in literals:
            raise KbError("KB_CONFIG_MISSING_KEY", "config",
                          f"kb config key 'literals.{name_key}' is missing")
    return upgrade, literals


# ------------------------------------------------------------ changed set

_GIT_STATUS = {"A": "A", "M": "M", "D": "D", "R": "R", "C": "A", "T": "M"}
_API_STATUS = {"added": "A", "modified": "M", "removed": "D",
               "renamed": "R", "copied": "A", "changed": "M"}


def _parse_name_status(text):
    entries = []
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        status = _GIT_STATUS.get(parts[0][0]) if parts[0] else None
        if status is None or len(parts) < 2:
            continue
        entry = {"path": parts[-1], "status": status}
        if status == "R" and len(parts) >= 3:
            entry["oldPath"] = parts[1]
        entries.append(entry)
    return entries


def git_changed_set(repo_root, base, head, run=None):
    """Changed set from the git range diff — the ground truth (n2/n3)."""
    run = run or _run
    proc = run(["git", "-C", str(repo_root), "diff", "--name-status", "-M",
                f"{base}..{head}"])
    if proc.returncode != 0:
        raise KbError("KB_CHANGED_SET_FAILED", "changed-set",
                      f"git diff {base}..{head} failed: "
                      f"{(proc.stderr or proc.stdout).strip()[:400]}")
    return _parse_name_status(proc.stdout)


def api_changed_set(repo, base, head, run=None):
    """Changed set from the GitHub compare API — the cross-check only."""
    run = run or _run
    jq = (".files[] | [.status, (.previous_filename // \"\"), .filename] "
          "| @tsv")
    proc = run(["gh", "api", f"repos/{repo}/compare/{base}...{head}",
                "--jq", jq])
    if proc.returncode != 0:
        raise KbError("KB_CHANGED_SET_API_FAILED", "changed-set",
                      f"gh compare API failed for {base}...{head}: "
                      f"{(proc.stderr or proc.stdout).strip()[:400]}")
    entries = []
    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        status_raw, old_path, path = (line.split("\t") + ["", "", ""])[:3]
        status = _API_STATUS.get(status_raw)
        if status is None:
            continue
        entry = {"path": path, "status": status}
        if status == "R" and old_path:
            entry["oldPath"] = old_path
        entries.append(entry)
    return entries


def _set_signature(entries):
    signature = set()
    for entry in entries:
        signature.add((entry["path"], entry["status"]))
        if entry.get("oldPath"):
            signature.add((entry["oldPath"], "R-from"))
    return signature


def cross_check(git_set, api_set):
    """Compare the git-derived set (truth) with the API set (check)."""
    git_sig = _set_signature(git_set)
    api_sig = _set_signature(api_set)
    return {
        "match": git_sig == api_sig,
        "gitCount": len(git_set),
        "apiCount": len(api_set),
        "onlyInGit": sorted(f"{s}:{p}" for p, s in git_sig - api_sig),
        "onlyInApi": sorted(f"{s}:{p}" for p, s in api_sig - git_sig),
        "trusted": "git",
    }


# ----------------------------------------------------------------- embed

def resolve_embed(env, literals, repo, stub_process_holder):
    """Resolve the embedding endpoint for this run.

    Returns (url, mode) where mode is "external" or "test-stub".
    Production path: the env var NAMED by literals.embedUrlEnv must hold
    a reachable endpoint, else KB_EMBED_UNREACHABLE — the honest,
    named failure SPE-48135 exists to remove. The test stub is refused
    outside scratch repos (KB_STUB_FORBIDDEN).
    """
    embed_env = literals["embedUrlEnv"]
    if env.get("KB_UPGRADE_EMBED_STUB") == "1":
        if "scratch" not in repo:
            raise KbError(
                "KB_STUB_FORBIDDEN", "embed",
                f"KB_UPGRADE_EMBED_STUB=1 refused for repo {repo!r}: the "
                f"TEST-ONLY embed stub may only serve scratch adoption "
                f"repos; production must use a real endpoint via "
                f"{embed_env} (SPE-48135)")
        url = _start_stub(stub_process_holder)
        return url, "test-stub"
    url = (env.get(embed_env) or "").strip()
    if not url:
        raise KbError(
            "KB_EMBED_UNREACHABLE", "embed",
            f"embed endpoint is not configured: env var {embed_env} "
            f"(named by config literals.embedUrlEnv) is unset or blank. "
            f"The production endpoint is VPS-loopback TEI, unreachable "
            f"from a GitHub-hosted runner; this is the SPE-48135 "
            f"constraint, surfaced — not papered over. No "
            f"subscription-LLM endpoint may be substituted.")
    _probe_embed(url, env, literals)
    return url, "external"


def _probe_embed(url, env, literals):
    """Reachability probe: one tiny embeddings POST. A connection-level
    failure is KB_EMBED_UNREACHABLE; an HTTP response (any status)
    proves reachability — auth/shape problems then surface, named,
    from the updater itself."""
    body = json.dumps({"input": ["kb-upgrade preflight"]}).encode("utf-8")
    request = urllib.request.Request(url, data=body, method="POST")
    request.add_header("Content-Type", "application/json")
    token_env = env.get("ULTRATHINK_KB_TOKEN")
    if token_env:
        request.add_header("Authorization", f"Bearer {token_env}")
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            response.read()
    except urllib.error.HTTPError:
        return  # endpoint answered; reachable
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise KbError(
            "KB_EMBED_UNREACHABLE", "embed",
            f"embed endpoint {url!r} is unreachable from this runner: "
            f"{exc}. This is the SPE-48135 constraint (production TEI "
            f"is VPS-loopback), surfaced — not papered over.")


def _start_stub(holder):
    proc = subprocess.Popen(
        [sys.executable, str(HERE / "embed_stub.py"), "--port", "0"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    holder.append(proc)
    line = proc.stdout.readline() if proc.stdout else ""
    if not line.startswith("KB_EMBED_STUB_PORT "):
        raise KbError("KB_STUB_FAILED", "embed",
                      f"TEST-ONLY embed stub did not start: {line.strip()}")
    port = int(line.split()[-1])
    return f"http://127.0.0.1:{port}/v1/embeddings"


# --------------------------------------------------------------- history

def empty_history(repo):
    return {"repo": repo, "entries": []}


def append_history_entry(history, entry):
    """Append one attempt entry. A failed attempt is recorded as a
    skipped generation with its reason (plan n3, surface 3)."""
    history.setdefault("entries", []).append(entry)
    return history


def attempt_entry(outcome, base, head, generation=None, stage=None,
                  error_code=None, error=None, cross=None, degraded=False,
                  embed_mode=None):
    return {
        "at": utc_now(),
        "outcome": outcome,  # published | failed | quarantined
        "baseSha": base,
        "headSha": head,
        "generation": generation,
        "stage": stage,
        "errorCode": error_code,
        "error": error,
        "changedSetCrossCheck": cross,
        "degradedToFullBuild": degraded,
        "embedMode": embed_mode,
    }


# ----------------------------------------------------------------- store

def _run(argv, cwd=None, env=None, capture=True):
    return subprocess.run(argv, cwd=cwd, env=env,
                          capture_output=capture, text=True)


def gh_release_assets(repo, tag, run=None):
    """Map of asset name -> asset id for the store release ({} if none)."""
    run = run or _run
    proc = run(["gh", "api", f"repos/{repo}/releases/tags/{tag}",
                "--jq", "{id: .id, assets: [.assets[] | {name, id}]}"])
    if proc.returncode != 0:
        return None
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None
    return {a["name"]: a["id"] for a in payload.get("assets", [])}


def ensure_release(repo, tag, run=None):
    """Create the dedicated pre-release store if it does not exist yet.
    The release (and its tag) is the store; it must exist even for a
    failed first run so the history asset has somewhere to live."""
    run = run or _run
    if gh_release_assets(repo, tag, run) is not None:
        return False
    proc = run(["gh", "release", "create", tag, "--repo", repo,
                "--prerelease", "--title", "KB generations store",
                "--notes", "KB generation bundles + pointer for the "
                           "kb-upgrade workflow (SPE-48000). Assets are "
                           "managed by actions/kb-upgrade; do not edit "
                           "by hand."])
    if proc.returncode != 0:
        raise KbError("KB_STORE_UNAVAILABLE", "store-restore",
                      f"could not create store release {tag!r} in "
                      f"{repo}: {(proc.stderr or proc.stdout).strip()[:400]}")
    return True


def download_asset(repo, tag, name, dest_dir, run=None):
    run = run or _run
    proc = run(["gh", "release", "download", tag, "--repo", repo,
                "--pattern", name, "--dir", str(dest_dir), "--clobber"])
    return proc.returncode == 0


def upload_asset(repo, tag, path, run=None):
    run = run or _run
    proc = run(["gh", "release", "upload", tag, str(path),
                "--repo", repo])
    if proc.returncode != 0:
        raise KbError("KB_PUBLISH_FAILED", "publish",
                      f"upload of asset {Path(path).name!r} to release "
                      f"{tag!r} failed: "
                      f"{(proc.stderr or proc.stdout).strip()[:400]}")


def delete_asset(repo, asset_id, run=None):
    run = run or _run
    proc = run(["gh", "api", "--method", "DELETE",
                f"repos/{repo}/releases/assets/{asset_id}"])
    if proc.returncode != 0:
        raise KbError("KB_PUBLISH_FAILED", "publish",
                      f"delete of release asset {asset_id} failed: "
                      f"{(proc.stderr or proc.stdout).strip()[:400]}")


def replace_asset(repo, tag, path, assets, run=None):
    """The pointer and history are the mutable artefacts: replace =
    delete the old asset (if any), then upload the new file."""
    run = run or _run
    name = Path(path).name
    if name in assets:
        delete_asset(repo, assets[name], run)
    upload_asset(repo, tag, path, run)


def plan_publish(new_files, existing_hashes):
    """Decide upload / skip / refuse for each new immutable asset.

    new_files: {asset name: sha256 of the local file}
    existing_hashes: {asset name: sha256 of the stored asset, or None
    when the asset does not exist}
    Generation bundles are immutable: an existing asset with a
    DIFFERENT hash is a hard refusal (KB_ASSET_IMMUTABLE), never an
    overwrite. Same hash -> skip (idempotent re-run).
    """
    plan = {}
    for name, digest in new_files.items():
        existing = existing_hashes.get(name)
        if existing is None:
            plan[name] = "upload"
        elif existing == digest:
            plan[name] = "skip"
        else:
            raise KbError(
                "KB_ASSET_IMMUTABLE", "publish",
                f"release asset {name!r} already exists with a different "
                f"sha256 (stored {existing[:12]}…, new {digest[:12]}…); "
                f"generation bundles are immutable and are never "
                f"overwritten")
    return plan


def read_pointer(store_dir, pointer_file):
    path = Path(store_dir) / pointer_file
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise KbError("KB_POINTER_MALFORMED", "store-restore",
                      f"pointer {pointer_file} is not valid JSON: {exc}")


def restore_store(repo, upgrade, store_dir, run=None):
    """Download pointer + history + retained bundles from the release
    into store_dir, then reconcile the local dir to the pointer
    (cache-restored or stale files that the pointer does not name are
    removed — the release is the source of truth, the cache only an
    accelerator). Returns (pointer, history)."""
    run = run or _run
    tag = upgrade["releaseTag"]
    store_dir = Path(store_dir)
    (store_dir / "generations").mkdir(parents=True, exist_ok=True)
    assets = gh_release_assets(repo, tag, run) or {}
    pointer = None
    if upgrade["pointerFile"] in assets:
        if download_asset(repo, tag, upgrade["pointerFile"], store_dir, run):
            pointer = read_pointer(store_dir, upgrade["pointerFile"])
    history = empty_history(repo)
    if upgrade["historyFile"] in assets:
        if download_asset(repo, tag, upgrade["historyFile"], store_dir, run):
            try:
                history = json.loads(
                    (store_dir / upgrade["historyFile"]).read_text(
                        encoding="utf-8"))
            except json.JSONDecodeError:
                history = empty_history(repo)
    if pointer is None:
        # The release is the source of truth: no pointer there means
        # an EMPTY store, whatever a cache restore left behind. Wipe
        # local generation state so a bootstrap cannot trip over stale
        # cache content (adoption-test finding: cache-restored bundles
        # from a deleted store made bootstrap refuse to run).
        shutil.rmtree(store_dir / "generations", ignore_errors=True)
        (store_dir / "generations").mkdir(parents=True, exist_ok=True)
        (store_dir / upgrade["pointerFile"]).unlink(missing_ok=True)
        return None, history
    if pointer:
        wanted = set()
        for entry in pointer.get("generations", []):
            if entry.get("pruned"):
                continue
            for name in (entry["bundleFile"], entry["manifestFile"]):
                wanted.add(name)
                dest = store_dir / "generations" / name
                if not dest.exists() and name in assets:
                    download_asset(repo, tag, name,
                                   store_dir / "generations", run)
        for local in (store_dir / "generations").iterdir():
            if local.is_file() and local.name not in wanted:
                local.unlink()
    return pointer, history


# ---------------------------------------------------------------- updater

def is_wrong_base(text):
    return "wrong base" in (text or "").lower()


def run_updater(updater_dir, store_dir, repo_root, mode, base, head,
                embed_url, literals, env):
    """Invoke the updater core (PR #508) CLI: gen bootstrap | gen apply.
    The repo root must be checked out at head (the caller does this)."""
    cli = Path(updater_dir) / "src" / "kb" / "cli.ts"
    if not cli.exists():
        raise KbError("KB_UPDATER_MISSING", "updater",
                      f"updater core CLI not found at {cli} (pinned "
                      f"checkout of {literals['upgrade']['updaterRepo']} "
                      f"@ {literals['upgrade']['updaterRef']})")
    argv = ["bun", "run", str(cli), "gen", mode,
            "--dir", str(store_dir), "--repo-root", str(repo_root)]
    if mode == "apply":
        argv += ["--base", base, "--head", head]
    child_env = dict(env)
    child_env[literals["embedUrlEnv"]] = embed_url
    proc = _run(argv, env=child_env)
    return proc


# ----------------------------------------------------------- failure issue

def file_failure_issue(repo, upgrade, entry, run=None):
    """Surface 2: one rolling tracking issue per repo, labelled per
    config; opened on first failure, commented on later failures.
    Best-effort by design (the red run + history entry already fired);
    returns the issue URL or None."""
    run = run or _run
    label = upgrade["failureIssueLabel"]
    title = f"{upgrade['failureIssueTitlePrefix']} {repo}"
    body = (
        f"KB upgrade failed at stage `{entry['stage']}` "
        f"({entry['errorCode']}): {entry['error']}\n\n"
        f"Range: `{entry['baseSha']}`..`{entry['headSha']}` at "
        f"{entry['at']}. The last-good KB generation keeps serving; "
        f"the merge itself is unaffected (this workflow runs post-merge "
        f"and never blocks or reverts it). Full record: the "
        f"`{upgrade['historyFile']}` asset on the "
        f"`{upgrade['releaseTag']}` release.")
    run(["gh", "label", "create", label, "--repo", repo,
         "--description", "KB incremental upgrade failures (SPE-48000)",
         "--color", "B60205", "--force"])
    proc = run(["gh", "issue", "list", "--repo", repo, "--state", "open",
                "--label", label, "--search", f"in:title \"{title}\"",
                "--json", "number,url", "--limit", "1"])
    existing = []
    if proc.returncode == 0:
        try:
            existing = json.loads(proc.stdout or "[]")
        except json.JSONDecodeError:
            existing = []
    if existing:
        proc = run(["gh", "issue", "comment", str(existing[0]["number"]),
                    "--repo", repo, "--body", body])
        return existing[0].get("url") if proc.returncode == 0 else None
    proc = run(["gh", "issue", "create", "--repo", repo, "--title", title,
                "--label", label, "--body", body])
    if proc.returncode == 0:
        return (proc.stdout or "").strip() or None
    return None


# ------------------------------------------------------------------- main

def write_summary(result):
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return
    lines = ["## KB upgrade", ""]
    lines.append(f"- outcome: **{result['outcome']}**")
    if result.get("generation") is not None:
        lines.append(f"- generation: {result['generation']} "
                     f"({result.get('baseSha')}..{result.get('headSha')})")
    if result.get("degradedToFullBuild"):
        lines.append("- degraded to full build (bootstrap) — reason in "
                     "the history entry")
    cross = result.get("changedSetCrossCheck")
    if cross:
        lines.append(f"- changed-set cross-check: "
                     f"{'match' if cross['match'] else 'MISMATCH — git set trusted'} "
                     f"(git {cross['gitCount']}, api {cross['apiCount']})")
    if result.get("errorCode"):
        lines.append(f"- failure: `{result['errorCode']}` at stage "
                     f"`{result.get('stage')}` — {result.get('error')}")
    with open(summary_path, "a", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")


def execute(args):
    result = {"outcome": "failed", "repo": args.repo, "stage": "config"}
    stub_holder = []
    history = empty_history(args.repo)
    pointer_before = None
    cross = None
    degraded = False
    embed_mode = None
    try:
        upgrade, literals = load_upgrade_config(args.config)
        result["stage"] = "changed-set"
        if upgrade["participation"] == "off":
            result.update({"outcome": "not-participating",
                           "stage": None})
            print("kb-upgrade: participation is 'off' in config; "
                  "nothing to do.")
            return result, 0

        store_dir = Path(args.work_dir)
        store_dir.mkdir(parents=True, exist_ok=True)
        result["stage"] = "store-restore"
        ensure_release(args.repo, upgrade["releaseTag"])
        pointer_before, history = restore_store(
            args.repo, upgrade, store_dir)
        pointer_before_snapshot = (
            json.dumps(pointer_before, indent=2) if pointer_before else None)

        head = args.head or _git_head(args.repo_root)
        if head == ZERO_SHA:
            head = _git_head(args.repo_root)
        base = args.base
        if base == ZERO_SHA:
            base = ""
        if not base:
            base = pointer_before["headSha"] if pointer_before else ""

        if base and base != head:
            git_set = git_changed_set(args.repo_root, base, head)
            try:
                api_set = api_changed_set(args.repo, base, head)
                cross = cross_check(git_set, api_set)
            except KbError as exc:
                cross = {"match": False, "apiError": exc.message,
                         "trusted": "git"}
            result["changedSetCrossCheck"] = cross
            if cross and not cross.get("match"):
                print(f"::warning::kb-upgrade changed-set cross-check "
                      f"mismatch (git trusted): {cross}")

        result["stage"] = "embed"
        embed_url, embed_mode = resolve_embed(
            os.environ, literals, args.repo, stub_holder)
        result["embedMode"] = embed_mode
        if embed_mode == "test-stub":
            print("::warning::kb-upgrade is using the TEST-ONLY embed "
                  "stub (scratch adoption repo only); the published "
                  "generation's vectors are deterministic "
                  "pseudo-embeddings, not production embeddings.")

        result["stage"] = "updater"
        mode = "bootstrap" if not pointer_before else "apply"
        if mode == "apply" and (not base or base == head):
            mode = "bootstrap" if not base else "apply"
        proc = run_updater(args.updater_dir, store_dir, args.repo_root,
                           mode, base, head, embed_url, literals,
                           os.environ)
        if proc.returncode != 0 and mode == "apply" and \
                is_wrong_base(proc.stderr + proc.stdout):
            degraded = True
            print("kb-upgrade: pointer head is not the run base "
                  "(missed run or rewritten history); degrading to a "
                  "full build at HEAD per plan n3 — never skipping.")
            shutil.rmtree(store_dir / "generations", ignore_errors=True)
            (store_dir / upgrade["pointerFile"]).unlink(missing_ok=True)
            proc = run_updater(args.updater_dir, store_dir,
                               args.repo_root, "bootstrap", "", head,
                               embed_url, literals, os.environ)
        if proc.returncode != 0:
            raise KbError("KB_UPDATER_FAILED", "updater",
                          f"updater core (gen {mode}) exited "
                          f"{proc.returncode}: "
                          f"{(proc.stderr or proc.stdout).strip()[:600]}")
        result["degradedToFullBuild"] = degraded

        pointer_after = read_pointer(store_dir, upgrade["pointerFile"])
        if not pointer_after:
            raise KbError("KB_POINTER_MISSING", "publish",
                          "updater succeeded but no pointer was written")
        current = next(
            (e for e in pointer_after["generations"]
             if e["generation"] == pointer_after["currentGeneration"]),
            None)
        if current is None:
            raise KbError("KB_POINTER_MALFORMED", "publish",
                          "pointer has no entry for its current "
                          "generation")

        result["stage"] = "publish"
        assets = gh_release_assets(args.repo, upgrade["releaseTag"]) or {}
        new_files = {}
        for name in (current["bundleFile"], current["manifestFile"]):
            local = store_dir / "generations" / name
            if not local.exists():
                raise KbError("KB_BUNDLE_MISSING", "publish",
                              f"updater did not produce {name}")
            new_files[name] = sha256_file(local)
        existing_hashes = {}
        for name in new_files:
            if name in assets:
                probe_dir = store_dir / ".probe"
                probe_dir.mkdir(exist_ok=True)
                if download_asset(args.repo, upgrade["releaseTag"], name,
                                  probe_dir):
                    existing_hashes[name] = sha256_file(probe_dir / name)
                shutil.rmtree(probe_dir, ignore_errors=True)
        plan = plan_publish(new_files, existing_hashes)
        for name, action in plan.items():
            if action == "upload":
                upload_asset(args.repo, upgrade["releaseTag"],
                             store_dir / "generations" / name)
        # Prune assets for generations the core marked pruned.
        assets = gh_release_assets(args.repo, upgrade["releaseTag"]) or {}
        for entry_ in pointer_after["generations"]:
            if entry_.get("pruned"):
                for name in (entry_["bundleFile"], entry_["manifestFile"]):
                    if name in assets:
                        delete_asset(args.repo, assets[name])
        replace_asset(args.repo, upgrade["releaseTag"],
                      store_dir / upgrade["pointerFile"],
                      gh_release_assets(args.repo,
                                        upgrade["releaseTag"]) or {})

        result["stage"] = "verify"
        try:
            _verify_published(args.repo, upgrade, pointer_after, store_dir)
        except KbError as verify_exc:
            # Quarantine (plan n3): the bad generation must not serve.
            # Revert the pointer asset to the prior pointer (or remove
            # it when there was none) and record the quarantine.
            assets_now = gh_release_assets(
                args.repo, upgrade["releaseTag"]) or {}
            if pointer_before_snapshot is not None:
                prior_path = store_dir / ".prior-pointer.json"
                prior_path.write_text(pointer_before_snapshot + "\n",
                                      encoding="utf-8")
                replace_asset(args.repo, upgrade["releaseTag"],
                              prior_path, assets_now)
                prior_path.unlink(missing_ok=True)
            elif upgrade["pointerFile"] in assets_now:
                delete_asset(args.repo, assets_now[upgrade["pointerFile"]])
            verify_exc.outcome = "quarantined"
            raise

        manifest_path = store_dir / "generations" / current["manifestFile"]
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        entry = attempt_entry(
            "published", manifest.get("baseSha") or base,
            manifest.get("headSha") or head,
            generation=pointer_after["currentGeneration"],
            cross=cross, degraded=degraded, embed_mode=embed_mode)
        append_history_entry(history, entry)
        _publish_history(args.repo, upgrade, store_dir, history)
        result.update({"outcome": "published",
                       "generation": pointer_after["currentGeneration"],
                       "baseSha": entry["baseSha"], "headSha": head,
                       "stage": None})
        print(f"kb-upgrade: published generation "
              f"{pointer_after['currentGeneration']} for {args.repo} "
              f"@ {head}")
        return result, 0
    except KbError as exc:
        result.update({"stage": exc.stage, "errorCode": exc.code,
                       "error": exc.message})
        if getattr(exc, "outcome", None):
            result["outcome"] = exc.outcome
        entry = attempt_entry(getattr(exc, "outcome", "failed"),
                              locals().get("base") or "",
                              locals().get("head") or args.head or "",
                              stage=exc.stage, error_code=exc.code,
                              error=exc.message, cross=cross,
                              degraded=degraded, embed_mode=embed_mode)
        try:
            upgrade_ref = locals().get("upgrade")
            if upgrade_ref:
                append_history_entry(history, entry)
                _publish_history(args.repo, upgrade_ref,
                                 Path(args.work_dir), history)
                if args.file_issue:
                    result["trackingIssue"] = file_failure_issue(
                        args.repo, upgrade_ref, entry)
        except Exception as surface_exc:  # surfaces are best-effort
            result["surfaceError"] = str(surface_exc)
        print(f"::error::KB-UPGRADE FAILED [{exc.stage}] {exc.code}: "
              f"{exc.message}")
        return result, 1
    finally:
        for proc in stub_holder:
            proc.terminate()


def _git_head(repo_root):
    proc = _run(["git", "-C", str(repo_root), "rev-parse", "HEAD"])
    if proc.returncode != 0:
        raise KbError("KB_CHANGED_SET_FAILED", "changed-set",
                      "could not resolve HEAD of the checked-out repo")
    return proc.stdout.strip()


def _publish_history(repo, upgrade, store_dir, history):
    path = Path(store_dir) / upgrade["historyFile"]
    path.write_text(json.dumps(history, indent=2) + "\n",
                    encoding="utf-8")
    assets = gh_release_assets(repo, upgrade["releaseTag"]) or {}
    replace_asset(repo, upgrade["releaseTag"], path, assets)


def _verify_published(repo, upgrade, pointer_after, store_dir):
    """Post-publish check: re-download the pointer + current bundle and
    verify the bundle hash against the pointer. On mismatch the
    generation is quarantined: the pointer asset reverts to the prior
    pointer (or is removed when there was none) and the failure raises
    so the history records the quarantine."""
    verify_dir = Path(store_dir) / ".verify"
    shutil.rmtree(verify_dir, ignore_errors=True)
    verify_dir.mkdir(parents=True)
    try:
        if not download_asset(repo, upgrade["releaseTag"],
                              upgrade["pointerFile"], verify_dir):
            raise KbError("KB_POST_PUBLISH_VERIFY", "verify",
                          "published pointer could not be re-downloaded")
        stored_pointer = read_pointer(verify_dir, upgrade["pointerFile"])
        current = next(
            (e for e in stored_pointer["generations"]
             if e["generation"] == stored_pointer["currentGeneration"]),
            None)
        if current is None:
            raise KbError("KB_POST_PUBLISH_VERIFY", "verify",
                          "stored pointer has no current generation")
        if not download_asset(repo, upgrade["releaseTag"],
                              current["bundleFile"], verify_dir):
            raise KbError("KB_POST_PUBLISH_VERIFY", "verify",
                          "published bundle could not be re-downloaded")
        digest = sha256_file(verify_dir / current["bundleFile"])
        if digest != current["sha256"]:
            raise KbError(
                "KB_POST_PUBLISH_VERIFY", "verify",
                f"published bundle sha256 mismatch (pointer "
                f"{current['sha256'][:12]}…, stored {digest[:12]}…); "
                f"generation {current['generation']} is quarantined "
                f"and the pointer reverts to the prior generation")
    finally:
        shutil.rmtree(verify_dir, ignore_errors=True)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="kb_upgrade")
    parser.add_argument("--repo", required=True)
    parser.add_argument("--repo-root", required=True)
    parser.add_argument("--base", default="")
    parser.add_argument("--head", default="")
    parser.add_argument("--config", required=True)
    parser.add_argument("--updater-dir", required=True)
    parser.add_argument("--work-dir", default="kb-store")
    parser.add_argument("--result-file", default="kb-upgrade-result.json")
    parser.add_argument("--file-issue", action="store_true")
    args = parser.parse_args(argv)
    try:
        result, code = execute(args)
    except KbError as exc:  # config-stage failures before execute's guard
        result = {"outcome": "failed", "repo": args.repo,
                  "stage": exc.stage, "errorCode": exc.code,
                  "error": exc.message}
        code = 1
    Path(args.result_file).write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8")
    write_summary(result)
    return code


if __name__ == "__main__":
    sys.exit(main())
