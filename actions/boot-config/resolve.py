#!/usr/bin/env python3
"""Boot-config resolver + validator for the muse-review boot platform.

Loads config/boot.json plus its linked per-tool and per-leg fragments,
validates them against config/schema/boot-config.schema.json (using the
focused subset validator in validate.py -- stdlib only, no external
deps), and resolves one named leg's full boot sequence.

FAIL CLOSED, zero defaults: every value the boot needs must be present
in the JSON. A missing key, unknown tool, unknown leg, schema
violation, secret-shaped value, or stale/unsupported schemaVersion
exits non-zero naming the offending key, BEFORE any resolved config is
printed. On success the resolved config is printed as JSON on stdout --
that output is what gets echoed into run artefacts.

Usage:
  resolve.py [--config-dir DIR] --leg muse|qwen|openrouter
  resolve.py [--config-dir DIR] --validate-only
Exit codes: 0 ok, 2 any validation/resolution failure.
"""
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from validate import validate  # noqa: E402

SUPPORTED_MAJOR = 1
MIN_VERSION = (1, 0, 0)
NAME_PATTERN = re.compile(r"^[A-Z][A-Z0-9_]*$")
# Fields whose value is a credential REFERENCE: only a NAME may appear.
CREDENTIAL_REF_KEYS = {
    "credentialRef", "oauthTokenEnv", "apiKeyEnv", "urlEnv", "tokenEnv",
    "embedUrlEnv", "embedModelEnv", "dirEnv", "realmSocketEnv",
    "secretEnv", "envName", "feedEnvName", "modelVarEnv",
}
# Substrings that make any string value secret-shaped, wherever it sits.
SECRET_SHAPED_MARKERS = (
    "-----BEGIN", "ghp_", "gho_", "github_pat_", "sk-live", "sk-proj-",
    "AKIA", "xoxb-", "xoxp-",
)

# Every dotted key the boot needs. Zero defaults: absence fails closed.
REQUIRED_KEYS = [
    "runner.image", "runner.timeoutMinutes",
    "actions.checkoutSha", "actions.setupBunSha",
    "actions.setupPythonSha", "actions.setupNodeSha",
    "toolchains.bunVersion", "toolchains.pythonVersion",
    "toolchains.nodeVersion",
    "tools.ultrathink.literals.reviewer.ref",
    "tools.ultrathink.literals.reviewer.checkoutPath",
    "tools.ultrathink.literals.reviewer.excludeArtifacts",
    "tools.ultrathink.literals.hierarchy.enabled",
    "tools.ultrathink.literals.uplift.enabled",
    "tools.ultrathink.literals.gate.maxScore",
    "tools.ultrathink.literals.gate.minScore",
    "tools.ultrathink.literals.gate.mergeTimeoutMs",
    "tools.ultrathink.literals.review.maxDiffBytes",
    "tools.ultrathink.literals.payload.fileName",
    "tools.swarm.literals.uplift.swarmCommand",
    "tools.swarm.literals.uplift.maxListedFiles",
    "tools.swarm.literals.uplift.instructions",
    "tools.swarm.literals.uplift.swarmSurfaceDirs",
    "tools.swarm.literals.uplift.envTruthyValues",
    "tools.substrate.literals.timeoutMs",
    "tools.substrate.literals.sessionIdPrefix",
    "tools.substrate.literals.hostTag",
    "tools.substrate.literals.eventKinds",
    "tools.trex.literals.realmSocketEnv",
    "tools.trex.literals.planPath",
    "tools.trex.literals.maxSteps",
    "tools.kb.literals.maxChunks",
    "tools.kb.literals.budgetMs",
    "tools.kb.literals.defaultDir",
    "tools.kb.literals.indexFileName",
    "tools.core.literals.command",
    "tools.core.literals.feasibleFromRunner",
    "tools.security.literals.stages.sca.envName",
    "tools.security.literals.stages.opengrep.envName",
    "tools.security.literals.stages.ai.envName",
    "tools.security.literals.panel.secretMinLength",
    "legs.muse.model", "legs.muse.reasoningEffort",
    "legs.muse.maxModelSteps", "legs.muse.timeoutMs",
    "legs.muse.cli.version", "legs.muse.cli.sha256",
    "legs.muse.cli.downloadManifestUrl",
    "legs.muse.auth.filePath", "legs.muse.auth.credentialRef",
    "legs.muse.payload.channel",
    "legs.qwen.model", "legs.qwen.reasoningEffort",
    "legs.qwen.timeoutMs", "legs.qwen.cli.version",
    "legs.qwen.cli.npmPackage", "legs.qwen.auth.credentialRef",
    "legs.qwen.payload.channel", "legs.qwen.payload.stdinInstruction",
    "legs.qwen.argvTemplate",
    "legs.openrouter.defaultModel", "legs.openrouter.modelVarEnv",
    "legs.openrouter.modelPrefix", "legs.openrouter.thinking",
    "legs.openrouter.timeoutMs", "legs.openrouter.cli.installUrl",
    "legs.openrouter.cli.ref", "legs.openrouter.auth.apiKeyEnv",
    "legs.openrouter.payload.fileInstruction",
    # The OpenRouter default model has exactly ONE owner: this key.
    # (Forensic rows 23/39: the workflow fallback and the driver types
    # default are consumers that migrate to it -- see config/README.md.)
    "legs.openrouter.model",
]


class Fail(Exception):
    pass


def fail(msg):
    raise Fail(msg)


def load_json(path, label):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        fail(f"missing config file for key '{label}': {path}")
    except json.JSONDecodeError as exc:
        fail(f"malformed JSON in '{label}' ({path}): {exc}")


def check_schema_version(root):
    v = root.get("schemaVersion")
    if not isinstance(v, str):
        fail("missing or non-string key 'schemaVersion' in boot.json")
    parts = v.split(".")
    if len(parts) != 3 or not all(p.isdigit() for p in parts):
        fail(f"key 'schemaVersion' is not semver: {v!r}")
    ver = tuple(int(p) for p in parts)
    if ver[0] != SUPPORTED_MAJOR or ver < MIN_VERSION:
        fail(
            f"stale/unsupported key 'schemaVersion': {v} "
            f"(supported: major {SUPPORTED_MAJOR}, minimum "
            f"{'.'.join(map(str, MIN_VERSION))})"
        )


def scan_secrets(node, path):
    """Reject secret-shaped values and non-NAME credential references."""
    if isinstance(node, dict):
        for key, value in node.items():
            here = f"{path}.{key}" if path else key
            if key in CREDENTIAL_REF_KEYS:
                if not isinstance(value, str) or not NAME_PATTERN.match(value):
                    fail(
                        f"secret-shaped value at key '{here}': credential "
                        f"references may contain only a NAME matching "
                        f"^[A-Z][A-Z0-9_]*$, got {value!r}"
                    )
            scan_secrets(value, here)
    elif isinstance(node, list):
        for i, value in enumerate(node):
            scan_secrets(value, f"{path}[{i}]")
    elif isinstance(node, str):
        for marker in SECRET_SHAPED_MARKERS:
            if marker in node:
                fail(f"secret-shaped value at key '{path}': contains {marker!r}")


def dig(doc, dotted):
    node = doc
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            fail(f"missing required key '{dotted}' (failed at '{part}')")
        node = node[part]
    return node


def load_config(config_dir):
    config_dir = Path(config_dir)
    root = load_json(config_dir / "boot.json", "boot.json")
    check_schema_version(root)
    schema = load_json(
        config_dir / "schema" / "boot-config.schema.json", "schema")
    errors = validate(root, schema, schema, "boot")
    if errors:
        fail("schema violation: " + "; ".join(errors))

    merged = dict(root)
    merged["tools"] = {}
    merged["legs"] = {}
    for kind, target in (("tools", merged["tools"]), ("legs", merged["legs"])):
        for name, rel in root["fragments"][kind].items():
            frag = load_json(config_dir / rel, f"{kind}.{name}")
            defkey = "toolFragment" if kind == "tools" else "legFragment"
            errors = validate(frag, {"$ref": f"#/definitions/{defkey}"},
                                schema, f"{kind}.{name}")
            if errors:
                fail("schema violation: " + "; ".join(errors))
            if kind == "tools" and frag.get("tool") != name:
                fail(f"key 'tools.{name}.tool' mismatch: fragment says "
                     f"{frag.get('tool')!r}")
            if kind == "legs" and frag.get("name") != name:
                fail(f"key 'legs.{name}.name' mismatch: fragment says "
                     f"{frag.get('name')!r}")
            target[name] = frag

    scan_secrets(merged, "")
    for dotted in REQUIRED_KEYS:
        dig(merged, dotted)
    # OpenRouter single-owner invariant: model == defaultModel.
    orr = merged["legs"]["openrouter"]
    if orr["model"] != orr["defaultModel"]:
        fail("key 'legs.openrouter.model' != 'legs.openrouter.defaultModel': "
             "the OpenRouter default model must have exactly one value")
    return merged


def resolve_leg(merged, leg_name):
    legs = merged["legs"]
    if leg_name not in legs:
        fail(f"unknown leg '{leg_name}' (known legs: {sorted(legs)})")
    leg = legs[leg_name]
    entries = leg["tools"]
    orders = [e["bootOrder"] for e in entries]
    if len(set(orders)) != len(orders):
        fail(f"duplicate bootOrder in key 'legs.{leg_name}.tools'")
    sequence = []
    for entry in sorted(entries, key=lambda e: e["bootOrder"]):
        tool_name = entry["tool"]
        if tool_name not in merged["tools"]:
            fail(f"unknown tool '{tool_name}' at key "
                 f"'legs.{leg_name}.tools' (known tools: "
                 f"{sorted(merged['tools'])})")
        sequence.append({
            "bootOrder": entry["bootOrder"],
            "tool": tool_name,
            "enabled": entry["enabled"],
            "transport": entry["transport"],
            "failureBehaviour": entry["failureBehaviour"],
            "promptVariant": entry["promptVariant"],
            "literals": merged["tools"][tool_name]["literals"],
        })
    return {
        "schemaVersion": merged["schemaVersion"],
        "configName": merged["name"],
        "leg": leg_name,
        "legOrder": leg["order"],
        "model": leg["model"],
        "timeoutMs": leg["timeoutMs"],
        "cli": leg["cli"],
        "auth": leg["auth"],
        "payload": leg["payload"],
        "runner": merged["runner"],
        "actions": merged["actions"],
        "toolchains": merged["toolchains"],
        "secrets": merged["secrets"],
        "vars": merged["vars"],
        "bootSequence": sequence,
    }


def main(argv):
    args = argv[1:]
    config_dir = Path(__file__).resolve().parent.parent.parent / "config"
    leg = None
    validate_only = False
    i = 0
    while i < len(args):
        if args[i] == "--config-dir":
            i += 1
            config_dir = Path(args[i])
        elif args[i] == "--leg":
            i += 1
            leg = args[i]
        elif args[i] == "--validate-only":
            validate_only = True
        else:
            print(f"boot-config: unknown argument {args[i]!r}", file=sys.stderr)
            return 2
        i += 1
    try:
        merged = load_config(config_dir)
        if validate_only:
            print(json.dumps({"valid": True,
                              "schemaVersion": merged["schemaVersion"],
                              "legs": sorted(merged["legs"]),
                              "tools": sorted(merged["tools"])}, indent=2))
            return 0
        if not leg:
            fail("no leg requested: pass --leg <name> or --validate-only")
        resolved = resolve_leg(merged, leg)
    except Fail as exc:
        print(f"boot-config: FAIL CLOSED: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(resolved, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
