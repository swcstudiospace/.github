#!/usr/bin/env python3
"""SHA-pin policy guard for this repo (SPE-47674, Wave 3).

Settled policy (Ove, q3): every third-party `uses:` reference must be
pinned to a full 40-hex commit SHA; a mutable tag or branch fails the
check. This is the in-repo, fail-on-violation companion to the org-level
supply-chain-pin-audit reusable (which is report-first by default) and to
the OPA W-R1 rule in policy-as-code-check.

Every scanned file is parsed as YAML (PyYAML) and every mapping key named
`uses` is checked, whatever the YAML style. A file that does not parse is
a violation, and so is a `uses` value that is not a plain string.

Allowed without a SHA:
  - local actions: refs starting with ./ or ../ (including ./.org-ci/...
    paths used by callers of this repo's reusables). The action or
    workflow a local ref names is scanned too when it lives in this repo
    (./.org-ci/<path> is this repo's <path>).
  - the deliberate template placeholder, only in files under the
    top-level workflow-templates/ directory and only in the form
    owner/repo/.github/workflows/<file>.yml@REPLACE-WITH-ORG-CI-RELEASE-SHA
  - docker:// refs pinned by sha256 digest

Container images follow the docker rule: a docker action's
`runs.image: docker://...`, a job's `container` image and every
`services.*.image` must end in a full sha256 digest.

Scans: .github/workflows/*.yml, workflow-templates/*.yml,
actions/**/action.yml, .github/actions/**/action.yml, a root action.yml,
and every in-repo target of a local ref found in those files.

Exit 0 = no violations. Exit 1 = violations (table on stdout), or no
file to scan.
"""
import os
import re
import sys
from collections import deque
from collections.abc import Iterator
from pathlib import Path

import yaml

SHA_RE = re.compile(r"[0-9a-f]{40}")
DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}\Z")
PLACEHOLDER = "REPLACE-WITH-ORG-CI-RELEASE-SHA"
PLACEHOLDER_REF_RE = re.compile(rf"[^/@\s]+/[^/@\s]+/\.github/workflows/[^/@\s]+\.ya?ml@{PLACEHOLDER}")
TEMPLATES_DIR = "workflow-templates"
# Callers of this repo's reusables check this repo out at ./.org-ci, so a
# ./.org-ci/<path> ref executes this repo's <path>.
ORG_CI_PREFIX = "./.org-ci/"
ACTION_FILES = ("action.yml", "action.yaml")
STR_TAG = "tag:yaml.org,2002:str"
NULL_TAG = "tag:yaml.org,2002:null"

SCAN_GLOBS = [
    ".github/workflows/*.yml",
    ".github/workflows/*.yaml",
    "workflow-templates/*.yml",
    "workflow-templates/*.yaml",
    "actions/**/action.yml",
    "actions/**/action.yaml",
    ".github/actions/**/action.yml",
    ".github/actions/**/action.yaml",
    "action.yml",
    "action.yaml",
]


def check_ref(ref: str, in_templates: bool = False) -> str | None:
    """Return a violation reason, or None if the ref is acceptable."""
    if ref.startswith(("./", "../")):
        return None  # local action
    if PLACEHOLDER in ref:
        # The placeholder exemption applies ONLY inside workflow-templates/
        # (review finding F-4 on PR #42): anywhere else it would let a real
        # workflow bypass the pin guard with a mutable ref.
        if not in_templates:
            return "template placeholder ref outside workflow-templates/"
        if PLACEHOLDER_REF_RE.fullmatch(ref):
            return None  # deliberate template placeholder
        return f"placeholder ref is not owner/repo/.github/workflows/<file>.yml@{PLACEHOLDER}"
    if ref.startswith("docker://"):
        if DIGEST_RE.search(ref):
            return None
        return "docker ref not pinned by a full 64-hex sha256 digest"
    if "@" not in ref:
        return "no @ref at all (implicit default branch)"
    _, _, pinned = ref.partition("@")
    if SHA_RE.fullmatch(pinned):
        return None
    return f"ref '{pinned}' is not a full 40-hex commit SHA"


def check_image(image: str, docker_action: bool = False) -> str | None:
    """Return a violation reason for a container image, or None if it is acceptable."""
    if docker_action and not image.startswith("docker://"):
        return None  # a Dockerfile inside the action's own directory
    if DIGEST_RE.search(image):
        return None
    return "image not pinned by a full 64-hex sha256 digest"


def _entries(node: yaml.Node) -> list[tuple[yaml.Node, yaml.Node]]:
    """Return the (key, value) node pairs of a mapping node; nothing for any other node."""
    return node.value if isinstance(node, yaml.MappingNode) else []


def _values(node: yaml.Node, key: str) -> Iterator[yaml.Node]:
    """Yield the value of every entry of mapping `node` whose key is the scalar `key`."""
    for key_node, value_node in _entries(node):
        if isinstance(key_node, yaml.ScalarNode) and key_node.value == key:
            yield value_node


def _text(node: yaml.Node) -> str | None:
    """Return the string a scalar node holds, or None when the node is not a string."""
    if isinstance(node, yaml.ScalarNode) and node.tag == STR_TAG:
        return node.value
    return None


def _uses_entries(doc: yaml.Node) -> Iterator[tuple[yaml.Node, yaml.Node]]:
    """Yield (key, value) for every mapping key named `uses` anywhere in the document."""
    seen: set[int] = set()
    stack = [doc]
    while stack:
        node = stack.pop()
        if id(node) in seen:
            continue  # an alias to a node already walked
        seen.add(id(node))
        if isinstance(node, yaml.MappingNode):
            for key_node, value_node in node.value:
                if isinstance(key_node, yaml.ScalarNode) and key_node.value == "uses":
                    yield key_node, value_node
                stack.extend((key_node, value_node))
        elif isinstance(node, yaml.SequenceNode):
            stack.extend(node.value)


def _image_nodes(doc: yaml.Node) -> Iterator[tuple[yaml.Node, bool]]:
    """Yield (value node, is_docker_action) for every image the file makes GitHub pull."""
    for runs in _values(doc, "runs"):
        for image in _values(runs, "image"):
            yield image, True
    for jobs in _values(doc, "jobs"):
        for _, job in _entries(jobs):
            for container in _values(job, "container"):
                if isinstance(container, yaml.MappingNode):
                    for image in _values(container, "image"):
                        yield image, False
                else:
                    yield container, False
            for services in _values(job, "services"):
                for _, service in _entries(services):
                    for image in _values(service, "image"):
                        yield image, False


def check_file(path: Path, in_templates: bool) -> tuple[list[tuple[int, str]], list[str]]:
    """Return ([(line, violation)], [local refs]) for one workflow or action file."""
    try:
        docs = list(yaml.compose_all(path.read_text(encoding="utf-8"), Loader=yaml.SafeLoader))
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        mark = getattr(exc, "problem_mark", None)
        return [(mark.line + 1 if mark else 1, f"does not parse as YAML -- {' '.join(str(exc).split())}")], []
    findings: set[tuple[int, str]] = set()
    local_refs: list[str] = []
    for doc in docs:
        for key_node, value_node in _uses_entries(doc):
            line = key_node.start_mark.line + 1
            ref = _text(value_node)
            if ref is None:
                findings.add((line, "uses: value is not a plain string"))
                continue
            if ref.startswith(("./", "../")):
                local_refs.append(ref)
            reason = check_ref(ref, in_templates)
            if reason:
                findings.add((line, f"uses: {ref} -- {reason}"))
        for node, docker_action in _image_nodes(doc):
            line = node.start_mark.line + 1
            image = _text(node)
            if image is None:
                if not (isinstance(node, yaml.ScalarNode) and node.tag == NULL_TAG):
                    findings.add((line, "image: value is not a plain string"))
                continue
            reason = check_image(image, docker_action)
            if reason:
                findings.add((line, f"image: {image} -- {reason}"))
    return sorted(findings), local_refs


def local_targets(root: Path, ref: str) -> list[Path]:
    """Return the files in this repo that a local `uses:` ref executes."""
    candidates = [ref]
    if ref.startswith(ORG_CI_PREFIX):
        candidates.append("./" + ref[len(ORG_CI_PREFIX):])
    targets: list[Path] = []
    for candidate in candidates:
        target = Path(os.path.normpath(root / candidate))
        if not target.is_relative_to(root):
            continue
        if target.is_dir():
            targets += [target / name for name in ACTION_FILES if (target / name).is_file()]
        elif target.suffix in (".yml", ".yaml") and target.is_file():
            targets.append(target)
    return targets


def main(root: Path) -> int:
    root = root.resolve()
    pending = deque(sorted({path for pattern in SCAN_GLOBS for path in root.glob(pattern) if path.is_file()}))
    if not pending:
        print(f"SHA-pin check FAILED: no workflow or action files found under {root}.")
        return 1
    scanned: set[Path] = set()
    violations: list[str] = []
    while pending:
        path = pending.popleft()
        if path in scanned:
            continue
        scanned.add(path)
        rel = path.relative_to(root)
        findings, local_refs = check_file(path, rel.parts[0] == TEMPLATES_DIR)
        violations += [f"{rel}:{line}: {message}" for line, message in findings]
        for ref in local_refs:
            pending.extend(local_targets(root, ref))
    if violations:
        print("SHA-pin policy violations:")
        for v in violations:
            print(f"  {v}")
        print(f"{len(violations)} violation(s). Pin every third-party "
              "action to a full commit SHA.")
        return 1
    print(f"SHA-pin check OK: all uses: refs in {len(scanned)} files are "
          "SHA-pinned, local, or deliberate placeholders.")
    return 0


if __name__ == "__main__":
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path.cwd()
    sys.exit(main(root))
