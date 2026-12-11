#!/usr/bin/env python3
"""SHA-pin policy guard for this repo (SPE-47674, Wave 3).

Settled policy (Ove, q3): every third-party `uses:` reference must be
pinned to a full 40-hex commit SHA; a mutable tag or branch fails the
check. This is the in-repo, fail-on-violation companion to the org-level
supply-chain-pin-audit reusable (which is report-first by default) and to
the OPA W-R1 rule in policy-as-code-check.

Allowed without a SHA:
  - local actions: refs starting with ./ or ../ (including ./.org-ci/...
    paths used by callers of this repo's reusables)
  - the deliberate template placeholders containing
    REPLACE-WITH-ORG-CI-RELEASE-SHA in workflow-templates/
  - docker:// refs pinned by sha256 digest

Scans: .github/workflows/*.yml, workflow-templates/*.yml,
actions/**/action.yml, .github/actions/**/action.yml.

Exit 0 = no violations. Exit 1 = violations (table on stdout).
"""
import re
import sys
from pathlib import Path

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
USES_RE = re.compile(r"^\s*-?\s*['\"]?uses['\"]?\s*:\s*['\"]?([^'\"\s#]+)['\"]?")
PLACEHOLDER = "REPLACE-WITH-ORG-CI-RELEASE-SHA"

SCAN_GLOBS = [
    ".github/workflows/*.yml",
    ".github/workflows/*.yaml",
    "workflow-templates/*.yml",
    "workflow-templates/*.yaml",
    "actions/**/action.yml",
    "actions/**/action.yaml",
    ".github/actions/**/action.yml",
    ".github/actions/**/action.yaml",
]


def check_ref(ref: str, in_templates: bool = False) -> str | None:
    """Return a violation reason, or None if the ref is acceptable."""
    if ref.startswith("./") or ref.startswith("../"):
        return None  # local action
    if PLACEHOLDER in ref:
        # The placeholder exemption applies ONLY inside workflow-templates/
        # (review finding F-4 on PR #42): anywhere else it would let a real
        # workflow bypass the pin guard with a mutable ref.
        if in_templates:
            return None  # deliberate template placeholder
        return "template placeholder ref outside workflow-templates/"
    if ref.startswith("docker://"):
        if re.search(r"@sha256:[0-9a-f]{64}$", ref):
            return None
        return "docker ref not pinned by a full 64-hex sha256 digest"
    if "@" not in ref:
        return "no @ref at all (implicit default branch)"
    _, _, pinned = ref.rpartition("@")
    if SHA_RE.match(pinned):
        return None
    return f"ref '{pinned}' is not a full 40-hex commit SHA"


def main(root: Path) -> int:
    violations: list[str] = []
    files: set[Path] = set()
    for pattern in SCAN_GLOBS:
        files.update(root.glob(pattern))
    for path in sorted(files):
        for lineno, line in enumerate(
            path.read_text(encoding="utf-8").splitlines(), start=1
        ):
            m = USES_RE.match(line)
            if not m:
                continue
            ref = m.group(1)
            in_templates = "workflow-templates" in path.relative_to(root).parts
            reason = check_ref(ref, in_templates)
            if reason:
                violations.append(
                    f"{path.relative_to(root)}:{lineno}: uses: {ref} -- {reason}"
                )
    if violations:
        print("SHA-pin policy violations:")
        for v in violations:
            print(f"  {v}")
        print(f"{len(violations)} violation(s). Pin every third-party "
              "action to a full commit SHA.")
        return 1
    print(f"SHA-pin check OK: all uses: refs in {len(files)} files are "
          "SHA-pinned, local, or deliberate placeholders.")
    return 0


if __name__ == "__main__":
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path.cwd()
    sys.exit(main(root))
