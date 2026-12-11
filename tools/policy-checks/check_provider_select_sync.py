#!/usr/bin/env python3
"""Drift check for the duplicated provider-select action (Wave 3).

Wave 1 forensic found `provider-select` byte-identical in two places:
  actions/provider-select/          (consumed by callers via .org-ci)
  .github/actions/provider-select/  (repo-local copy)
Nothing kept them in sync. This check fails when the two trees differ in
file set or in any file's bytes.

Dedup is deliberately NOT done here: which copy survives is a
caller-migration decision for a later wave (recorded on SPE-47674).
Until then, both copies stay and this check keeps them honest.

Exit 0 = in sync. Exit 1 = drift (details on stdout).
"""
import hashlib
import sys
from pathlib import Path

LEFT = Path("actions/provider-select")
RIGHT = Path(".github/actions/provider-select")


def tree_hashes(base: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not base.is_dir():
        return out
    for p in sorted(base.rglob("*")):
        if p.is_file():
            out[str(p.relative_to(base))] = hashlib.md5(p.read_bytes()).hexdigest()
    return out


def main(root: Path) -> int:
    left = tree_hashes(root / LEFT)
    right = tree_hashes(root / RIGHT)
    problems: list[str] = []
    if not left:
        problems.append(f"{LEFT} missing or empty")
    if not right:
        problems.append(f"{RIGHT} missing or empty")
    for rel in sorted(set(left) | set(right)):
        if rel not in left:
            problems.append(f"only in {RIGHT}: {rel}")
        elif rel not in right:
            problems.append(f"only in {LEFT}: {rel}")
        elif left[rel] != right[rel]:
            problems.append(f"content differs: {rel}")
    if problems:
        print("provider-select drift detected:")
        for p in problems:
            print(f"  {p}")
        return 1
    print(f"provider-select copies in sync ({len(left)} files, byte-identical).")
    return 0


if __name__ == "__main__":
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path.cwd()
    sys.exit(main(root))
