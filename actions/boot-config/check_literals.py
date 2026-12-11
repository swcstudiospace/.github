#!/usr/bin/env python3
"""Grep proof for literal migration (Wave 3, config platform).

Literals marked "owned-by-config-now" in config/README.md must not
reappear as hard-coded values in the boot-config action's own code: the
resolver reads every value from config/*.json (zero defaults). This
script fails (exit 2) if any migrated-now literal is found in the
in-scope files.

In scope: actions/boot-config/*.py except this script (it must name
the literals to search for) and except tests/ (fixtures are copies of
config trees and test expectations, not boot code).
Out of scope by design: config/*.json (the owner), config/README.md
(the migration table names each literal to map it), muse-review.yml
and the ultrathink driver (their literals migrate with U3 / driver
work -- see the migration table in config/README.md).
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent

MIGRATED_NOW = [
    "muse-ember-1.1",
    "qwen4-max",
    "meta/muse-ember-1.1:free",
    "290ceaff0723dd32836c9f8797a2c956b6ffad6c",
    "ubuntu-24.04",
    "ultrathink-muse-review-",
    "ultrathink-qwen-",
    "ultrathink-omp-",
    "/gsd-poteto",
    ".muse/repro-plan.json",
    ".ultrathink/kb",
    "600000",
    "300000",
    "3600000",
]


def main():
    failures = []
    for path in sorted(HERE.glob("*.py")):
        if path.name == Path(__file__).name:
            continue
        text = path.read_text(encoding="utf-8")
        for literal in MIGRATED_NOW:
            if literal in text:
                failures.append(f"{path.name}: migrated-now literal "
                                f"{literal!r} still hard-coded outside config/")
    if failures:
        for line in failures:
            print(f"check_literals: FAIL: {line}", file=sys.stderr)
        return 2
    print(f"check_literals: OK -- none of {len(MIGRATED_NOW)} migrated-now "
          f"literals appear in actions/boot-config/*.py (config/ is the "
          f"single owner)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
