#!/usr/bin/env python3
"""Per-file inventory for this repository. Run from the repository root:

    python3 .planning/baseline/inventory_csv.py

Writes .planning/baseline/inventory.csv and prints the totals INVENTORY.md cites.
"""
import csv
import glob
import re

import yaml

PIN = re.compile(r"@[0-9a-f]{40}$")
PLACEHOLDER = "REPLACE-WITH-ORG-CI-RELEASE-SHA"
SOURCES = [
    ("workflow", ".github/workflows/*.yml"),
    ("workflow-template", "workflow-templates/*.yml"),
    ("composite", "actions/*/action.yml"),
    ("composite-mirror", ".github/actions/*/action.yml"),
]
FIELDS = ["path", "kind", "triggers", "workflow_call", "concurrency", "top_permissions",
          "jobs_missing_timeout", "uses_total", "pinned", "local", "placeholder", "unpinned"]


def collect_uses(node, found):
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "uses" and isinstance(value, str):
                found.append(value)
            else:
                collect_uses(value, found)
    elif isinstance(node, list):
        for item in node:
            collect_uses(item, found)
    return found


def classify(ref):
    if ref.startswith("./"):
        return "local"
    if PLACEHOLDER in ref:
        return "placeholder"
    if PIN.search(ref):
        return "pinned"
    return "unpinned"


def main():
    rows = []
    for kind, pattern in SOURCES:
        for path in sorted(glob.glob(pattern)):
            with open(path, encoding="utf-8") as handle:
                doc = yaml.safe_load(handle) or {}
            on = doc.get("on", doc.get(True))
            triggers = " ".join(sorted(str(k) for k in on)) if isinstance(on, dict) else str(on or "")
            jobs = doc.get("jobs") or {}
            missing_timeout = sum(
                1 for job in jobs.values()
                if isinstance(job, dict) and "uses" not in job and "timeout-minutes" not in job
            )
            refs = collect_uses(doc, [])
            counts = {"pinned": 0, "local": 0, "placeholder": 0, "unpinned": 0}
            for ref in refs:
                counts[classify(ref)] += 1
            rows.append({
                "path": path,
                "kind": kind,
                "triggers": triggers,
                "workflow_call": "workflow_call" in triggers.split(),
                "concurrency": "concurrency" in doc,
                "top_permissions": "permissions" in doc,
                "jobs_missing_timeout": missing_timeout,
                "uses_total": len(refs),
                **counts,
            })
    with open(".planning/baseline/inventory.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    workflows = [r for r in rows if r["kind"] == "workflow"]
    print("files", len(rows), "workflows", len(workflows),
          "templates", sum(r["kind"] == "workflow-template" for r in rows),
          "composites", sum(r["kind"] == "composite" for r in rows),
          "mirrors", sum(r["kind"] == "composite-mirror" for r in rows))
    print("workflow_call", sum(r["workflow_call"] for r in workflows), "of", len(workflows))
    print("concurrency", sum(r["concurrency"] for r in rows), "of", len(rows))
    print("top_permissions", sum(r["top_permissions"] for r in workflows), "of", len(workflows))
    print("jobs_missing_timeout", sum(r["jobs_missing_timeout"] for r in rows))
    for key in ("uses_total", "pinned", "local", "placeholder", "unpinned"):
        print(key, sum(r[key] for r in rows))


if __name__ == "__main__":
    main()
