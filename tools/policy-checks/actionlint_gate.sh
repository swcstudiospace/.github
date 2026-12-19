#!/usr/bin/env bash
# actionlint gate (CONTRIBUTING: workflow YAML must be actionlint-clean).
#
# Fails on every actionlint finding EXCEPT the known false positive for the
# `job.workflow_sha` / `job.workflow_repository` / `job.workflow_ref`
# contexts: GitHub documents them for a reusable workflow checking out its
# own repository, but actionlint's context schema (through 1.7.12) does not
# know them yet, and its `ignore:` config entry is not honoured for
# expression errors (see .github/actionlint.yaml). This script is the
# honoured filter. Usage: actionlint_gate.sh [path-to-actionlint]
set -euo pipefail

bin="${1:-actionlint}"
noise='property "workflow_(sha|repository|ref)" is not defined in object type'
# shellcheck disable=SC2016  # Go template for actionlint, not a shell expansion
format='{{range $err := .}}{{$err.Filepath}}:{{$err.Line}}:{{$err.Column}}: {{$err.Message}} [{{$err.Kind}}]
{{end}}'

# actionlint exits 1 when it reports findings; the filter decides the verdict.
all="$("$bin" -format "$format" 2>&1 || true)"
real="$(printf '%s\n' "$all" | grep -Ev "$noise" | grep -v '^$' || true)"
suppressed="$(printf '%s\n' "$all" | grep -Ec "$noise" || true)"

if [ -n "$real" ]; then
  printf '%s\n' "$real"
  echo "actionlint: $(printf '%s\n' "$real" | wc -l | tr -d ' ') finding(s) (plus ${suppressed} known workflow_sha false positive(s) filtered)." >&2
  exit 1
fi
echo "actionlint OK: no findings (${suppressed} known workflow_sha/workflow_repository false positive(s) filtered)."
