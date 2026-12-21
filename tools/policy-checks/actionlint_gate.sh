#!/usr/bin/env bash
# actionlint gate (CONTRIBUTING: workflow YAML must be actionlint-clean).
#
# Lints .github/workflows/ and workflow-templates/ and fails on every
# actionlint finding EXCEPT the known false positive for the
# `job.workflow_sha` / `job.workflow_repository` / `job.workflow_ref`
# contexts: GitHub documents them for a reusable workflow checking out its
# own repository, but actionlint's context schema (through 1.7.12) does not
# know them yet, and its `ignore:` config entry is not honoured for
# expression errors (see .github/actionlint.yaml). This script is the
# honoured filter. It reads actionlint's JSON output and suppresses a
# finding only when its kind is `expression` and its message is that
# undefined-property error on the `job` context type; the file path is
# never part of the match.
#
# Requires jq. Usage: actionlint_gate.sh [path-to-actionlint] [repo-root]
set -euo pipefail

bin="${1:-actionlint}"
root="${2:-.}"

shopt -s nullglob
files=(
  "$root"/.github/workflows/*.yml "$root"/.github/workflows/*.yaml
  "$root"/workflow-templates/*.yml "$root"/workflow-templates/*.yaml
)
shopt -u nullglob
if [ "${#files[@]}" -eq 0 ]; then
  echo "actionlint: no workflow files found under ${root}/.github/workflows or ${root}/workflow-templates." >&2
  exit 1
fi

# The `job` context is the object type that has `container: {id; network}`.
noise='def noise: .kind == "expression" and (.message | test("^property \"workflow_(sha|repository|ref)\" is not defined in object type \\{[^{}]*\\bcontainer: \\{id: string; network: string\\}"));'

# actionlint exits 0 when clean and 1 when it reports findings; anything
# else means it did not lint.
rc=0
raw="$("$bin" -format '{{json .}}' "${files[@]}")" || rc=$?
if [ "$rc" -gt 1 ]; then
  echo "actionlint: the linter did not run to completion (exit ${rc})." >&2
  exit 1
fi

findings="$(jq -s 'add // []' <<<"$raw")"
total="$(jq 'length' <<<"$findings")"
suppressed="$(jq "$noise"' map(select(noise)) | length' <<<"$findings")"
real="$(jq -r "$noise"' .[] | select(noise | not) | "\(.filepath):\(.line):\(.column): \(.message) [\(.kind)]"' <<<"$findings")"

if [ "$rc" -eq 1 ] && [ "$total" -eq 0 ]; then
  echo "actionlint: the linter exited 1 but reported no findings." >&2
  exit 1
fi

real_count=$((total - suppressed))
if [ "$real_count" -gt 0 ]; then
  printf '%s\n' "$real"
  echo "actionlint: ${real_count} finding(s) (plus ${suppressed} known workflow_sha false positive(s) filtered)." >&2
  exit 1
fi
echo "actionlint OK: no findings in ${#files[@]} file(s) (${suppressed} known workflow_sha/workflow_repository false positive(s) filtered)."
