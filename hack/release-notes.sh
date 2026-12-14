#!/usr/bin/env bash
# Release notes for the chart version on HEAD: hub SHA and rule file changes.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib.sh
source "$ROOT/hack/lib.sh"
cd "$ROOT"
load_versions "$ROOT/versions.env"

printf 'Hub `%s`\n\n' "$HUB_SHA"
printf 'https://github.com/crowdsecurity/hub/commit/%s\n\n' "$HUB_SHA"

prev="$(git tag -l 'kubewaf-crowdsec-*' | sed 's/^kubewaf-crowdsec-//' | sort -V | tail -n 1 || true)"
if [[ -z "$prev" ]]; then
  count="$(find charts/kubewaf-crowdsec/files -name '*.yaml' | wc -l | tr -d ' ')"
  printf 'Initial release. %s rule files.\n' "$count"
  exit 0
fi

git diff --name-status "kubewaf-crowdsec-${prev}" HEAD -- charts/kubewaf-crowdsec/files |
  python3 "$ROOT/hack/format_rules.py"
