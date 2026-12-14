#!/usr/bin/env bash
# Regenerate against the hub's latest main commit.
# No generated change: exit 0 and write NO_CHANGE to .git/hub-update-status.
# A change: bump the chart patch version, commit, write CHANGED and a PR body.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib.sh
source "$ROOT/hack/lib.sh"
cd "$ROOT"
load_versions "$ROOT/versions.env"

status_file="$ROOT/.git/hub-update-status"
body_file="$ROOT/.git/hub-update-body.md"
rm -f "$status_file" "$body_file"

new="$(git ls-remote https://github.com/crowdsecurity/hub.git refs/heads/main | awk '{print $1}')"
[[ "$new" =~ ^[0-9a-f]{40}$ ]] || die "could not resolve crowdsecurity/hub main"
printf 'hub main %s (pinned %s)\n' "$new" "$HUB_SHA" >&2

export HUB_SHA="$new"
"$ROOT/hack/generate.sh"

changed=0
if [[ -n "$(git status --porcelain -- charts/kubewaf-crowdsec/files charts/kubewaf-crowdsec/groups.yaml test/e2e/probes.tsv test/e2e/policies)" ]]; then
  changed=1
fi
skip_old="$(git show HEAD:charts/kubewaf-crowdsec/skip.txt | tail -n +2)"
skip_new="$(tail -n +2 charts/kubewaf-crowdsec/skip.txt)"
if [[ "$skip_old" != "$skip_new" ]]; then
  changed=1
fi

if [[ "$changed" -eq 0 ]]; then
  git checkout -- charts/kubewaf-crowdsec test/e2e/probes.tsv test/e2e/policies
  git clean -fd -- charts/kubewaf-crowdsec/files test/e2e/policies >/dev/null
  printf 'NO_CHANGE\n' >"$status_file"
  printf 'no chart changes\n' >&2
  exit 0
fi

python3 - "$ROOT/versions.env" "$new" <<'PY'
import pathlib, re, sys
path, sha = sys.argv[1:]
file = pathlib.Path(path)
text, n = re.subn(r"(?m)^HUB_SHA=.*$", "HUB_SHA=" + sha, file.read_text(), count=1)
if n != 1:
    sys.exit("versions.env has no HUB_SHA assignment")
file.write_text(text)
PY

ver="$(python3 - "$ROOT/charts/kubewaf-crowdsec/Chart.yaml" <<'PY'
import pathlib, re, sys
file = pathlib.Path(sys.argv[1])
text = file.read_text()
match = re.search(r"(?m)^version:\s*(\d+)\.(\d+)\.(\d+)\s*$", text)
if not match:
    sys.exit("chart version is not X.Y.Z")
major, minor, patch = (int(part) for part in match.groups())
new = f"{major}.{minor}.{patch + 1}"
text, n1 = re.subn(r"(?m)^version:\s*\d+\.\d+\.\d+\s*$", f"version: {new}", text, count=1)
text, n2 = re.subn(r'(?m)^appVersion:\s*".*"\s*$', f'appVersion: "{new}"', text, count=1)
if n1 != 1 or n2 != 1:
    sys.exit("could not bump chart version")
file.write_text(text)
print(new)
PY
)"

{
  printf 'Hub `%s`\n\n' "$new"
  printf 'https://github.com/crowdsecurity/hub/commit/%s\n\n' "$new"
  printf 'Chart `%s`\n\n' "$ver"
  {
    git diff --name-status HEAD -- charts/kubewaf-crowdsec/files
    git ls-files --others --exclude-standard -- charts/kubewaf-crowdsec/files | sed 's/^/A\t/'
  } | python3 "$ROOT/hack/format_rules.py"
  if [[ "$skip_old" != "$skip_new" ]] || [[ -n "$(git status --porcelain -- test/e2e/probes.tsv test/e2e/policies)" ]]; then
    printf 'skip.txt or the e2e probes changed.\n'
  fi
} >"$body_file"

git add -A -- versions.env charts/kubewaf-crowdsec test/e2e/probes.tsv test/e2e/policies
git commit -m "chore: update CrowdSec hub to ${new:0:12}" -m "Hub ${new}."
printf 'CHANGED\n' >"$status_file"
printf 'chart %s for hub %s\n' "$ver" "$new" >&2
