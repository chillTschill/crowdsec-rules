#!/usr/bin/env bash
# Regenerate the chart from HUB_SHA with the pinned csc-convert.
# crowdsecurity/crs and crowdsecurity/crs-4.31 stay out: do not pass --include-crs.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib.sh
source "$ROOT/hack/lib.sh"
cd "$ROOT"
load_versions "$ROOT/versions.env"

[[ "${HUB_SHA:-}" =~ ^[0-9a-f]{40}$ ]] || die "HUB_SHA must be 40 hex characters"
[[ -n "${CSC_CONVERT_VERSION:-}" ]] || die "CSC_CONVERT_VERSION is empty"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

hub="$tmp/hub"
fetch_git https://github.com/crowdsecurity/hub.git "$HUB_SHA" "$hub"
[[ -d "$hub/appsec-rules/crowdsecurity" ]] || die "hub checkout has no appsec-rules/crowdsecurity"
[[ -d "$hub/.appsec-tests" ]] || die "hub checkout has no .appsec-tests"

moddir="$(go mod download -json "github.com/kubewaf-io/kubewaf@${CSC_CONVERT_VERSION}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["Dir"])')"
data_dir="$moddir/internal/crowdsec/hubload/testdata/hub-data"
[[ -d "$data_dir" ]] || die "kubewaf ${CSC_CONVERT_VERSION} has no hub-data testdata"

files="$ROOT/charts/kubewaf-crowdsec/files"
mkdir -p "$files"
go run "github.com/kubewaf-io/kubewaf/cmd/csc-convert@${CSC_CONVERT_VERSION}" \
  --allowed-namespaces Same \
  --output "$files" \
  --data-dir "$data_dir" \
  "$hub/appsec-rules/crowdsecurity"

if [[ -e "$files/crowdsecurity-crs.yaml" || -e "$files/crowdsecurity-crs-4-31.yaml" ]]; then
  die "CRS collections were written. csc-convert must run without --include-crs"
fi

# crowdsecgen reads testdata next to its source. Copy the module out of the
# cache (those files are read-only) and point it at this hub checkout.
# v0.3.0-beta.1 dropped hubload/emit.go and test/e2e/.../crowdsecgen when the
# chart left kubeWAF. Put that probe writer back on the copy.
kw="$tmp/kubewaf"
cp -a "$moddir/." "$kw/"
chmod -R u+w "$kw"
cp "$ROOT/hack/crowdsecgen/emit.go" "$kw/internal/crowdsec/hubload/emit.go"
mkdir -p "$kw/test/e2e/v1alpha1/crowdsecgen"
cp "$ROOT/hack/crowdsecgen/main.go" "$kw/test/e2e/v1alpha1/crowdsecgen/main.go"
rules="$kw/internal/crowdsec/hubload/testdata/hub/appsec-rules/crowdsecurity"
rm -rf "$rules"
mkdir -p "$rules"
cp -a "$hub/appsec-rules/crowdsecurity/." "$rules/"
tests="$kw/internal/crowdsec/hubload/testdata/hub/appsec-tests"
rm -rf "$tests"
mkdir -p "$tests"
cp -a "$hub/.appsec-tests/." "$tests/"

rm -rf "$ROOT/test/e2e/policies" "$ROOT/test/e2e/probes.tsv"
(
  cd "$kw"
  go run ./test/e2e/v1alpha1/crowdsecgen \
    -skip "$ROOT/charts/kubewaf-crowdsec/skip.txt" \
    -out "$ROOT/test/e2e"
)

python3 - "$ROOT/charts/kubewaf-crowdsec/skip.txt" "$HUB_SHA" <<'PY'
import pathlib, sys
path, sha = sys.argv[1:]
file = pathlib.Path(path)
lines = file.read_text().splitlines(True)
if not lines:
    sys.exit("skip.txt is empty")
lines[0] = f"# hub {sha}. Collections that fail admission or match a plain GET /.\n"
file.write_text("".join(lines))
PY

python3 - "$ROOT/charts/kubewaf-crowdsec/Chart.yaml" "$HUB_SHA" <<'PY'
import pathlib, re, sys
path, sha = sys.argv[1:]
file = pathlib.Path(path)
text = file.read_text()
text, n1 = re.subn(
    r"(?m)^(  kubewaf\.io/hub-commit: )[0-9a-f]{40}\s*$",
    r"\g<1>" + sha,
    text,
    count=1,
)
text, n2 = re.subn(
    r"https://github.com/crowdsecurity/hub/tree/[0-9a-f]{40}/",
    "https://github.com/crowdsecurity/hub/tree/" + sha + "/",
    text,
    count=1,
)
if n1 != 1 or n2 != 1:
    sys.exit(f"Chart.yaml hub pin not stamped (annotation={n1}, source={n2})")
file.write_text(text)
PY

python3 "$ROOT/hack/rulesets.py"

probes="$(wc -l <"$ROOT/test/e2e/probes.tsv" | tr -d ' ')"
rules_n="$(find "$files" -name '*.yaml' | wc -l | tr -d ' ')"
printf 'generated %s rule files, %s probes\n' "$rules_n" "$probes"
[[ "$rules_n" -gt 0 && "$probes" -gt 0 ]] || die "generator produced no rules or probes"
