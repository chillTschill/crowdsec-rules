#!/usr/bin/env bash
# Shared helpers for generate, hub update, and release notes.
set -euo pipefail

die() {
  printf '%s\n' "$*" >&2
  exit 1
}

# Load KEY=VALUE from versions.env. Variables already set in the environment win.
load_versions() {
  local file=$1 line key val
  [[ -f "$file" ]] || die "missing $file"
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ "$line" =~ ^[A-Z0-9_]+= ]] || continue
    key=${line%%=*}
    val=${line#*=}
    if [[ -z "${!key+x}" ]]; then
      printf -v "$key" '%s' "$val"
      export "$key"
    fi
  done <"$file"
}

resolve_kubewaf_commit() {
  local ver=$1 short full
  # Pseudo-versions end in .<timestamp>-<12 hex>, for both vX.Y.Z-0.ts-commit and vX.Y.Z-pre.0.ts-commit.
  if [[ "$ver" =~ ^v[0-9]+\.[0-9]+\.[0-9].*\.[0-9]{14}-([0-9a-f]{12})$ ]]; then
    short=${BASH_REMATCH[1]}
    local args=(-fsSL -H "Accept: application/vnd.github+json")
    if [[ -n "${GITHUB_TOKEN:-}${GH_TOKEN:-}" ]]; then
      args+=(-H "Authorization: Bearer ${GITHUB_TOKEN:-${GH_TOKEN}}")
    fi
    full="$(curl "${args[@]}" "https://api.github.com/repos/kubewaf-io/kubewaf/commits/${short}" |
      python3 -c 'import json,sys
d=json.load(sys.stdin)
sha=d.get("sha")
if not isinstance(sha, str) or len(sha)!=40:
    sys.stderr.write("GitHub commit lookup failed: "+json.dumps(d)[:400]+"\n")
    sys.exit(1)
print(sha)')"
    printf '%s\n' "$full"
    return
  fi
  if [[ ! "$ver" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([-.+][0-9A-Za-z.]+)?$ ]]; then
    die "CSC_CONVERT_VERSION is not a tag or a Go pseudo-version: $ver"
  fi
  local dest
  dest="$(mktemp -d)"
  git init -q "$dest"
  git -C "$dest" remote add origin https://github.com/kubewaf-io/kubewaf.git
  git -C "$dest" fetch --depth 1 -q origin "refs/tags/${ver}"
  git -C "$dest" rev-parse "FETCH_HEAD^{commit}"
  rm -rf "$dest"
}

fetch_git() {
  local url=$1 rev=$2 dest=$3
  git init -q "$dest"
  git -C "$dest" remote add origin "$url"
  git -C "$dest" fetch --depth 1 -q origin "$rev"
  git -C "$dest" checkout --detach -q FETCH_HEAD
}

fetch_kubewaf() {
  local ver=$1 dest=$2 rev
  if [[ -n "${KUBEWAF_REF:-}" ]]; then
    [[ "$KUBEWAF_REF" =~ ^[0-9a-f]{40}$ ]] || die "KUBEWAF_REF must be a 40-character commit"
    rev=$KUBEWAF_REF
  else
    rev="$(resolve_kubewaf_commit "$ver")"
  fi
  fetch_git https://github.com/kubewaf-io/kubewaf.git "$rev" "$dest"
  printf 'kubewaf %s\n' "$(git -C "$dest" rev-parse HEAD)" >&2
}
