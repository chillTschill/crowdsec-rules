#!/usr/bin/env bash
# Kind e2e for the kubewaf-crowdsec chart.
# Installs Envoy Gateway and kubeWAF, installs this chart, and probes every
# row in probes.tsv. Each batch is its own RuleSet and Blocking WAFPolicy
# (60 collections). A matching request must be 403. GET / must be 200 while
# that policy is attached. Before the probes, one curated RuleSet must resolve
# on Gateway eg.
#
# KUBEWAF_SOURCE=release installs KUBEWAF_CHART_OCI at KUBEWAF_CHART_VERSION.
# An empty version uses the latest kubeWAF GitHub release.
# KUBEWAF_SOURCE=ref builds CSC_CONVERT_VERSION (or KUBEWAF_REF) and installs
# charts/kubewaf from that tree. test/e2e/platform-envoyproxy.yaml is the Envoy
# config applied here; it has to match the kubeWAF build under test.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
# shellcheck source=../../hack/lib.sh
source "$ROOT/hack/lib.sh"
load_versions "$ROOT/versions.env"

mkdir -p "$ROOT/bin"
CLUSTER="${KIND_CLUSTER:-crowdsec-rules}"
NODE_IMAGE="${KIND_NODE_IMAGE:-kindest/node:${KIND_NODE_VERSION}}"
KEEP="${E2E_KEEP:-false}"
PLATFORM="$ROOT/test/e2e/platform-envoyproxy.yaml"

log() { printf '== %s\n' "$*"; }

# Delete the WAFPolicy while its RuleSet still exists. The validating webhook
# rejects a finalizer update once the RuleSet is gone, and the policy then
# stays forever. The RuleSet goes second.
delete_batch() {
  local name="$1"
  log "delete $name"
  if ! kubectl delete wafpolicy "$name" -n default --wait=true --timeout=90s; then
    kubectl delete envoyextensionpolicy "kubewaf-p-${name}" -n default --ignore-not-found --wait=false || true
    kubectl patch wafpolicy "$name" -n default --type=merge -p '{"metadata":{"finalizers":[]}}' || true
    kubectl delete wafpolicy "$name" -n default --ignore-not-found --wait=true --timeout=20s || true
  fi
  kubectl delete ruleset "$name" -n default --ignore-not-found --wait=true --timeout=30s || true
}

die() {
  printf 'FAIL: %s\n' "$*" >&2
  kubectl get crowdseccollection,wafpolicy,ruleset,secrule -n default 2>/dev/null || true
  kubectl describe envoypatchpolicy keep-dot-segments -n default 2>/dev/null || true
  kubectl get pods -A -o wide 2>/dev/null || true
  kubectl logs -n kubewaf-system -l app.kubernetes.io/name=kubewaf --tail=120 2>/dev/null || true
  kubectl logs -n envoy-gateway-system -l gateway.envoyproxy.io/owning-gateway-name=eg -c envoy --tail=40 2>/dev/null || true
  exit 1
}

cleanup() {
  if [[ "$KEEP" != "true" ]]; then
    kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

need() { command -v "$1" >/dev/null || die "missing $1"; }
need docker
need kind
need kubectl
need helm
need curl
need python3
[[ "$KUBEWAF_SOURCE" == "ref" || "$KUBEWAF_SOURCE" == "release" ]] || die "KUBEWAF_SOURCE must be ref or release"
if [[ "$KUBEWAF_SOURCE" == "ref" ]]; then
  need go
fi
[[ -f "$ROOT/test/e2e/probes.tsv" ]] || die "missing test/e2e/probes.tsv (run make crowdsec-chart)"

ENVOY_IMAGE="$(sed -n 's/.*image: \(docker.io\/envoyproxy\/envoy:[^[:space:]]*\).*/\1/p' "$PLATFORM" | head -n 1)"
COMPOSER_TAG="$(sed -n 's/.*image: composer-cp:\([^[:space:]]*\).*/\1/p' "$PLATFORM" | head -n 1)"
[[ -n "$ENVOY_IMAGE" && -n "$COMPOSER_TAG" ]] || die "platform-envoyproxy.yaml is missing envoy or composer-cp images"

log "kind cluster $CLUSTER on $NODE_IMAGE (kubeWAF source $KUBEWAF_SOURCE)"
# nftables: this kernel has no xt_statistic, so kube-proxy iptables never
# programs ClusterIP. Kind on GitHub-hosted runners uses the same mode.
if ! kind get clusters | grep -qx "$CLUSTER"; then
  cat >"$ROOT/bin/kind.yaml" <<EOF
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  kubeProxyMode: nftables
nodes:
  - role: control-plane
    image: ${NODE_IMAGE}
EOF
  kind create cluster --name "$CLUSTER" --config "$ROOT/bin/kind.yaml"
fi
kubectl config use-context "kind-$CLUSTER"

load() {
  local img="$1"
  docker pull --platform linux/amd64 "$img" || docker pull "$img"
  python3 "$ROOT/test/e2e/load_image.py" "$img" "$CLUSTER"
}

if [[ "$KUBEWAF_SOURCE" == "ref" ]]; then
  kw="$ROOT/bin/kubewaf-src"
  rm -rf "$kw"
  fetch_kubewaf "$CSC_CONVERT_VERSION" "$kw"
  log "build kubeWAF operator from $(git -C "$kw" rev-parse HEAD)"
  stage="$ROOT/bin/operator-image"
  rm -rf "$stage"
  mkdir -p "$stage"
  CGO_ENABLED=0 GOOS=linux GOARCH="$(go env GOARCH)" go build -C "$kw" -o "$stage/operator" ./cmd/operator
  docker build -t "kubewaf-operator:e2e" -f "$kw/Dockerfile.operator" "$stage"
  python3 "$ROOT/test/e2e/load_image.py" "kubewaf-operator:e2e" "$CLUSTER"
fi

cat >"$ROOT/bin/Dockerfile.composer-cp" <<EOF
FROM ghcr.io/tetratelabs/built-on-envoy/composer:${COMPOSER_TAG} AS src
FROM busybox:1.36
COPY --from=src /libcomposer.so /libcomposer.so
ENTRYPOINT ["cp", "/libcomposer.so", "/modules/libcomposer.so"]
EOF
mkdir -p "$ROOT/bin/empty"
docker build -t "composer-cp:${COMPOSER_TAG}" -f "$ROOT/bin/Dockerfile.composer-cp" "$ROOT/bin/empty"
python3 "$ROOT/test/e2e/load_image.py" "composer-cp:${COMPOSER_TAG}" "$CLUSTER"
load "docker.io/envoyproxy/gateway:${EG_VERSION}"
load "$ENVOY_IMAGE"

log "install Envoy Gateway ${EG_VERSION}"
helm upgrade --install eg oci://docker.io/envoyproxy/gateway-helm \
  --version "$EG_VERSION" --namespace envoy-gateway-system --create-namespace \
  --wait --timeout 10m

log "enable EnvoyPatchPolicy"
eg_cfg="$ROOT/bin/envoy-gateway.yaml"
kubectl get configmap envoy-gateway-config -n envoy-gateway-system \
  -o jsonpath='{.data.envoy-gateway\.yaml}' >"$eg_cfg"
if ! grep -q 'enableEnvoyPatchPolicy: true' "$eg_cfg"; then
  printf '\nextensionApis:\n  enableEnvoyPatchPolicy: true\n' >>"$eg_cfg"
fi
kubectl create configmap envoy-gateway-config -n envoy-gateway-system \
  --from-file=envoy-gateway.yaml="$eg_cfg" --dry-run=client -o yaml | kubectl apply -f -
kubectl rollout restart deployment/envoy-gateway -n envoy-gateway-system
kubectl rollout status deployment/envoy-gateway -n envoy-gateway-system --timeout=180s

QUICK="$ROOT/bin/eg-quickstart.yaml"
curl -fsSL -o "$QUICK" "https://github.com/envoyproxy/gateway/releases/download/${EG_VERSION}/quickstart.yaml"
grep -Eo 'image:[[:space:]]*[^[:space:]]+' "$QUICK" | awk '{print $2}' | sort -u | while read -r img; do
  load "$img" || true
done
kubectl apply -f "$QUICK"
kubectl wait --for=condition=Available deployment/backend -n default --timeout=180s || true

log "platform EnvoyProxy"
kubectl apply -f "$PLATFORM"
kubectl patch gateway eg -n default --type merge -p '{"spec":{"infrastructure":{"parametersRef":{"group":"gateway.envoyproxy.io","kind":"EnvoyProxy","name":"platform"}}}}'
log "keep dot segments so traversal probes reach Coraza"
kubectl apply -f "$ROOT/test/e2e/envoy-patch.yaml"
programmed=""
for _ in $(seq 1 30); do
  programmed="$(kubectl get envoypatchpolicy keep-dot-segments -n default -o jsonpath='{.status.ancestors[0].conditions[?(@.type=="Programmed")].status}' 2>/dev/null || true)"
  log "envoy patch programmed=$programmed"
  [[ "$programmed" == "True" ]] && break
  sleep 2
done
if [[ "$programmed" != "True" ]]; then
  kubectl describe envoypatchpolicy keep-dot-segments -n default || true
  die "EnvoyPatchPolicy was not programmed"
fi

NODE_IP="$(docker inspect -f '{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${CLUSTER}-control-plane")"
[[ -n "$NODE_IP" ]] || die "kind node has no IP"
SVC=""
for _ in $(seq 1 60); do
  SVC="$(kubectl get svc -n envoy-gateway-system -l gateway.envoyproxy.io/owning-gateway-name=eg -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)"
  [[ -n "$SVC" ]] && break
  sleep 5
done
[[ -n "$SVC" ]] || die "envoy service for Gateway eg did not appear"
kubectl patch svc "$SVC" -n envoy-gateway-system --subresource=status --type merge \
  -p '{"status":{"loadBalancer":{"ingress":[{"ip":"'"$NODE_IP"'"}]}}}' || true

log "install kubeWAF ($KUBEWAF_SOURCE)"
if [[ "$KUBEWAF_SOURCE" == "ref" ]]; then
  helm upgrade --install kubewaf "$kw/charts/kubewaf" \
    --namespace kubewaf-system --create-namespace \
    --set image.repository=kubewaf-operator \
    --set image.tag=e2e \
    --set image.pullPolicy=IfNotPresent \
    --wait --timeout 10m
else
  chart_ver="${KUBEWAF_CHART_VERSION:-}"
  if [[ -z "$chart_ver" ]]; then
    need gh
    tag="$(gh release view --repo kubewaf-io/kubewaf --json tagName --jq .tagName)"
    chart_ver="${tag#v}"
  fi
  [[ "$chart_ver" =~ ^[0-9]+\.[0-9]+\.[0-9]+ ]] || die "refusing kubeWAF chart version: $chart_ver"
  app="$(helm show chart "$KUBEWAF_CHART_OCI" --version "$chart_ver" | awk '/^appVersion:/ { gsub(/"/, "", $2); print $2; exit }')"
  repo="$(helm show values "$KUBEWAF_CHART_OCI" --version "$chart_ver" | awk '/^image:/{p=1} p && /repository:/ { print $2; exit }')"
  [[ -n "$app" && -n "$repo" ]] || die "could not read kubeWAF image from $KUBEWAF_CHART_OCI:$chart_ver"
  log "kubeWAF chart $chart_ver image ${repo}:${app}"
  load "${repo}:${app}"
  helm upgrade --install kubewaf "$KUBEWAF_CHART_OCI" \
    --version "$chart_ver" \
    --namespace kubewaf-system --create-namespace \
    --set image.pullPolicy=IfNotPresent \
    --wait --timeout 10m
fi
kubectl rollout status deployment/kubewaf -n kubewaf-system --timeout=180s

NODEPORT="$(kubectl get svc "$SVC" -n envoy-gateway-system -o jsonpath='{.spec.ports[0].nodePort}')"
[[ -n "$NODEPORT" ]] || die "envoy service has no nodePort"
probe() {
  local code
  code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 \
    -H 'Host: www.example.com' "$@" "http://${NODE_IP}:${NODEPORT}/" 2>/dev/null || true)"
  if [[ "$code" =~ ^[0-9]{3}$ ]]; then
    printf '%s\n' "$code"
  else
    printf '000\n'
  fi
}

clean=""
for _ in $(seq 1 30); do
  clean="$(probe)"
  log "gateway GET / $clean"
  [[ "$clean" == "200" ]] && break
  sleep 5
done
[[ "$clean" == "200" ]] || die "gateway GET / want 200 before the chart, got $clean"

log "install kubewaf-crowdsec"
helm upgrade --install kubewaf-crowdsec "$ROOT/charts/kubewaf-crowdsec" \
  --namespace default --wait --timeout 10m
if ! kubectl wait --for=condition=Ready crowdseccollection --all -n default --timeout=600s; then
  kubectl get crowdseccollection -n default --no-headers || true
  die "a CrowdSecCollection was not Ready"
fi

log "curated rulesets"
vp_n="$(kubectl get ruleset -n default -l 'crowdsec-rules.kubewaf.io/ruleset=vpatch' --no-headers | wc -l | tr -d ' ')"
wp_n="$(kubectl get ruleset -n default -l 'crowdsec-rules.kubewaf.io/ruleset=wordpress' --no-headers | wc -l | tr -d ' ')"
ga_name="$(kubectl get ruleset -n default -l 'crowdsec-rules.kubewaf.io/ruleset=generic-attacks' -o jsonpath='{.items[0].metadata.name}')"
[[ "$vp_n" -ge 1 && "$wp_n" -ge 1 && -n "$ga_name" ]] || die "curated RuleSets were not installed (vpatch=$vp_n wordpress=$wp_n generic=$ga_name)"
cat >"$ROOT/bin/ruleset-policy.yaml" <<EOF
apiVersion: waf.kubewaf.io/v1alpha1
kind: WAFPolicy
metadata:
  name: crowdsec-ruleset-check
  namespace: default
spec:
  mode: Blocking
  ruleSetRefs:
  - group: waf.kubewaf.io
    kind: RuleSet
    name: ${ga_name}
  targetRefs:
  - group: gateway.networking.k8s.io
    kind: Gateway
    name: eg
EOF
kubectl apply -f "$ROOT/bin/ruleset-policy.yaml"
ga_ready=false
for _ in $(seq 1 60); do
  line="$(kubectl get wafpolicy crowdsec-ruleset-check -n default -o jsonpath='{range .status.conditions[*]}{.type}={.status}/{.reason} {.message}{" | "}{end}' 2>/dev/null || true)"
  log "ruleset-check $ga_name $line"
  if [[ "$line" == *"RulesResolved=True/"* && " $line" == *" Ready=True/"* ]]; then
    ga_ready=true
    break
  fi
  sleep 5
done
[[ "$ga_ready" == "true" ]] || die "crowdsec-ruleset-check RulesResolved or Ready was not True"
kubectl delete wafpolicy crowdsec-ruleset-check -n default --wait=true

cs_fail=""
cs_policy=""
cs_clean=""
# Tab is IFS whitespace, so bash read would collapse the empty header and body
# fields and drop the clear-ua flag. Split on a non-whitespace separator.
while IFS= read -r cs_line; do
  cs_line=${cs_line//$'\t'/$'\x1f'}
  IFS=$'\x1f' read -r cs_next cs_file cs_method cs_path cs_hdrs cs_body cs_clear <<<"$cs_line"
  [[ -z "${cs_file:-}" ]] && continue
  if [[ "$cs_next" != "$cs_policy" ]]; then
    if [[ -n "$cs_policy" ]]; then
      cs_clean="$(probe -H 'User-Agent: kubewaf')"
      log "crowdsec $cs_policy clean=$cs_clean"
      [[ "$cs_clean" == "200" ]] || die "crowdsec clean request want 200, got $cs_clean"
      delete_batch "$cs_policy"
    fi
    cs_policy="$cs_next"
    kubectl apply -f "$ROOT/test/e2e/policies/${cs_policy}.yaml"
    cs_ready=false
    for _ in $(seq 1 48); do
      line="$(kubectl get wafpolicy "$cs_policy" -n default -o jsonpath='{range .status.conditions[*]}{.type}={.status}/{.reason} {.message}{" | "}{end}' 2>/dev/null || true)"
      log "crowdsec $cs_policy $line"
      if [[ "$line" == *"RulesResolved=True/"* && " $line" == *" Ready=True/"* ]]; then
        cs_ready=true
        break
      fi
      sleep 5
    done
    [[ "$cs_ready" == "true" ]] || die "$cs_policy RulesResolved or Ready was not True"
  fi
  cs_code=""
  for _ in $(seq 1 8); do
    cs_code="$(python3 "$ROOT/test/e2e/probe.py" \
      --connect-host "$NODE_IP" --port "$NODEPORT" \
      --method "$cs_method" --path "$cs_path" \
      --clear-ua "$cs_clear" \
      --headers-b64 "$cs_hdrs" --body-b64 "$cs_body" || true)"
    [[ "$cs_code" == "403" ]] && break
    sleep 2
  done
  log "crowdsec $cs_file $cs_code"
  if [[ "$cs_code" != "403" ]]; then
    cs_fail="$cs_file=$cs_code"
    break
  fi
done <"$ROOT/test/e2e/probes.tsv"
[[ -z "$cs_fail" ]] || die "crowdsec probe $cs_fail"
if [[ -n "$cs_policy" ]]; then
  cs_clean="$(probe -H 'User-Agent: kubewaf')"
  log "crowdsec $cs_policy clean=$cs_clean"
  [[ "$cs_clean" == "200" ]] || die "crowdsec clean request want 200, got $cs_clean"
  delete_batch "$cs_policy"
fi

log "PASS probes=$(wc -l <"$ROOT/test/e2e/probes.tsv" | tr -d ' ') clean=${cs_clean:-000}"
