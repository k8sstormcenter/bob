#!/usr/bin/env bash
set -euo pipefail

: "${APP:?application name}" "${RUNNER_TEMP:?runner temp directory}" "${IMAGE_ID:?image reference}" "${NAMESPACE:?application namespace}" "${SBOM:?prepared SBOM}"
WORK=$RUNNER_TEMP/bomhort
mkdir -p "$WORK"
CLUSTER=correlate-$APP
API_KEY=$(openssl rand -hex 32)
CH_PASSWORD=$(openssl rand -hex 24)
BOMHORT_URL=http://127.0.0.1:18080
PF_PID=

cleanup() {
  status=$?
  if [ "$status" -ne 0 ] && [ -n "$PF_PID" ]; then kill "$PF_PID" >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT
echo "::add-mask::$API_KEY"
echo "::add-mask::$CH_PASSWORD"

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$SCRIPT_DIR/runtime-tools.sh"

if ! kind get clusters | grep -qx "$CLUSTER"; then
  kind create cluster --name "$CLUSTER"
fi

helm upgrade --install bob-daemon https://github.com/k8sstormcenter/helm-charts/releases/download/bob-daemon-1.41.0-duckling262/bob-daemon-1.41.0-duckling262.tgz \
  --namespace honey --create-namespace
kubectl -n honey rollout status daemonset/bob-daemon --timeout=10m
kubectl -n honey rollout status deployment/bob-keeper --timeout=10m
kubectl -n honey logs daemonset/bob-daemon --tail=200 | grep -q 'Started tracer'
echo "image-id=$IMAGE_ID" >>"$GITHUB_OUTPUT"

helm repo add altinity https://helm.altinity.com
helm repo update
helm upgrade --install clickhouse-operator altinity/altinity-clickhouse-operator --version 0.26.0 \
  --namespace clickhouse --create-namespace \
  --set 'configs.files.config\.yaml.watch.namespaces={bomhort}'
kubectl -n clickhouse wait --for=condition=Available deployment/clickhouse-operator-altinity-clickhouse-operator --timeout=10m
helm upgrade --install bomhort oci://ghcr.io/seebom-labs/bomhort/charts/bomhort --version 0.8.0 \
  --namespace bomhort --create-namespace \
  --set gitSync.enabled=false \
  --set clickhouse.password="$CH_PASSWORD" \
  --set apiGateway.auth.enabled=true \
  --set apiGateway.auth.serviceToken="$API_KEY" \
  --set apiGateway.auth.apiKeys="$API_KEY" \
  --set sbomSource.writable=true \
  --set ui.enabled=false \
  --set parsingWorker.replicas=1 \
  --set apiGateway.replicas=1
if ! kubectl -n bomhort wait --for=condition=Complete job -l app.kubernetes.io/component=migrate --timeout=6m; then
  kubectl -n bomhort get clickhouseinstallation,job,pod -o wide || true
  kubectl -n bomhort get events --sort-by=.lastTimestamp | tail -40 || true
  kubectl -n bomhort logs -l app.kubernetes.io/component=migrate --all-containers=true --tail=200 || true
  kubectl -n bomhort logs -l app.kubernetes.io/instance=bomhort-clickhouse --all-containers=true --tail=80 || true
  kubectl -n clickhouse logs deployment/clickhouse-operator-altinity-clickhouse-operator --all-containers=true --tail=200 || true
  exit 1
fi
kubectl -n bomhort wait --for=condition=Available deployment -l app.kubernetes.io/component=api-gateway --timeout=10m
kubectl -n bomhort port-forward service/bomhort-api-gateway 18080:80 >"$WORK/port-forward.log" 2>&1 &
PF_PID=$!
for _ in $(seq 1 60); do
  if curl -fsS "$BOMHORT_URL/readyz" >/dev/null 2>&1; then break; fi
  sleep 2
done
curl -fsS "$BOMHORT_URL/readyz" >/dev/null

ORIGIN=registry

dump_sbom_diagnostics() {
  kubectl -n bomhort get pods -o wide || true
  kubectl -n bomhort logs -l app.kubernetes.io/component=parsing-worker --all-containers=true --tail=300 || true
  kubectl -n bomhort logs -l app.kubernetes.io/component=api-gateway --all-containers=true --tail=200 || true
}

UPLOAD_STATUS=$(curl -sS -X POST "$BOMHORT_URL/api/v1/sboms/upload" \
  -H "X-API-Key: $API_KEY" \
  -H "X-Filename: $(basename "$SBOM")" \
  --url-query "cluster=ci" \
  --url-query "namespace=$NAMESPACE" \
  --url-query "project=$APP" \
  --url-query "origin=$ORIGIN" \
  --url-query "image=$IMAGE_ID" \
  --data-binary "@$SBOM" \
  -o "$WORK/upload.json" -w '%{http_code}')
echo "BOMHort upload HTTP status: $UPLOAD_STATUS"
jq . "$WORK/upload.json" || true
if ! grep -E '^(200|202)$' <<<"$UPLOAD_STATUS" >/dev/null; then
  dump_sbom_diagnostics
  exit 1
fi

SBOM_SHA256=$(sha256sum "$SBOM" | awk '{print $1}')
IMAGE_DIGEST=${IMAGE_ID##*@}
SBOM_ID=$(jq -r '.sbom_id // .id // empty' "$WORK/upload.json")
QUERY_STATUS=unavailable
for _ in $(seq 1 300); do
  if [ -n "$SBOM_ID" ]; then break; fi
  QUERY_STATUS=$(curl -sS -H "X-API-Key: $API_KEY" --get \
    --data-urlencode "digest=$IMAGE_DIGEST" --data-urlencode "page_size=1" \
    "$BOMHORT_URL/api/v1/sboms" -o "$WORK/query.json" -w '%{http_code}') || true
  if grep -E '^2[0-9][0-9]$' <<<"$QUERY_STATUS" >/dev/null; then
    SBOM_ID=$(jq -r '.data[-1].sbom_id // empty' "$WORK/query.json")
  fi
  [ -n "$SBOM_ID" ] || sleep 2
done
if [ -z "$SBOM_ID" ]; then
  echo "BOMHort returned no SBOM id for $IMAGE_ID" >&2
  echo "Last SBOM query HTTP status: $QUERY_STATUS" >&2
  jq . "$WORK/query.json" >&2 || true
  dump_sbom_diagnostics
  exit 1
fi
{
  echo "SBOM SHA-256: $SBOM_SHA256"
  echo "BOMHort SBOM id: $SBOM_ID"
} >>"$GITHUB_STEP_SUMMARY"

{
  echo "url=$BOMHORT_URL"
  echo "token=$API_KEY"
  echo "sbom-id=$SBOM_ID"
} >>"$GITHUB_OUTPUT"
