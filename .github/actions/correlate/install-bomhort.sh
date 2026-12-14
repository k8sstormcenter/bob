#!/usr/bin/env bash
set -euo pipefail

: "${APP:?application name}" "${LEARNED:?learned RuntimeProfile}" "${RUNNER_TEMP:?runner temp directory}"
WORK=$RUNNER_TEMP/bomhort
mkdir -p "$WORK"
CLUSTER=correlate-$APP
LEARNED_DIR=${LEARNED_DIR:-$RUNNER_TEMP/work/learned}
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

download() {
  local url=$1 output=$2 checksum_url=$3
  curl -fsSL -o "$output" "$url"
  curl -fsSL -o "$output.sha256" "$checksum_url"
  if grep -qE '^[0-9a-f]{64}$' "$output.sha256"; then
    echo "$(cat "$output.sha256")  $output" | sha256sum -c -
  else
    expected=$(awk -v file="$(basename "$url")" '$2 == file {print $1}' "$output.sha256")
    [ -n "$expected" ] || { echo "no checksum for $(basename "$url")" >&2; exit 1; }
    echo "$expected  $output" | sha256sum -c -
  fi
}

mkdir -p "$WORK/bin"
download https://github.com/kubernetes-sigs/kind/releases/download/v0.31.0/kind-linux-amd64 "$WORK/bin/kind" https://github.com/kubernetes-sigs/kind/releases/download/v0.31.0/kind-linux-amd64.sha256sum
download https://get.helm.sh/helm-v4.0.4-linux-amd64.tar.gz "$WORK/helm.tar.gz" https://get.helm.sh/helm-v4.0.4-linux-amd64.tar.gz.sha256sum
download https://dl.k8s.io/release/v1.35.0/bin/linux/amd64/kubectl "$WORK/bin/kubectl" https://dl.k8s.io/release/v1.35.0/bin/linux/amd64/kubectl.sha256
chmod +x "$WORK/bin/kind" "$WORK/bin/kubectl"
tar -xzf "$WORK/helm.tar.gz" -C "$WORK"
mv "$WORK/linux-amd64/helm" "$WORK/bin/helm"
chmod +x "$WORK/bin/helm"
export PATH="$WORK/bin:$PATH"

kind create cluster --name "$CLUSTER"

if [ ! -s "$LEARNED" ]; then
  [ "$APP" = redis ] || { echo "no raw RuntimeProfile for $APP; public learning is currently implemented for redis" >&2; exit 1; }
  helm upgrade --install bob-daemon https://github.com/k8sstormcenter/helm-charts/releases/download/bob-daemon-1.41.0-duckling262/bob-daemon-1.41.0-duckling262.tgz \
    --namespace honey --create-namespace
  kubectl -n honey rollout status daemonset/bob-daemon --timeout=10m
  kubectl -n honey rollout status deployment/bob-keeper --timeout=10m
  kubectl -n honey logs daemonset/bob-daemon --tail=200 | grep -q 'Started tracer'
  kubectl create namespace sim-redis
  kubectl -n sim-redis create deployment redis --image=docker.io/library/redis:7.4.12-bookworm
  kubectl -n sim-redis expose deployment redis --port=6379 --target-port=6379
  kubectl -n sim-redis wait --for=condition=Available deployment/redis --timeout=5m
  pod=$(kubectl -n sim-redis get pod -l app=redis -o jsonpath='{.items[0].metadata.name}')
  kubectl -n sim-redis exec "$pod" -- redis-cli SET bob-observation live
  kubectl -n sim-redis exec "$pod" -- redis-cli APPEND bob-observation -traffic
  kubectl -n sim-redis exec "$pod" -- redis-cli GET bob-observation
  kubectl -n sim-redis exec "$pod" -- redis-cli INFO server
  kubectl -n sim-redis exec "$pod" -- redis-cli DEL bob-observation
  profile=
  status=
  for _ in $(seq 1 60); do
    profile=$(kubectl -n sim-redis get runtimeprofiles.profiles.sbob -l sbob/workload-container-name=redis -o name | sed -n '1{s|.*/||;p;q}')
    if [ -n "$profile" ]; then
      status=$(kubectl -n sim-redis get runtimeprofiles.profiles.sbob "$profile" -o jsonpath='{.metadata.annotations.sbob/status}')
      [ "$status" = ready ] && break
    fi
    sleep 10
  done
  [ "$status" = ready ] || { echo "bob-daemon produced no ready raw RuntimeProfile for redis" >&2; exit 1; }
  mkdir -p "$(dirname "$LEARNED")"
  kubectl -n sim-redis get runtimeprofiles.profiles.sbob "$profile" -o yaml >"$LEARNED"
fi

if [ -n "$(yq '.metadata.labels["sbob/fragment-class"] // ""' "$LEARNED")" ]; then
  echo "generalized SBoBs cannot be correlated; a raw shadow-profile is required" >&2
  exit 1
fi
STATUS=$(yq '.metadata.annotations["sbob/status"]' "$LEARNED")
case $STATUS in
  ready | completed) ;;
  *) echo "raw RuntimeProfile is not ready or completed: $STATUS" >&2; exit 1 ;;
esac
COMPLETION=$(yq '.metadata.annotations["sbob/completion"]' "$LEARNED")
[ "$COMPLETION" = complete ] || { echo "raw RuntimeProfile is partial: the agent did not see the complete container start" >&2; exit 1; }
NAMESPACE=$(yq '.metadata.namespace' "$LEARNED")
IMAGE_ID=$(yq '.spec.imageID' "$LEARNED")
[ -n "$NAMESPACE" ] && [ -n "$IMAGE_ID" ] || { echo "raw RuntimeProfile lacks namespace or imageID" >&2; exit 1; }
echo "image-id=$IMAGE_ID" >>"$GITHUB_OUTPUT"
mkdir -p "$LEARNED_DIR"
cp "$LEARNED" "$LEARNED_DIR/runtime-observed.yaml"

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

if [ -n "${OFFICIAL_SBOM:-}" ]; then
  case $OFFICIAL_SBOM in
    https://*) ;;
    *) echo "official_sbom must be an https URL" >&2; exit 1 ;;
  esac
  SBOM=$WORK/official-sbom.json
  curl -fsSL "$OFFICIAL_SBOM" -o "$SBOM"
  echo "SBOM source: official $OFFICIAL_SBOM" >>"$GITHUB_STEP_SUMMARY"
else
  WAYBILL_VERSION=v0.21.0
  SBOM=$WORK/$APP-generated-sbom.json
  if [ ! -s "$SBOM" ]; then
    WAYBILL_SHA256=0e9be5e3003a28a7c5110087d6ddcf6898985c179c11b31d4a28e332e5c28092
    WAYBILL_ARCHIVE=waybill-$WAYBILL_VERSION-x86_64-unknown-linux-gnu
    curl -fsSL -o "$WORK/waybill.tar.gz" "https://github.com/kusari-oss/waybill/releases/download/$WAYBILL_VERSION/$WAYBILL_ARCHIVE.tar.gz"
    echo "$WAYBILL_SHA256  $WORK/waybill.tar.gz" | sha256sum -c -
    tar -xzf "$WORK/waybill.tar.gz" -C "$WORK"
    "$WORK/$WAYBILL_ARCHIVE/waybill" sbom scan --image "$IMAGE_ID" --image-platform linux/amd64 --format spdx-2.3-json --output "$SBOM"
    jq -e 'any(.packages[]?.annotations[]?; .comment | test("evidence.occurrences|waybill:(file-paths|source-files)"))' "$SBOM" >/dev/null || {
      echo "Waybill produced no per-package file evidence for $IMAGE_ID" >&2
      exit 1
    }
    echo "generated=true" >>"$GITHUB_OUTPUT"
  fi
  echo "SBOM source: waybill $WAYBILL_VERSION from learned image digest" >>"$GITHUB_STEP_SUMMARY"
fi
ORIGIN=registry

curl -fsS -X POST "$BOMHORT_URL/api/v1/sboms/upload" \
  -H "X-API-Key: $API_KEY" \
  -H "X-Filename: $(basename "$SBOM")" \
  --url-query "cluster=ci" \
  --url-query "namespace=$NAMESPACE" \
  --url-query "project=$APP" \
  --url-query "origin=$ORIGIN" \
  --url-query "image=$IMAGE_ID" \
  --data-binary "@$SBOM" \
  -o "$WORK/upload.json" -w '%{http_code}' | grep -E '^(200|202)$' >/dev/null

SBOM_SHA256=$(sha256sum "$SBOM" | awk '{print $1}')
IMAGE_DIGEST=${IMAGE_ID##*@}
SBOM_ID=$(jq -r '.sbom_id // .id // empty' "$WORK/upload.json")
for _ in $(seq 1 60); do
  if [ -n "$SBOM_ID" ]; then break; fi
  SBOM_ID=$(curl -fsS -H "X-API-Key: $API_KEY" --get --data-urlencode "digest=$IMAGE_DIGEST" --data-urlencode "page_size=1" "$BOMHORT_URL/api/v1/sboms" | jq -r '.data[-1].sbom_id // empty')
  [ -n "$SBOM_ID" ] || sleep 2
done
[ -n "$SBOM_ID" ] || { echo "BOMHort returned no SBOM id for $IMAGE_ID" >&2; exit 1; }
{
  echo "SBOM SHA-256: $SBOM_SHA256"
  echo "BOMHort SBOM id: $SBOM_ID"
} >>"$GITHUB_STEP_SUMMARY"

{
  echo "url=$BOMHORT_URL"
  echo "token=$API_KEY"
  echo "sbom-id=$SBOM_ID"
} >>"$GITHUB_OUTPUT"
