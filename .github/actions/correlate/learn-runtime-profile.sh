#!/usr/bin/env bash
set -euo pipefail

: "${APP:?application name}" "${LEARNED:?raw RuntimeProfile path}" "${RUNNER_TEMP:?runner temp directory}"
LEARNED_DIR=${LEARNED_DIR:-$RUNNER_TEMP/work/learned}
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$SCRIPT_DIR/runtime-tools.sh"

if [ ! -s "$LEARNED" ]; then
  [ "$APP" = redis ] || { echo "no raw RuntimeProfile for $APP; public learning is currently implemented for redis" >&2; exit 1; }
  kind create cluster --name "correlate-$APP"
  helm upgrade --install bob-daemon https://github.com/k8sstormcenter/helm-charts/releases/download/bob-daemon-1.41.0-duckling262/bob-daemon-1.41.0-duckling262.tgz \
    --namespace honey --create-namespace
  kubectl -n honey rollout status daemonset/bob-daemon --timeout=10m
  kubectl -n honey rollout status deployment/bob-keeper --timeout=10m
  kubectl -n honey logs daemonset/bob-daemon --tail=200 | grep -q 'Started tracer'
  kubectl create namespace sim-redis
  kubectl -n sim-redis create deployment redis --image=docker.io/library/redis:7.4.12-bookworm
  kubectl -n sim-redis expose deployment redis --port=6379 --target-port=6379
  kubectl -n sim-redis wait --for=condition=Available deployment/redis --timeout=5m
  bobctl learn -n sim-redis --functional-tests "$GITHUB_WORKSPACE/.github/actions/correlate/redis-functional-tests.yaml" --require-complete --timeout 10m
  profile=$(kubectl -n sim-redis get runtimeprofiles.profiles.sbob -l sbob/workload-container-name=redis -o name | sed -n '1{s|.*/||;p;q}')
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
mkdir -p "$LEARNED_DIR"
cp "$LEARNED" "$LEARNED_DIR/runtime-observed.yaml"
