#!/usr/bin/env bash
set -euo pipefail

: "${APP:?application name}" "${LEARNED:?raw RuntimeProfile path}" "${RUNNER_TEMP:?runner temp directory}" "${IMAGE_ID:?canonical image reference}"
LEARNED_DIR=${LEARNED_DIR:-$RUNNER_TEMP/work/learned}
export PATH="$RUNNER_TEMP/bomhort/bin:$PATH"
mkdir -p "$LEARNED_DIR"

if [ ! -s "$LEARNED" ]; then
  case $APP in
    redis)
      NS=sim-redis
      PORT=6379
      SUITE=.github/actions/correlate/redis-functional-tests.yaml
      ;;
    tomcat)
      NS=sim-tomcat
      PORT=8080
      SUITE=.github/actions/correlate/tomcat-functional-tests.yaml
      ;;
    *) echo "no raw RuntimeProfile for $APP; public learning currently supports redis and tomcat" >&2; exit 1 ;;
  esac
  if [ -n "${FUNCTIONAL_TESTS:-}" ]; then SUITE=$FUNCTIONAL_TESTS; fi
  case $SUITE in /*) ;; *) SUITE=$GITHUB_WORKSPACE/$SUITE ;; esac
  kubectl create namespace "$NS"
  kubectl label namespace "$NS" bobctl.k8sstormcenter.io/simulation=allowed
  kubectl -n "$NS" create deployment "$APP" --image="$IMAGE_ID"
  if [ "$APP" = tomcat ]; then
    kubectl -n "$NS" patch deployment tomcat --type=json -p='[{"op":"add","path":"/spec/template/spec/containers/0/command","value":["sh","-c","cp -r /usr/local/tomcat/webapps.dist/. /usr/local/tomcat/webapps/ && rm -f /usr/local/tomcat/webapps/docs/META-INF/context.xml /usr/local/tomcat/webapps/examples/META-INF/context.xml && exec catalina.sh run"]}]'
  fi
  kubectl -n "$NS" expose deployment "$APP" --port="$PORT" --target-port="$PORT"
  kubectl -n "$NS" wait --for=condition=Available deployment/"$APP" --timeout=5m
  bobctl learn -n "$NS" --functional-tests "$SUITE" --require-complete --timeout 10m
  profile=$(kubectl -n "$NS" get runtimeprofiles.profiles.sbob -l sbob/workload-container-name="$APP" -o json | jq -r '.items | map(select(.metadata.annotations["sbob/completion"] == "complete")) | sort_by(.metadata.creationTimestamp) | last | .metadata.name // empty')
  [ -n "$profile" ] || { echo "no complete raw RuntimeProfile for $APP" >&2; exit 1; }
  mkdir -p "$(dirname "$LEARNED")"
  kubectl -n "$NS" get runtimeprofiles.profiles.sbob "$profile" -o yaml >"$LEARNED"
  if [ "$APP" = tomcat ]; then
    cp "$LEARNED" "$LEARNED_DIR/runtime-observed-before-simulation.yaml"
    bobctl simulate --suite "$GITHUB_WORKSPACE/.github/actions/correlate/tomcat-simulation.yaml" -n "$NS" --pod "$APP" --container "$APP" --record "$RUNNER_TEMP/bomhort/simulation-steps.json"
    bobctl learn -n "$NS" --functional-tests "$SUITE" --require-complete --timeout 10m
    kubectl -n "$NS" get runtimeprofiles.profiles.sbob "$profile" -o yaml >"$LEARNED_DIR/runtime-observed-after-simulation.yaml"
    cp "$LEARNED_DIR/runtime-observed-after-simulation.yaml" "$LEARNED"
    {
      echo "before=$LEARNED_DIR/runtime-observed-before-simulation.yaml"
      echo "after=$LEARNED_DIR/runtime-observed-after-simulation.yaml"
    } >>"$GITHUB_OUTPUT"
  fi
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
if [ "$COMPLETION" != complete ] && [ "$APP" = tomcat ] && kubectl get namespace sim-tomcat >/dev/null 2>&1; then
  kubectl -n sim-tomcat rollout restart deployment/tomcat
  kubectl -n sim-tomcat rollout status deployment/tomcat --timeout=5m
  bobctl learn -n sim-tomcat --functional-tests "$SUITE" --require-complete --timeout 10m
  bobctl simulate --suite "$GITHUB_WORKSPACE/.github/actions/correlate/tomcat-simulation.yaml" -n sim-tomcat --pod tomcat --container tomcat --record "$RUNNER_TEMP/bomhort/simulation-steps.json"
  bobctl learn -n sim-tomcat --functional-tests "$SUITE" --require-complete --timeout 10m
  profile=$(kubectl -n sim-tomcat get runtimeprofiles.profiles.sbob -l sbob/workload-container-name=tomcat -o json | jq -r '.items | map(select(.metadata.annotations["sbob/completion"] == "complete")) | sort_by(.metadata.creationTimestamp) | last | .metadata.name // empty')
  kubectl -n sim-tomcat get runtimeprofiles.profiles.sbob "$profile" -o yaml >"$LEARNED"
  cp "$LEARNED" "$LEARNED_DIR/runtime-observed-after-simulation.yaml"
  COMPLETION=$(yq '.metadata.annotations["sbob/completion"]' "$LEARNED")
fi
if [ "$COMPLETION" != complete ]; then
  kubectl -n honey get pods -o wide || true
  kubectl -n honey logs daemonset/bob-daemon --tail=100 || true
  echo "raw RuntimeProfile is partial after recovery: the agent did not see the complete container start" >&2
  exit 1
fi
mkdir -p "$LEARNED_DIR"
cp "$LEARNED" "$LEARNED_DIR/runtime-observed.yaml"
