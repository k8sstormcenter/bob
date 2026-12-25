#!/usr/bin/env bash
# Maintainer: Constanze Roedig <constanze.roedig@gmail.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0; see LICENSE.
# All trademarks are expressly reserved.
#
# Installs one project on a throwaway k3s on this runner and reports the key exchange of its TLS:
# what every port it listens on can do, and what its own connections did while it ran.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
out=${OUT_DIR:-${RUNNER_TEMP:-/tmp}/pqc-scan}
project=${PROJECT:-${GITHUB_REPOSITORY:-project}}
namespaces=${NAMESPACES:?namespaces: the namespaces the project installs into}
install=${INSTALL:?install: the commands that install the project}
exercise=${EXERCISE:-}
observe=${OBSERVE_SECONDS:-60}
ready=${READY_TIMEOUT:-600}
k3s=${K3S_VERSION:-v1.33.3+k3s1}
pem=${PEM_IMAGE:?pem-image}
tools=${TOOLS_IMAGE:?tools-image}
require=${REQUIRE_PQ:-false}

mkdir -p "$out"
step() { printf '\n== %s\n' "$*"; }
# Failures are annotations on the run, so that the reason is on the run's page and not only in the log.
die() { echo "::error title=pqc-scan::$*"; exit 1; }
trap 'echo "::error title=pqc-scan::line $LINENO failed: ${BASH_COMMAND:0:200}"' ERR
case "$observe$ready" in *[!0-9]*) die "observe-seconds and ready-timeout are whole seconds" ;; esac

# The reader of the PEM first: a runner that cannot build it should say so before anything is installed.
# It is a module of its own: GOWORK=off keeps a go.work of the calling repository out of the build, and
# GOTOOLCHAIN=auto lets an older Go on the runner fetch the release go.mod names.
step "build the reader"
(cd "$here/pemq" && CGO_ENABLED=0 GOWORK=off GOTOOLCHAIN=auto GOFLAGS=-mod=readonly go build -o "$out/pemq" .)

step "k3s $k3s"
sudo sysctl -q -w fs.inotify.max_user_instances=8192 fs.inotify.max_user_watches=524288 \
	kernel.perf_event_mlock_kb=524288 vm.max_map_count=262144
sudo mountpoint -q /sys/kernel/debug || sudo mount -t debugfs debugfs /sys/kernel/debug || true
curl -fsSL --retry 6 --retry-delay 5 --retry-all-errors \
	"https://raw.githubusercontent.com/k3s-io/k3s/${k3s//+/%2B}/install.sh" -o "$out/k3s-install.sh"
INSTALL_K3S_VERSION="$k3s" INSTALL_K3S_EXEC="server --disable=traefik" sh "$out/k3s-install.sh" >"$out/k3s-install.log" 2>&1 ||
	{ tail -40 "$out/k3s-install.log"; die "k3s did not install"; }
sudo install -m 0600 -o "$(id -u)" -g "$(id -g)" /etc/rancher/k3s/k3s.yaml "$out/kubeconfig"
export KUBECONFIG="$out/kubeconfig"
for _ in $(seq 60); do kubectl get nodes 2>/dev/null | grep -q ' Ready ' && break; sleep 3; done
kubectl wait --for=condition=Ready node --all --timeout=120s

step "standalone PEM"
sed "s|\${PEM_IMAGE}|$pem|" "$here/pem.yaml" | kubectl apply -f - >/dev/null
kubectl -n pl rollout status daemonset/vizier-pem --timeout=600s ||
	{ kubectl -n pl describe pods | tail -30; kubectl -n pl logs daemonset/vizier-pem --tail=60 || true; die "the PEM did not start"; }
since=$(date +%s)

step "install $project"
printf '%s\n' "$install" >"$out/install.sh"
bash -euo pipefail "$out/install.sh"
for ns in $namespaces; do
	kubectl get namespace "$ns" >/dev/null 2>&1 || die "namespace $ns does not exist after the install"
	for w in $(kubectl -n "$ns" get deployments,statefulsets,daemonsets -o name); do
		kubectl -n "$ns" rollout status "$w" --timeout="${ready}s" ||
			{ kubectl -n "$ns" get pods -o wide; die "$ns $w did not become ready in ${ready}s"; }
	done
done

if [ -n "$exercise" ]; then
	step "exercise"
	printf '%s\n' "$exercise" >"$out/exercise.sh"
	bash -euo pipefail "$out/exercise.sh"
fi
step "watching for ${observe}s"
sleep "$observe"

# First what the project did on its own, then the probe: the probe's handshakes are not the project's.
step "handshakes the PEM saw"
sed "s|__WINDOW__|-$(($(date +%s) - since + 30))s|" "$here/handshakes.pxl" >"$out/handshakes.pxl"
node_ip=$(kubectl get nodes -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}')
ok=""
for _ in 1 2 3 4 5 6; do
	(umask 077; kubectl -n pl create token pqc-scan-reader --audience px-soc --duration 10m >"$out/token")
	if "$out/pemq" -addr "$node_ip:50305" -token-file "$out/token" -script "$out/handshakes.pxl" >"$out/observed.jsonl"; then
		ok=1
		break
	fi
	sleep 10
done
rm -f "$out/token"
[ -n "$ok" ] || { kubectl -n pl logs daemonset/vizier-pem --tail=80 || true; die "the PEM did not answer"; }

step "probe of every port"
kubectl get pods,services,nodes -A -o json >"$out/cluster.json"
: >"$out/targets.txt"
for ns in $namespaces; do
	kubectl -n "$ns" get services,pods,endpointslices.discovery.k8s.io -o json | jq -r -f "$here/targets.jq" >>"$out/targets.txt"
done
cat "$out/targets.txt"
docker run --rm -i --network host -v "$here/probe.sh:/probe.sh:ro" "$tools" \
	sh -c 'apk add --no-cache bash coreutils jq openssl >/dev/null && openssl version >&2 && bash /probe.sh' <"$out/targets.txt" >"$out/served.jsonl" 2>"$out/probe.log" ||
	{ cat "$out/probe.log"; die "the probe did not run"; }
cat "$out/probe.log"
openssl_version=$(grep -m1 '^OpenSSL ' "$out/probe.log" || true)

step "report"
jq -n --arg project "$project" --arg namespaces "$namespaces" --arg k3s "$k3s" --arg pem "$pem" \
	--arg at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --slurpfile served "$out/served.jsonl" --slurpfile observed "$out/observed.jsonl" \
	--arg openssl "$openssl_version" --slurpfile cluster "$out/cluster.json" -f "$here/report.jq" >"$out/report.json"
jq -r -f "$here/summary.jq" "$out/report.json" >"$out/report.md"
jq --arg serial "$(cat /proc/sys/kernel/random/uuid)" --arg tool "${GITHUB_ACTION_REF:-unreleased}" \
	-f "$here/cbom.jq" "$out/report.json" >"$out/cbom.json"
printf '\nThe same as a cryptography bill of materials (CycloneDX 1.6, %s components) is `cbom.json` in the artifact.\n' \
	"$(jq '.components | length' "$out/cbom.json")" >>"$out/report.md"
cat "$out/report.md"
[ -z "${GITHUB_STEP_SUMMARY:-}" ] || cat "$out/report.md" >>"$GITHUB_STEP_SUMMARY"
if [ -n "${GITHUB_OUTPUT:-}" ]; then
	{
		echo "report=$out/report.json"
		echo "summary=$out/report.md"
		echo "cbom=$out/cbom.json"
		jq -r '.totals | to_entries[] | "\(.key)=\(.value)"' "$out/report.json"
	} >>"$GITHUB_OUTPUT"
fi
if [ "$require" = true ] && [ "$(jq '.totals["served-classical"] + .totals["served-legacy"] + .totals["served-refused"] + .totals["observed-classical"]' "$out/report.json")" -gt 0 ]; then
	die "require-pq: there is TLS without a post-quantum key exchange; see the report"
fi
