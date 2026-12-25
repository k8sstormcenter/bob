#!/usr/bin/env bash
# Maintainer: Constanze Roedig <constanze.roedig@gmail.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0; see LICENSE.
# All trademarks are expressly reserved.
#
# Tests ready.sh without a cluster: kubectl is a function that answers with the state of a scene at that second.
# The scenes are what installs of real projects did. Runs in about four minutes.
set -uo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
bad=0

# One pod of Deployment web. Arguments: ready (0 or 1), container status as JSON.
scene() {
	jq -nc --argjson ready "$1" --argjson c "$2" '{items: [
		{kind: "Deployment", metadata: {name: "web", namespace: "p", generation: 1}, spec: {replicas: 1}, status: {observedGeneration: 1, readyReplicas: $ready}},
		{kind: "Pod", metadata: {name: "web-1", namespace: "p"}, status: {phase: "Pending", conditions: [{type: "PodScheduled", status: "True"}],
			containerStatuses: [{name: "web", ready: ($ready == 1), restartCount: 0} + $c]}}]}'
}
ago() { date -u -d "@$(($(date +%s) - $1))" +%Y-%m-%dT%H:%M:%SZ; }
starting='{"state":{"waiting":{"reason":"ContainerCreating"}}}'
running='{"state":{"running":{}}}'

run() { # name, expected text, at most seconds, state function, install commands, at least seconds
	local name=$1 want=$2 most=$3 state=$4 least=${6:-0} t got
	printf '%s\n' "$5" >"$work/install.sh"
	t=$(date +%s)
	got=$(
		set -euo pipefail
		out=$work/$name began=$(date +%s)
		mkdir -p "$out"
		DOOMED_AFTER_SECONDS=8 STALLED_AFTER_SECONDS=30
		die() { echo "STOPPED: $*"; exit 1; }
		. "$here/ready.sh"
		pulls() { [ "$state" != arrives ] || [ $(($(date +%s) - began)) -ge 30 ] || echo "pull image $(date +%s)"; }
		kubectl() {
			case "$*" in
				*"-o json"*) "$state" $(($(date +%s) - began)) ;;
				*logs*) echo "ERROR no login method configured" ;;
			esac
		}
		wait_ready project 90 p "$work/install.sh" 2>&1
	)
	t=$(($(date +%s) - t))
	if grep -qF -- "$want" <<<"$got" && [ "$t" -le "$most" ] && [ "$t" -ge "$least" ]; then
		echo "ok   $name (${t}s)"
	else
		echo "FAIL $name after ${t}s, wanted between ${least}s and ${most}s: $want"
		sed 's/^/     /' <<<"$got" | tail -5
		bad=1
	fi
}

comes_up() { if [ "$1" -lt 8 ]; then scene 0 "$starting"; else scene 1 "$running"; fi; }
arrives() { if [ "$1" -lt 32 ]; then scene 0 "$starting"; else scene 1 "$running"; fi; }
no_secret() { scene 0 '{"state":{"waiting":{"reason":"CreateContainerConfigError","message":"secret \"token\" not found"}}}'; }
no_image() { scene 0 '{"state":{"waiting":{"reason":"ImagePullBackOff","message":"Back-off pulling image \"x:v1.37.4\": not found"}}}'; }
crashes() { scene 0 "{\"restartCount\":4,\"state\":{\"waiting\":{\"reason\":\"CrashLoopBackOff\"}},\"lastState\":{\"terminated\":{\"exitCode\":1,\"startedAt\":\"$(ago 1)\"}}}"; }
# Crashed while its database was not there, waits for its next start, and then comes up.
recovers() {
	if [ "$1" -lt 16 ]; then scene 0 '{"restartCount":4,"state":{"waiting":{"reason":"CrashLoopBackOff"}},"lastState":{"terminated":{"exitCode":1,"startedAt":"2020-01-01T00:00:00Z"}}}'
	else scene 1 "$running"; fi
}
hangs() { scene 0 "$running"; }
nothing() { echo '{"items":[]}'; }
# The project restarts the node's Kubernetes: no answer for a while, and what is installed is not ready after it either.
api_away() {
	if [ "$1" -lt 4 ]; then scene 0 "$starting"; elif [ "$1" -lt 16 ]; then return 1
	elif [ "$1" -lt 22 ]; then scene 0 "$starting"; else scene 1 "$running"; fi
}

run comes-up "project: ready after" 40 comes_up true
run image-arrives-slowly "project: ready after" 70 arrives true
run recovers-after-crashes "project: ready after" 50 recovers true
run helm-gives-up-first "project: ready after" 40 comes_up 'sleep 1; echo "Error: context deadline exceeded"; exit 1'
run api-server-restarts "project: ready after" 60 api_away true 22
run missing-secret 'container web: CreateContainerConfigError: secret "token" not found' 40 no_secret 'sleep 300'
run missing-image 'the image cannot be pulled' 40 no_image 'sleep 300'
run crash-loop '4 restarts, exit code 1: ERROR no login method configured' 40 crashes 'sleep 300'
run never-ready 'nothing has moved for' 70 hangs 'sleep 300'
run installer-fails 'the install failed: Error: INSTALLATION FAILED: no matches for kind "Issuer"' 12 nothing 'echo "Error: INSTALLATION FAILED: no matches for kind \"Issuer\""; exit 1'
run installer-times-out-with-nothing-installed 'the install failed: Error: context deadline exceeded' 12 nothing 'echo "Error: context deadline exceeded"; exit 1'
if pgrep -f 'sleep 300' >/dev/null; then echo "FAIL an installer was left running"; bad=1; else echo "ok   no installer is left running"; fi
exit "$bad"
