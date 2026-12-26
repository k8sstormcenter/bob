#!/usr/bin/env bash
# Maintainer: Constanze Roedig <constanze.roedig@gmail.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0; see LICENSE.
# All trademarks are expressly reserved.
#
# Waits for workloads as long as something moves, and not longer. Sourced by scan.sh; needs $out, $here, die().
#
#   wait_ready <what> <seconds at most> "<namespaces>" [install script]
#
# With an install script it runs that at the same time and watches what it installs, so an installer that waits by
# itself (helm --wait --timeout 10m) does not keep a run going that cannot succeed. It ends when
#   - every workload is ready and the installer is done: returns;
#   - the installer fails: stops at once with its error;
#   - a container cannot start as it is, and nothing else has moved for a minute: stops with the reason;
#   - nothing at all has moved for six minutes, longer than the longest pause Kubernetes makes before it starts a
#     crashed container again: stops with what is missing;
#   - the time is up.
# "Moved" is a new fact of ready.jq, or bytes of an image arriving.

doomed_after=${DOOMED_AFTER_SECONDS:-60}
stalled_after=${STALLED_AFTER_SECONDS:-360}

# The images on their way and how much of each has arrived. The last column is an age and changes always.
pulls() { sudo k3s ctr -n k8s.io content active 2>/dev/null | awk 'NR > 1 {$NF = ""; print "pull " $0}' || true; }

# The last line of a crashed container that says something, for the annotation.
last_words() { # namespace/pod container
	local p
	for p in --previous --previous=false; do
		kubectl -n "${1%%/*}" logs "${1#*/}" -c "$2" "$p" --tail=40 2>/dev/null |
			sed 's/\x1b\[[0-9;]*m//g' | grep -v '^[[:space:]]*$' | grep -v '^unable to retrieve container logs' >"$out/last.txt" || true
		[ ! -s "$out/last.txt" ] || break
	done
	{ grep -iE 'error|fatal|panic|must|required' "$out/last.txt" || cat "$out/last.txt"; } | tail -1 | cut -c1-300
}

details() { # namespaces
	local ns
	for ns in $1; do
		echo "-- $ns"
		kubectl -n "$ns" get pods -o wide || true
		kubectl -n "$ns" get events --field-selector type=Warning --sort-by=.lastTimestamp 2>/dev/null | tail -15 || true
	done
}

stop_installer() { # pid
	[ -n "$1" ] || return 0
	kill -TERM -- "-$1" 2>/dev/null || true
	(sleep 10; kill -KILL -- "-$1" 2>/dev/null) &
	wait "$1" 2>/dev/null || true
}

wait_ready() {
	local what=$1 most=$2 spaces=$3 script=${4:-}
	local start now moved pid="" rc="" quiet=0 ns waiting doomed new answered
	start=$(date +%s) moved=$start
	: >"$out/facts.txt"
	rm -f "$out/ready.json"
	if [ -n "$script" ]; then
		# In a process group of its own, so that it can be stopped with everything it started.
		set -m
		bash -euo pipefail "$script" >"$out/install.log" 2>&1 &
		pid=$!
		set +m
	fi
	while :; do
		now=$(date +%s)
		echo $((now - start)) >"$out/waited-seconds.txt"
		# A project that restarts the node's Kubernetes takes the API server away for a while: no answer is not "ready".
		answered=yes
		for ns in $spaces; do
			kubectl -n "$ns" get deployments,statefulsets,daemonsets,pods,jobs,events -o json 2>/dev/null || { answered=""; break; }
		done >"$out/state.json"
		if [ -n "$answered" ] || [ ! -s "$out/ready.json" ]; then
			jq -sc -f "$here/ready.jq" "$out/state.json" >"$out/ready.json"
		fi
		new=$({ jq -r '.facts[]' "$out/ready.json"; pulls; } | sort -u | comm -13 "$out/facts.txt" -)
		if [ -n "$new" ]; then
			moved=$now
			printf '%s\n' "$new" | sort -u - "$out/facts.txt" -o "$out/facts.txt"
		fi
		waiting=$(jq -r '.waiting | join("; ")' "$out/ready.json")

		if [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null; then
			rc=0
			wait "$pid" || rc=$?
			pid=""
			cat "$out/install.log"
			if [ "$rc" != 0 ]; then
				# An installer that ran out of its own time has installed; whether it gets ready is seen here.
				if grep -qE 'context deadline exceeded|timed out waiting for the condition' "$out/install.log" && [ "$(jq .workloads "$out/ready.json")" -gt 0 ]; then
					echo "the installer stopped waiting; still waiting here for: $waiting"
				else
					details "$spaces"
					die "$what: the install failed: $(grep -E '^Error|[Ee]rror:' "$out/install.log" | tail -1 | cut -c1-500 | grep . || tail -1 "$out/install.log" | cut -c1-500)"
				fi
			fi
		fi

		# Twice in a row: right after the installer is done, a controller may not have seen its workload yet.
		if [ -z "$waiting" ] && [ -z "$pid" ] && [ -n "$answered" ]; then
			quiet=$((quiet + 1))
			[ "$quiet" -ge 2 ] && { echo "$what: ready after $((now - start))s"; return 0; }
		else
			quiet=0
		fi

		if [ -n "$waiting" ]; then
			# A container that crashes counts once it was started again after the last thing that moved, and crashed again:
			# what it waited for may have come up in the meantime.
			doomed=$(jq -r --argjson moved "$moved" 'first(.doomed[] | select(.crashed == null or (.crashed | fromdateiso8601) > $moved))
				| [.pod, .container // "", .why, (if .crashed then "crashed" else "" end)] | join("\u001f")' "$out/ready.json")
			if [ -n "$doomed" ] && [ $((now - moved)) -ge "$doomed_after" ]; then
				local pod container why crashed words=""
				IFS=$'\x1f' read -r pod container why crashed <<<"$doomed"
				[ -z "$crashed" ] || words=$(last_words "$pod" "$container")
				stop_installer "$pid"
				[ ! -s "$out/install.log" ] || [ -z "$pid" ] || cat "$out/install.log"
				details "$spaces"
				die "$what cannot get ready: $pod${container:+, container $container}: $why${words:+: $words}"
			fi
			if [ $((now - moved)) -ge "$stalled_after" ]; then
				stop_installer "$pid"
				details "$spaces"
				die "$what: nothing has moved for $((now - moved))s; not ready: $waiting"
			fi
		fi
		if [ $((now - start)) -ge "$most" ]; then
			stop_installer "$pid"
			details "$spaces"
			die "$what is not ready after ${most}s (ready-timeout)${waiting:+; not ready: $waiting}"
		fi
		sleep 5
	done
}
