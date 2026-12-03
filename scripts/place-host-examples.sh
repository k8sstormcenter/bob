#!/usr/bin/env bash
# Maintainer: Constanze Roedig <constanze.roedig@gmail.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0; see LICENSE.
# All trademarks are expressly reserved.
#
# Places the quiet-read host kernel, packages and runtime fragments of a Contrast run under example/host/<runner image>/.
# Per runner image and part, the file of the first job (by application name) whose host-examples.json says: no tool of the
# job left in it, the credential check passed, and both fingerprint keys present. Nothing is merged across jobs.
# usage: place-host-examples.sh <directory with the downloaded contrast-* artifacts> [report file]
set -euo pipefail
SRC=${1:?directory with the downloaded contrast-* artifacts}
REPORT=${2:-/dev/stdout}
header() {
  echo '# Maintainer: Constanze Roedig <constanze.roedig@gmail.com>'
  echo '# SPDX-License-Identifier: Apache-2.0'
  echo '# Licensed under the Apache License, Version 2.0; see LICENSE.'
  echo '# All trademarks are expressly reserved.'
}
all=$(for j in $(find "$SRC" -mindepth 2 -maxdepth 2 -name host-examples.json | sort); do
  jq -c --arg job "$(basename "$(dirname "$j")")" --arg dir "$(dirname "$j")" '.[] | . + {job: $job, dir: $dir}' "$j"
done)
{
  echo "| Runner image | Part | Placed from | Same fingerprint | Jobs that did not qualify |"
  echo "|---|---|---|---|---|"
} > "$REPORT"
[ -n "$all" ] || { echo "| | | no job wrote host-examples.json | | |" >> "$REPORT"; exit 0; }
for key in $(echo "$all" | jq -r '"\(.runnerImage)/\(.part)"' | sort -u); do
  image=${key%/*} part=${key#*/}
  rows=$(echo "$all" | jq -c --arg i "$image" --arg p "$part" 'select(.runnerImage == $i and .part == $p)')
  pick=$(echo "$rows" | jq -c -s 'map(select(.toolsLeft == 0 and .credentials == "pass" and .fingerprint)) | .[0] // empty')
  why=$(echo "$rows" | jq -r 'select(.toolsLeft != 0 or .credentials != "pass" or (.fingerprint | not)) | [if .toolsLeft != 0 then "tools \(.toolsLeft)" else empty end, if .credentials != "pass" then "credential" else empty end, if .fingerprint then empty else "no fingerprint" end] | join("+")' | sort | uniq -c | awk '{c=$1; $1=""; printf "%s%d %s", (n++ ? "; " : ""), c, substr($0, 2)}')
  if [ -z "$pick" ]; then
    echo "| $image | $part | none | | ${why:-none} |" >> "$REPORT"
    continue
  fi
  label=$(echo "$pick" | jq -r .fingerprintLabel)
  same=$(echo "$rows" | jq -r --arg l "$label" 'select(.fingerprintLabel == $l) | .job' | wc -l)
  total=$(echo "$rows" | wc -l)
  dest="example/host/$image/$part.yaml"
  mkdir -p "$(dirname "$dest")"
  { header; cat "$(echo "$pick" | jq -r '.dir + "/" + .file')"; } > "$dest"
  echo "| $image | $part | $(echo "$pick" | jq -r .job) | $same of $total jobs | ${why:-none} |" >> "$REPORT"
done
