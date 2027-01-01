#!/usr/bin/env bash
# Maintainer: Constanze Roedig <constanze.roedig@gmail.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0; see LICENSE.
# All trademarks are expressly reserved.
#
# Copies the SBoBs of a Contrast run into example/, but only those whose gate passed in that run.
# A file is the run's artifact with the licence header in front; nothing else is changed.
# An example is not replaced when the run's SBoB says the same and only the generator version or the signature differs.
# The fragments of a placed SBoB go beside it: <example file without .yaml>.<fragment>.yaml (base, overlay-<name>, admission,
# and the same for each init container as init-<container>.<fragment>). They carry the signature the run made with the published demo keys, which authenticate nothing: sign them with your own keys.
# A fragment file the run no longer produces is removed.
# usage: place-example-sbobs.sh <directory with the downloaded sbob-* artifacts> [mapping file] [report file]
set -euo pipefail
SRC=${1:?directory with the downloaded sbob-* artifacts}
MAP=${2:-.github/contrast/examples.txt}
REPORT=${3:-/dev/stdout}
placed=0 held=0 same=0 fragments=0
content() { grep -v -E -e '^#' -e '^ +(sbob|signature\.kubescape\.io)/(generator-ref|signature|certificate|identity|issuer|timestamp|content|rekor-bundle|bundle-manifest):' "$1"; }
header() {
  echo '# Maintainer: Constanze Roedig <constanze.roedig@gmail.com>'
  echo '# SPDX-License-Identifier: Apache-2.0'
  echo '# Licensed under the Apache License, Version 2.0; see LICENSE.'
  echo '# All trademarks are expressly reserved.'
}
place_fragments() {
  local dir=$1 app=$2 dest=$3 stem=${3%.yaml} g part fdest keep=" "
  for g in "$dir/$app"-fragment-*.yaml; do
    [ -f "$g" ] && grep -q '^kind: RuntimeProfile' "$g" || continue
    part=$(basename "$g" .yaml); part=${part#"$app"-fragment-}
    fdest="$stem.$part.yaml"; keep="$keep$fdest "
    [ -f "$fdest" ] && cmp -s <(content "$fdest") <(content "$g") && continue
    { header; cat "$g"; } > "$fdest"
    fragments=$((fragments + 1))
  done
  for g in "$stem".base.yaml "$stem".operations.yaml "$stem".admission.yaml "$stem".overlay-*.yaml "$stem".init-*.yaml "$stem".runtime.yaml "$stem".runtime-exec.yaml; do
    [ -f "$g" ] || continue
    case "$keep" in *" $g "*) ;; *) rm -f "$g"; echo "| $app | pass | $g removed | the run no longer writes this fragment |" >> "$REPORT" ;; esac
  done
}
{
  echo "| Application | Gate | Example file | Why |"
  echo "|---|---|---|---|"
} > "$REPORT"
while IFS= read -r f; do
  app=$(basename "$f" -sbob.yaml)
  dest=$(awk -F'|' -v a="$app" '$1 == a {print $2}' "$MAP" | head -1)
  [ -n "$dest" ] || dest="example/contrast/cp-$app.yaml"
  gate="$(dirname "$f")/$app-gate.json"
  if [ ! -f "$gate" ]; then
    echo "| $app | no verdict | $dest left as it is | the run produced no gate verdict |" >> "$REPORT"
    held=$((held + 1))
    continue
  fi
  if [ "$(jq -r .pass "$gate")" != true ] || ! grep -q '^kind: RuntimeProfile' "$f"; then
    why=$(jq -r '[.checks[] | select(.pass == false) | .name + ": " + .value] | join("; ")' "$gate")
    echo "| $app | held back | $dest left as it is | ${why//|/ } |" >> "$REPORT"
    held=$((held + 1))
    continue
  fi
  if [ -n "${EXAMPLECHECK:-}" ]; then
    files=("$f")
    for g in "$(dirname "$f")/$app"-fragment-*.yaml; do [ -f "$g" ] && files+=("$g"); done
    n=$("$EXAMPLECHECK" secrets "${files[@]}" 2>/dev/null | wc -l || true)
    if [ "$n" -gt 0 ]; then
      echo "| $app | held back | $dest left as it is | carries $n tokens or secrets; no value is shown |" >> "$REPORT"
      held=$((held + 1))
      continue
    fi
  fi
  if [ -f "$dest" ] && cmp -s <(content "$dest") <(content "$f"); then
    echo "| $app | pass | $dest left as it is | the run's SBoB says the same as the example; only the generator version or the signature differs |" >> "$REPORT"
    same=$((same + 1))
    place_fragments "$(dirname "$f")" "$app" "$dest"
    continue
  fi
  mkdir -p "$(dirname "$dest")"
  { header; cat "$f"; } > "$dest"
  place_fragments "$(dirname "$f")" "$app" "$dest"
  echo "| $app | pass | $dest | $(jq -r '"\(.steps_detected) of \(.steps_ran) simulated steps detected, \(.benign_causes) alert causes under usual traffic"' "$gate") |" >> "$REPORT"
  placed=$((placed + 1))
done < <(find "$SRC" -type f -name '*-sbob.yaml' | sort)
{
  echo
  echo "**Applications bobctl was not prepared for** (no step, path or trait is written for them; only the type is given)"
  echo
  echo "| Application | Ecosystem expected | Found from behaviour | Simulated steps detected | Alert causes under usual traffic | Gate |"
  echo "|---|---|---|---|---|---|"
  n=0 ok=0
  while IFS= read -r g; do
    [ "$(jq -r '.corpus // "known"' "$g")" = unknown ] || continue
    n=$((n + 1))
    [ "$(jq -r .pass "$g")" = true ] && ok=$((ok + 1))
    jq -r '"| \(.app) | \(.ecosystem_expected) | \(.traits_found | join(", ")) \(if .ecosystem_recognised then "(recognised)" else "(**not recognised**)" end) | \(.steps_detected) of \(.steps_ran) | \(.benign_causes) | \(if .pass then "pass" else "held back" end) |"' "$g"
  done < <(find "$SRC" -type f -name '*-gate.json' | sort)
  echo
  echo "$ok of $n unknown applications pass the gate."
} >> "$REPORT"
echo "placed $placed, unchanged $same, held back $held, fragment files written $fragments" >&2
