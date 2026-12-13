#!/usr/bin/env bash
# Joins one container's learned profile with the SBOM and findings of its image; BOMHort is optional as their source and as the receiver of the result.
set -euo pipefail

: "${LEARNED:?directory with the learned profiles of one container}"
BOBCTL=${BOBCTL:-bobctl}
OUT_DIR=${OUT_DIR:-${RUNNER_TEMP:-.}/correlate}
BOMHORT_URL=${BOMHORT_URL:-}
BOMHORT_URL=${BOMHORT_URL%/}
BOMHORT_AUTH=${BOMHORT_AUTH:-bearer}
BOMHORT_UPLOAD=${BOMHORT_UPLOAD:-true}
GRYPE=${GRYPE:-}
mkdir -p "$OUT_DIR"

die() { echo "correlate: $*" >&2; exit 1; }

hdr=$(mktemp)
trap 'rm -f "$hdr"' EXIT
chmod 600 "$hdr"
if [ -n "${BOMHORT_TOKEN:-}" ]; then
  case "$BOMHORT_AUTH" in
    bearer) printf 'Authorization: Bearer %s\n' "$BOMHORT_TOKEN" >"$hdr" ;;
    api-key) printf 'X-API-Key: %s\n' "$BOMHORT_TOKEN" >"$hdr" ;;
    *) die "BOMHORT_AUTH is bearer or api-key" ;;
  esac
fi

bomhort() { curl -fsS --retry 3 --max-time 120 -H @"$hdr" "$@"; }

image_digest() {
  local d
  d=$(grep -rhoE 'imageID.*sha256:[0-9a-f]{64}' "$LEARNED" | grep -oE 'sha256:[0-9a-f]{64}' | sort -u)
  [ "$(printf '%s\n' "$d" | grep -c .)" = 1 ] || die "the learned profiles in $LEARNED name no image digest or more than one"
  printf '%s\n' "$d"
}

sbom_id() {
  local digest id
  digest=$(image_digest)
  id=$(bomhort --get --data-urlencode "digest=$digest" --data-urlencode "page_size=500" "$BOMHORT_URL/api/v1/sboms" |
    jq -r '[.data[]? | select(.sbom_id != null)] | sort_by(.ingested_at) | last | .sbom_id // empty')
  [ -n "$id" ] || die "BOMHort has no SBOM for $digest: upload it first, with image=<reference>@$digest"
  printf '%s\n' "$id"
}

args=(--learned "$LEARNED" --out "$OUT_DIR/correlate.json" --summary "$OUT_DIR/correlate.md" --openvex "$OUT_DIR/runtime.openvex.json")
rm -f "$OUT_DIR/correlate.json" "$OUT_DIR/correlate.md" "$OUT_DIR/runtime.openvex.json" "$OUT_DIR/grype-sbom.json"

id=
if [ -n "$BOMHORT_URL" ]; then
  id=${BOMHORT_SBOM_ID:-$(sbom_id)}
  [[ "$id" =~ ^[0-9a-fA-F-]{36}$ ]] || die "not an SBOM id: $id"
  if [ -z "${SBOM:-}" ]; then
    SBOM=$OUT_DIR/sbom.json
    bomhort -o "$SBOM" "$BOMHORT_URL/api/v1/sboms/$id/download"
  fi
  bomhort -o "$OUT_DIR/bomhort-findings.json" "$BOMHORT_URL/api/v1/sboms/$id/vulnerabilities"
  jq -e 'type == "array"' "$OUT_DIR/bomhort-findings.json" >/dev/null || die "BOMHort returned no list of findings for SBOM $id"
  args+=(--vulns "$OUT_DIR/bomhort-findings.json")
fi

[ -n "${SBOM:-}" ] || die "SBOM is needed when no BOMHORT_URL is given"
if [ -n "$GRYPE" ]; then
  [ -x "$GRYPE" ] || die "grype is not executable: $GRYPE"
  "$GRYPE" "sbom:$SBOM" -o json --file "$OUT_DIR/grype-sbom.json" -q
  args+=(--vulns "$OUT_DIR/grype-sbom.json")
fi
args+=(--sbom "$SBOM")
while IFS= read -r f; do [ -z "$f" ] || args+=(--vulns "$f"); done <<<"${VULNS:-}"
while IFS= read -r f; do [ -z "$f" ] || args+=(--before "$f"); done <<<"${BEFORE:-}"
while IFS= read -r f; do [ -z "$f" ] || args+=(--after "$f"); done <<<"${AFTER:-}"
[ -z "${VEX:-}" ] || args+=(--vex "$VEX")

"$BOBCTL" correlate "${args[@]}"
result_sha256=$(sha256sum "$OUT_DIR/correlate.json" | awk '{print $1}')

uploaded=false
if [ -n "$id" ] && [ "$BOMHORT_UPLOAD" = true ] && [ -s "$OUT_DIR/runtime.openvex.json" ]; then
  [ -s "$hdr" ] || die "BOMHort accepts uploads only with a token"
  code=$(bomhort -o "$OUT_DIR/upload.json" -w '%{http_code}' -X POST -H 'Content-Type: application/json' -H "X-Filename: runtime-$id.openvex.json" \
    --data-binary @"$OUT_DIR/runtime.openvex.json" "$BOMHORT_URL/api/v1/sboms/upload?sbom_id=$id")
  case "$code" in 200 | 202) uploaded=true ;; *) die "BOMHort answered $code to the upload" ;; esac
fi

jq -r '"correlate: \(.summary.executed) packages executed, \(.summary.mapped) mapped, \(.summary.opened) opened, \(.summary.notObserved) not observed, \(.summary.unknownNoVulnerabilityData) without vulnerability data, \(.summary.unplaced) findings unplaced"' "$OUT_DIR/correlate.json"
echo "correlate: OpenVEX statements written: $(jq '.statements | length' "$OUT_DIR/runtime.openvex.json" 2>/dev/null || echo 0), uploaded to BOMHort: $uploaded"

if [ -n "${GITHUB_OUTPUT:-}" ]; then
  {
    echo "result=$OUT_DIR/correlate.json"
    echo "result-sha256=$result_sha256"
    echo "summary=$OUT_DIR/correlate.md"
    echo "openvex=$([ -s "$OUT_DIR/runtime.openvex.json" ] && echo "$OUT_DIR/runtime.openvex.json" || true)"
    echo "uploaded=$uploaded"
    echo "sbom-id=$id"
  } >>"$GITHUB_OUTPUT"
fi
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  printf 'Correlation result: `%s`\n\nSHA-256: `%s`\n\n' "$OUT_DIR/correlate.json" "$result_sha256" >>"$GITHUB_STEP_SUMMARY"
fi
if [ "${JOB_SUMMARY:-false}" = true ] && [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  cat "$OUT_DIR/correlate.md" >>"$GITHUB_STEP_SUMMARY"
fi
