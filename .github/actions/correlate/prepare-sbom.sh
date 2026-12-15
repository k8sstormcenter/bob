#!/usr/bin/env bash
set -euo pipefail

: "${APP:?application name}" "${IMAGE_ID:?image reference}" "${RUNNER_TEMP:?runner temp directory}"
WORK=$RUNNER_TEMP/bomhort
INPUT_IMAGE_ID=$IMAGE_ID
mkdir -p "$WORK"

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

ROOT=$(jq -r '(.documentDescribes[0]) // ([.relationships[] | select(.relationshipType == "DESCRIBES") | .relatedSpdxElement][0]) // empty' "$SBOM")
[ -n "$ROOT" ] || { echo "SBOM has no root package: $SBOM" >&2; exit 1; }
IMAGE_ID=$(jq -r --arg root "$ROOT" '.packages[] | select(.SPDXID == $root) | .name' "$SBOM")
case $IMAGE_ID in
  *@sha256:*) ;;
  *)
    case $INPUT_IMAGE_ID in
      *@sha256:*) IMAGE_ID=$INPUT_IMAGE_ID ;;
      *) echo "SBOM root package has no image digest: $IMAGE_ID" >&2; exit 1 ;;
    esac
    ;;
esac
{
  echo "sbom=$SBOM"
  echo "image-id=$IMAGE_ID"
} >>"$GITHUB_OUTPUT"
echo "SBOM image: $IMAGE_ID" >>"$GITHUB_STEP_SUMMARY"
