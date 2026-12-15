#!/usr/bin/env bash
set -euo pipefail

WORK=$RUNNER_TEMP/bomhort
mkdir -p "$WORK/bin"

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

download https://github.com/kubernetes-sigs/kind/releases/download/v0.31.0/kind-linux-amd64 "$WORK/bin/kind" https://github.com/kubernetes-sigs/kind/releases/download/v0.31.0/kind-linux-amd64.sha256sum
download https://get.helm.sh/helm-v4.0.4-linux-amd64.tar.gz "$WORK/helm.tar.gz" https://get.helm.sh/helm-v4.0.4-linux-amd64.tar.gz.sha256sum
download https://dl.k8s.io/release/v1.35.0/bin/linux/amd64/kubectl "$WORK/bin/kubectl" https://dl.k8s.io/release/v1.35.0/bin/linux/amd64/kubectl.sha256
chmod +x "$WORK/bin/kind" "$WORK/bin/kubectl"
tar -xzf "$WORK/helm.tar.gz" -C "$WORK"
mv "$WORK/linux-amd64/helm" "$WORK/bin/helm"
chmod +x "$WORK/bin/helm"
export PATH="$WORK/bin:$PATH"
