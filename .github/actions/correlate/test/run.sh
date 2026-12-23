#!/usr/bin/env bash
# Runs the action's script against a stand-in for BOMHort and against plain files; needs bobctl, curl, jq and python3.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
BOBCTL=${BOBCTL:-bobctl}
work=$(mktemp -d)
port=${PORT:-18473}
ref=registry.example/acme/tiny@sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd
fail() { echo "FAIL: $*" >&2; exit 1; }

mkdir -p "$work/state" "$work/learned" "$work/notready"
echo "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd" >"$work/state/digest"
cat >"$work/state/sbom.json" <<JSON
{"documentDescribes":["SPDXRef-DocumentRoot-R"],"packages":[
{"SPDXID":"SPDXRef-DocumentRoot-R","name":"$ref","versionInfo":"0.0.0"},
{"SPDXID":"SPDXRef-Package-T","name":"tinytool","versionInfo":"1.0-1","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:deb/debian/tinytool@1.0-1?arch=amd64"}],
"annotations":[{"comment":"{\"field\":\"evidence.occurrences\",\"value\":[{\"location\":\"/usr/bin/tinytool\"}]}"}]},
{"SPDXID":"SPDXRef-Package-U","name":"unused","versionInfo":"2.0-1","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:deb/debian/unused@2.0-1?arch=amd64"}],
"annotations":[{"comment":"{\"field\":\"evidence.occurrences\",\"value\":[{\"location\":\"/usr/bin/unused\"}]}"}]}]}
JSON
cat >"$work/state/findings.json" <<JSON
[{"vuln_id":"CVE-0000-0010","severity":"HIGH","purl":"pkg:deb/debian/tinytool@1.0-1?arch=amd64"},
 {"vuln_id":"CVE-0000-0011","severity":"CRITICAL","purl":"pkg:deb/debian/unused@2.0-1?arch=amd64"}]
JSON
mkdir -p "$work/bin"
cat >"$work/bin/grype" <<'SCRIPT'
#!/usr/bin/env bash
set -euo pipefail
case $1 in
  sbom:*) ;;
  *) echo "fake grype received an image reference" >&2; exit 1 ;;
esac
out=
while [ $# -gt 0 ]; do
  if [ "$1" = "--file" ]; then out=$2; shift 2; else shift; fi
done
cat >"$out" <<'JSON'
{"matches":[{"vulnerability":{"id":"CVE-0000-0010","severity":"HIGH","fix":{"versions":[]}},"artifact":{"id":"Package-T","name":"tinytool","version":"1.0-1","purl":"pkg:deb/debian/tinytool@1.0-1?arch=amd64"}}],"source":{"type":"sbom-file","target":"sbom.json"}}
JSON
SCRIPT
chmod +x "$work/bin/grype"

profile() {
  cat <<YAML
apiVersion: profiles.sbob/v1beta1
kind: RuntimeProfile
metadata:
  name: tiny
  annotations: {sbob/status: $1, sbob/completion: complete}
  labels: {sbob/subject-type: container, sbob/workload-container-name: tiny}
subject: container
spec:
  imageID: $ref
  execs:
  - {path: /usr/bin/tinytool, args: [/usr/bin/tinytool]}
YAML
}
profile ready >"$work/learned/in0.yaml"
profile learning >"$work/notready/in0.yaml"

python3 "$here/fake-bomhort.py" "$port" "$work/state" &
server=$!
trap 'kill $server 2>/dev/null; rm -rf "$work"' EXIT
for _ in $(seq 50); do curl -s -o /dev/null "http://127.0.0.1:$port/" && break; sleep 0.1; done

export BOBCTL BOMHORT_URL="http://127.0.0.1:$port" BOMHORT_TOKEN=test-token
echo "== BOMHort supplies the SBOM and the findings and receives the statement"
GRYPE="$work/bin/grype" LEARNED="$work/learned" OUT_DIR="$work/out" \
  GITHUB_OUTPUT="$work/out/github-output" GITHUB_STEP_SUMMARY="$work/out/job-summary.md" "$here/../correlate.sh"
jq -e '.packages[] | select(.name == "tinytool") | .use == "executed" and .vulnerabilities[0].id == "CVE-0000-0010"' "$work/out/correlate.json" >/dev/null || fail "tinytool is executed and carries its finding"
jq -e '.packages[] | select(.name == "unused") | .use == "not-observed"' "$work/out/correlate.json" >/dev/null || fail "unused is not observed"
jq -e '.statements | length == 1 and .[0].status == "under_investigation" and .[0].vulnerability.name == "CVE-0000-0010"' "$work/state/uploaded.openvex.json" >/dev/null || fail "one statement reached BOMHort, on the package in use only"
grep -q '| CVE-0000-0010 | High | tinytool |' "$work/out/correlate.md" || fail "the summary lists the finding in use"
jq -e '.inputs.vulnsSbom != "" and .inputs.vulnsBomhort != ""' "$work/out/correlate.json" >/dev/null || fail "both vulnerability inputs are named"
jq -e '.packages[] | select(.name == "tinytool") | .vulnerabilities[0].sources | index("sbom") and index("bomhort")' "$work/out/correlate.json" >/dev/null || fail "the merged finding preserves both sources"
result_sha=$(sha256sum "$work/out/correlate.json" | awk '{print $1}')
grep -q "^result-sha256=$result_sha$" "$work/out/github-output" || fail "the output hash names the exact result bytes"
grep -q "SHA-256: \`$result_sha\`" "$work/out/job-summary.md" || fail "the job summary names the result hash"

echo "== a learned profile that is not ready is refused and nothing is uploaded"
rm -f "$work/state/uploaded.openvex.json"
if LEARNED="$work/notready" OUT_DIR="$work/out2" "$here/../correlate.sh" 2>"$work/err"; then fail "a profile that is not ready passed"; fi
grep -q 'not ready' "$work/err" || fail "the refusal names the reason: $(cat "$work/err")"
[ ! -e "$work/state/uploaded.openvex.json" ] && [ ! -e "$work/out2/correlate.json" ] || fail "a refused run left a result"

echo "== a wrong token stops the run"
if BOMHORT_TOKEN=wrong LEARNED="$work/learned" OUT_DIR="$work/out3" "$here/../correlate.sh" 2>/dev/null; then fail "a wrong token passed"; fi

echo "== an image BOMHort does not know is named"
sed 's/dddd/eeee/g' "$work/learned/in0.yaml" >"$work/notready/in0.yaml"
if LEARNED="$work/notready" OUT_DIR="$work/out4" "$here/../correlate.sh" 2>"$work/err"; then fail "an unknown image passed"; fi
grep -q 'BOMHort has no SBOM for sha256:eeee' "$work/err" || fail "the message names the digest: $(cat "$work/err")"

echo "== without BOMHort: files in, files out, no upload"
cat >"$work/vi.json" <<JSON
{"matches":[],"source":{"type":"image","target":{"userInput":"$ref"}},"distro":{"name":"debian"}}
JSON
echo '{"matches":[],"source":{"type":"sbom-file","target":"sbom.json"}}' >"$work/vs.json"
BOMHORT_URL='' LEARNED="$work/learned" SBOM="$work/state/sbom.json" VULNS="$work/vi.json
$work/vs.json" OUT_DIR="$work/out5" "$here/../correlate.sh"
jq -e '.summary.executed == 1 and .inputs.vulnsImage != ""' "$work/out5/correlate.json" >/dev/null || fail "the plain run wrote its result"
[ ! -e "$work/out5/runtime.openvex.json" ] || fail "nothing to state, yet a document was written"

echo "== without BOMHort: SBOM + Grype fast path writes result and local OpenVEX without upload"
BOMHORT_URL='' BOMHORT_UPLOAD=false LEARNED="$work/learned" SBOM="$work/state/sbom.json" GRYPE="$work/bin/grype" \
  GITHUB_OUTPUT="$work/out6-gh" OUT_DIR="$work/out6" "$here/../correlate.sh"
jq -e '.packages[] | select(.name == "tinytool") | .use == "executed" and .vulnerabilities[0].id == "CVE-0000-0010"' "$work/out6/correlate.json" >/dev/null || fail "fast path placed Grype finding on executed package"
jq -e '.statements | length == 1 and .[0].status == "under_investigation"' "$work/out6/runtime.openvex.json" >/dev/null || fail "fast path wrote local OpenVEX document"
grep -q '^uploaded=false$' "$work/out6-gh" || fail "fast path reported uploaded=false"
if [ -n "${KEEP:-}" ]; then
  mkdir -p "$KEEP"
  cp -r "$work/learned" "$work/state/sbom.json" "$work/vi.json" "$work/vs.json" "$KEEP"/
fi
echo "PASS"
