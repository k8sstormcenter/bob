# Maintainer: Constanze Roedig <constanze.roedig@gmail.com>
# SPDX-License-Identifier: Apache-2.0
# The report as a cryptography bill of materials, CycloneDX 1.6. Input: report.json.
# One protocol asset per port that serves TLS and per kind of connection the project made or took, the
# algorithms they use, and the certificates the ports presented. The node's fetches are not the project's
# cryptography and are left out.
def slug: ascii_downcase | gsub("[^a-z0-9]+"; "-") | ltrimstr("-") | rtrimstr("-");
def aref: "crypto/algorithm/" + slug;

# What is known about an algorithm, by the name the report uses. Quantum levels are NIST's categories 1 to 5;
# 0 is CycloneDX's value for "none of the categories are met", which is what a quantum computer does to the
# classical key exchanges and signatures. Hashes and symmetric ciphers are given no level here.
def catalogue: {
  "X25519MLKEM768":     {name: "X25519MLKEM768", primitive: "combiner", parts: ["X25519", "ML-KEM-768"], quantum: 3, functions: ["keygen", "encapsulate", "decapsulate"], iana: 4588},
  "SecP256r1MLKEM768":  {name: "SecP256r1MLKEM768", primitive: "combiner", parts: ["P-256", "ML-KEM-768"], quantum: 3, functions: ["keygen", "encapsulate", "decapsulate"], iana: 4587},
  "SecP384r1MLKEM1024": {name: "SecP384r1MLKEM1024", primitive: "combiner", parts: ["P-384", "ML-KEM-1024"], quantum: 5, functions: ["keygen", "encapsulate", "decapsulate"], iana: 4589},
  "X25519Kyber768Draft00": {name: "X25519Kyber768Draft00", primitive: "combiner", parts: ["X25519"], functions: ["keygen", "encapsulate", "decapsulate"], iana: 25497},
  "MLKEM512":   {name: "ML-KEM-512", primitive: "kem", set: "512", quantum: 1, functions: ["keygen", "encapsulate", "decapsulate"], oid: "2.16.840.1.101.3.4.4.1", iana: 512},
  "MLKEM768":   {name: "ML-KEM-768", primitive: "kem", set: "768", quantum: 3, functions: ["keygen", "encapsulate", "decapsulate"], oid: "2.16.840.1.101.3.4.4.2", iana: 513},
  "MLKEM1024":  {name: "ML-KEM-1024", primitive: "kem", set: "1024", quantum: 5, functions: ["keygen", "encapsulate", "decapsulate"], oid: "2.16.840.1.101.3.4.4.3", iana: 514},
  "X25519":     {name: "X25519", primitive: "key-agree", curve: "curve25519", classical: 128, quantum: 0, functions: ["keygen", "keyderive"], oid: "1.3.101.110", iana: 29},
  "X448":       {name: "X448", primitive: "key-agree", curve: "curve448", classical: 224, quantum: 0, functions: ["keygen", "keyderive"], oid: "1.3.101.111", iana: 30},
  "P-256":      {name: "ECDH P-256", primitive: "key-agree", curve: "secp256r1", classical: 128, quantum: 0, functions: ["keygen", "keyderive"], iana: 23},
  "P-384":      {name: "ECDH P-384", primitive: "key-agree", curve: "secp384r1", classical: 192, quantum: 0, functions: ["keygen", "keyderive"], iana: 24},
  "P-521":      {name: "ECDH P-521", primitive: "key-agree", curve: "secp521r1", classical: 256, quantum: 0, functions: ["keygen", "keyderive"], iana: 25},
  "ffdhe2048":  {name: "FFDHE-2048", primitive: "key-agree", set: "2048", classical: 112, quantum: 0, functions: ["keygen", "keyderive"], iana: 256},
  "ffdhe3072":  {name: "FFDHE-3072", primitive: "key-agree", set: "3072", classical: 128, quantum: 0, functions: ["keygen", "keyderive"], iana: 257},
  "ffdhe4096":  {name: "FFDHE-4096", primitive: "key-agree", set: "4096", classical: 152, quantum: 0, functions: ["keygen", "keyderive"], iana: 258},
  "AES-128-GCM": {name: "AES-128-GCM", primitive: "ae", set: "128", mode: "gcm", classical: 128, quantum: 1, functions: ["encrypt", "decrypt", "tag"], oid: "2.16.840.1.101.3.4.1.6"},
  "AES-256-GCM": {name: "AES-256-GCM", primitive: "ae", set: "256", mode: "gcm", classical: 256, quantum: 5, functions: ["encrypt", "decrypt", "tag"], oid: "2.16.840.1.101.3.4.1.46"},
  "CHACHA20-POLY1305": {name: "ChaCha20-Poly1305", primitive: "ae", set: "256", classical: 256, functions: ["encrypt", "decrypt", "tag"]},
  "SHA-256":    {name: "SHA-256", primitive: "hash", set: "256", classical: 128, functions: ["digest"], oid: "2.16.840.1.101.3.4.2.1"},
  "SHA-384":    {name: "SHA-384", primitive: "hash", set: "384", classical: 192, functions: ["digest"], oid: "2.16.840.1.101.3.4.2.2"}
};
# The name ML-KEM goes by as a TLS group, to the catalogue's key.
def key: {"ML-KEM-512": "MLKEM512", "ML-KEM-768": "MLKEM768", "ML-KEM-1024": "MLKEM1024"}[.] // .;

def suites: {
  "TLS_AES_128_GCM_SHA256": {ids: ["0x13", "0x01"], uses: ["AES-128-GCM", "SHA-256"]},
  "TLS_AES_256_GCM_SHA384": {ids: ["0x13", "0x02"], uses: ["AES-256-GCM", "SHA-384"]},
  "TLS_CHACHA20_POLY1305_SHA256": {ids: ["0x13", "0x03"], uses: ["CHACHA20-POLY1305", "SHA-256"]},
  "ECDHE-ECDSA-AES128-GCM-SHA256": {ids: ["0xC0", "0x2B"], uses: ["AES-128-GCM", "SHA-256"]},
  "ECDHE-ECDSA-AES256-GCM-SHA384": {ids: ["0xC0", "0x2C"], uses: ["AES-256-GCM", "SHA-384"]},
  "ECDHE-RSA-AES128-GCM-SHA256": {ids: ["0xC0", "0x2F"], uses: ["AES-128-GCM", "SHA-256"]},
  "ECDHE-RSA-AES256-GCM-SHA384": {ids: ["0xC0", "0x30"], uses: ["AES-256-GCM", "SHA-384"]},
  "ECDHE-RSA-CHACHA20-POLY1305": {ids: ["0xCC", "0xA8"], uses: ["CHACHA20-POLY1305", "SHA-256"]},
  "ECDHE-ECDSA-CHACHA20-POLY1305": {ids: ["0xCC", "0xA9"], uses: ["CHACHA20-POLY1305", "SHA-256"]},
  "AES128-GCM-SHA256": {ids: ["0x00", "0x9C"], uses: ["AES-128-GCM", "SHA-256"]},
  "AES256-GCM-SHA384": {ids: ["0x00", "0x9D"], uses: ["AES-256-GCM", "SHA-384"]}
};
def suite: . as $n | (suites[$n] // {uses: []}) as $s
  | {name: $n, algorithms: [$s.uses[] | aref]} + (if $s.ids then {identifiers: $s.ids} else {} end);
def text: if . == null then "" else tostring end;
def props: to_entries | map(select(.value != null and (.value | text) != "") | {name: ("pqc-scan:" + .key), value: (.value | text)});

# Every algorithm a name stands for: itself, and for a hybrid its parts.
def with_parts: . as $n | (catalogue[$n | key] // null) as $c
  | if $c == null then [$n] else [$n] + [($c.parts // [])[] | with_parts[]] end;
def algorithm: . as $n | (catalogue[$n | key] // {name: $n, primitive: "unknown"}) as $c
  | {type: "cryptographic-asset", "bom-ref": ($n | aref), name: $c.name,
     cryptoProperties: ({assetType: "algorithm",
       algorithmProperties: ({primitive: $c.primitive}
         + (if $c.set then {parameterSetIdentifier: $c.set} else {} end)
         + (if $c.curve then {curve: $c.curve} else {} end)
         + (if $c.mode then {mode: $c.mode} else {} end)
         + (if $c.functions then {cryptoFunctions: $c.functions} else {} end)
         + (if $c.classical then {classicalSecurityLevel: $c.classical} else {} end)
         + (if $c.quantum != null then {nistQuantumSecurityLevel: $c.quantum} else {} end))}
       + (if $c.oid then {oid: $c.oid} else {} end))}
    + (if $c.iana then {properties: [{name: "pqc-scan:tls-named-group", value: ($c.iana | tostring)}]} else {} end);
# The category of the parameter set: ML-DSA-44, -65, -87 are 2, 3, 5 (FIPS 204); SLH-DSA is 1, 3, 5 for its 128, 192
# and 256 bit sets (FIPS 205). A post-quantum signature whose set the name does not give is 1, the lowest there is.
def signature_level:
  if test("ML-?DSA"; "i") then (if test("44") then 2 elif test("65") then 3 elif test("87") then 5 else 1 end)
  elif test("SLH-?DSA"; "i") then (if test("128") then 1 elif test("192") then 3 elif test("256") then 5 else 1 end)
  else 0 end;
def signature: . as $n
  | {type: "cryptographic-asset", "bom-ref": ($n | aref), name: $n,
     cryptoProperties: {assetType: "algorithm",
       algorithmProperties: {primitive: "signature", cryptoFunctions: ["sign", "verify"],
         nistQuantumSecurityLevel: ($n | signature_level)}}};

. as $r
| ("pqc-scan/" + ($r.project | slug)) as $root
| [$r.served[] | select(.state == "tls")] as $tls
| [$tls[] | select(.certificate != null) | . as $p
   | {type: "cryptographic-asset", "bom-ref": ("crypto/certificate/" + ($p.target | slug)),
      name: (if (($p.certificate.subject // "") != "") then $p.certificate.subject else "certificate of " + $p.target end),
      cryptoProperties: {assetType: "certificate", certificateProperties: ({certificateFormat: "X.509"}
        + (if (($p.certificate.subject // "") != "") then {subjectName: $p.certificate.subject} else {} end)
        + (if (($p.certificate.issuer // "") != "") then {issuerName: $p.certificate.issuer} else {} end)
        + (if (($p.certificate.not_before_iso // "") != "") then {notValidBefore: $p.certificate.not_before_iso} else {} end)
        + (if (($p.certificate.not_after_iso // "") != "") then {notValidAfter: $p.certificate.not_after_iso} else {} end)
        + (if (($p.certificate.signature // "") != "") then {signatureAlgorithmRef: ($p.certificate.signature | aref)} else {} end))},
      evidence: {occurrences: [{location: $p.target}]},
      properties: ({"public-key": $p.certificate.key, "public-key-bits": $p.certificate.bits} | props)}] as $certs
| [$tls[] | . as $p
   | ([($p.pq_groups // [])[], ($p.classical_groups // [])[], ($p.modern_client_gets.group // empty)] | map(select(. != "")) | unique) as $groups
   | {type: "cryptographic-asset", "bom-ref": ("crypto/protocol/served/" + ($p.target | slug)),
      name: ("TLS " + $p.modern_client_gets.version + " served at " + $p.target),
      cryptoProperties: {assetType: "protocol", protocolProperties: {type: "tls", version: $p.modern_client_gets.version,
        cipherSuites: [$p.modern_client_gets.cipher | suite],
        cryptoRefArray: ([$groups[] | aref] + (if $p.certificate != null then ["crypto/certificate/" + ($p.target | slug)] else [] end))}},
      evidence: {occurrences: [{location: $p.target, additionalContext: "answered a probe that offered X25519MLKEM768 first"}]},
      properties: ({side: "served", verdict: $p.verdict, "negotiated-group": $p.modern_client_gets.group,
                    "versions-accepted": (($p.versions // []) | join(" ")),
                    "post-quantum-groups-accepted": (($p.pq_groups // []) | join(" ")),
                    "client-certificate": $p.client_certificate} | props),
      uses: ($groups + (suites[$p.modern_client_gets.cipher].uses // []))}] as $served
| [$r.observed | to_entries[] | .key as $i | .value as $o
   | {type: "cryptographic-asset", "bom-ref": ("crypto/protocol/observed/\($i)-" + ($o.pod | slug)),
      name: ("TLS " + $o.version + " " + (if $o.role == "client" then "from " else "into " end) + $o.pod),
      cryptoProperties: {assetType: "protocol", protocolProperties: {type: "tls", version: $o.version,
        cipherSuites: [$o.suite | suite],
        cryptoRefArray: (if $o.group != "" then [$o.group | aref] else [] end)}},
      evidence: {occurrences: [{location: $o.pod, additionalContext: "handshake read from the kernel by the sensor"}]},
      properties: ({side: $o.role, verdict: $o.verdict, peer: $o.peer, port: $o.port, "server-name": $o.server_name,
                    "negotiated-group": $o.group, "client-offered-post-quantum": $o.client_offered_pq,
                    "client-offered-groups": (($o.client_offered // []) | join(" ")), connections: $o.connections} | props),
      uses: ((if $o.group != "" then [$o.group] else [] end) + (suites[$o.suite].uses // []))}] as $observed
| ([($served + $observed)[] | .uses[] | with_parts[]] | unique) as $algorithms
| ([$tls[] | .certificate.signature // empty | select(. != "")] | unique) as $signatures
| {bomFormat: "CycloneDX", specVersion: "1.6", serialNumber: ("urn:uuid:" + $serial), version: 1,
   metadata: {timestamp: $r.scanned_at,
     tools: {components: [{type: "application", name: "pqc-scan", version: $tool,
       externalReferences: [{type: "vcs", url: "https://github.com/k8sstormcenter/bob"}]}]},
     component: {type: "application", "bom-ref": $root, name: $r.project},
     properties: ({namespaces: ($r.namespaces | join(" ")), k3s: $r.cluster.k3s, "report-schema": $r.schema} | props)},
   components: ([($served + $observed)[] | del(.uses)] + $certs + [$algorithms[] | algorithm] + [$signatures[] | signature]),
   dependencies: ([{ref: $root, dependsOn: [($served + $observed)[] | ."bom-ref"]}]
     + [($served + $observed)[] | {ref: ."bom-ref", dependsOn: ((.cryptoProperties.protocolProperties.cryptoRefArray
          + [.cryptoProperties.protocolProperties.cipherSuites[].algorithms[]]) | unique)}]
     + [$certs[] | select(.cryptoProperties.certificateProperties.signatureAlgorithmRef != null)
        | {ref: ."bom-ref", dependsOn: [.cryptoProperties.certificateProperties.signatureAlgorithmRef]}]
     + [$algorithms[] | . as $n | (catalogue[$n | key].parts // []) as $p | select(($p | length) > 0) | {ref: ($n | aref), dependsOn: [$p[] | aref]}])}
