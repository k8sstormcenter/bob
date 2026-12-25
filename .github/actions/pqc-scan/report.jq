# Maintainer: Constanze Roedig <constanze.roedig@gmail.com>
# SPDX-License-Identifier: Apache-2.0
# Joins what the probe was served with what the PEM saw into one report. Numbers are the IANA TLS registries.
def group_name:
  {"23": "P-256", "24": "P-384", "25": "P-521", "29": "X25519", "30": "X448",
   "256": "ffdhe2048", "257": "ffdhe3072", "258": "ffdhe4096", "259": "ffdhe6144", "260": "ffdhe8192",
   "512": "MLKEM512", "513": "MLKEM768", "514": "MLKEM1024",
   "4587": "SecP256r1MLKEM768", "4588": "X25519MLKEM768", "4589": "SecP384r1MLKEM1024",
   "25497": "X25519Kyber768Draft00", "25498": "SecP256r1Kyber768Draft00"}[tostring] // "group \(.)";
# Post-quantum is ML-KEM (FIPS 203). The Kyber draft groups are named and not counted: they are the pre-standard
# version, and their code points are obsolete.
def pq: test("MLKEM");
def version_name: {"772": "1.3", "771": "1.2", "770": "1.1", "769": "1.0"}[tostring] // "version \(.)";
def suite_name:
  {"4865": "TLS_AES_128_GCM_SHA256", "4866": "TLS_AES_256_GCM_SHA384", "4867": "TLS_CHACHA20_POLY1305_SHA256",
   "49195": "ECDHE-ECDSA-AES128-GCM-SHA256", "49196": "ECDHE-ECDSA-AES256-GCM-SHA384",
   "49199": "ECDHE-RSA-AES128-GCM-SHA256", "49200": "ECDHE-RSA-AES256-GCM-SHA384",
   "52392": "ECDHE-RSA-CHACHA20-POLY1305", "52393": "ECDHE-ECDSA-CHACHA20-POLY1305",
   "156": "AES128-GCM-SHA256", "157": "AES256-GCM-SHA384", "47": "AES128-SHA", "53": "AES256-SHA"}[tostring] // "suite \(.)";
# GREASE values are placeholders a client sends on purpose; they name no group.
def grease: (. % 256) == (. / 256 | floor) and (. % 16) == 10;
def body: if type == "string" then (fromjson? // {}) elif type == "object" then . else {} end;
def nums: [.. | select(type == "number")];
def first_text: if type == "array" then (.[0] // "") elif type == "string" then . else "" end;

($namespaces | split(" ") | map(select(. != ""))) as $ns
| ($cluster[0].items // []) as $items
| (reduce ($items[] | select(.kind == "Pod" and .status.podIP != null and (.spec.hostNetwork | not))
           | {key: .status.podIP, value: "pod \(.metadata.namespace)/\(.metadata.name)"}) as $e ({}; .[$e.key] = $e.value)) as $pods
| (reduce ($items[] | select(.kind == "Pod" and .status.podIP != null and (.spec.hostNetwork | not))
           | {key: .status.podIP, value: {namespace: .metadata.namespace, pod: "\(.metadata.namespace)/\(.metadata.name)"}}) as $e ({}; .[$e.key] = $e.value)) as $podinfo
| (reduce ($items[] | select(.kind == "Service" and (.spec.clusterIP // "None") != "None")
           | {key: .spec.clusterIP, value: "svc \(.metadata.namespace)/\(.metadata.name)"}) as $e ({}; .[$e.key] = $e.value)) as $services
| (reduce ($items[] | select(.kind == "Node")
           | ((.status.addresses // [])[] | .address), ((.spec.podCIDR // empty) | split("/")[0] | split(".") | .[3] = "1" | join("."))) as $ip
          ({}; .[$ip] = "the node")) as $nodes
| def who: . as $ip | $services[$ip] // $pods[$ip] // $nodes[$ip] // $ip;
  # One handshake as the PEM recorded it: the ClientHello in req_body, the ServerHello in resp_body.
  # Whose handshake it is. The sensor names the pod of the process; where it could not (a process that had just
  # started, or was gone again), the pod that holds the local address is taken. Nothing is left out for want of an
  # owner: what belongs to no pod is the node's.
  def owner:
    # The namespace is read off the pod's name: the sensor's own namespace column is empty for some rows of a pod
    # it does name (seen for init containers and for the first seconds of a pod).
    if (.pod // "") != "" then {pod: .pod, namespace: (.pod | split("/")[0]), attributed: "process"}
    elif $podinfo[.local_addr // ""] then $podinfo[.local_addr] + {attributed: "address"}
    else {pod: "", namespace: "", attributed: ""} end;
  def scope: . as $n
    | if ($ns | index($n)) then "project" elif $n == "pl" then "sensor" elif $n != "" then "cluster" else "node" end;
  # One handshake as the PEM recorded it: the ClientHello in req_body, the ServerHello in resp_body.
  def handshake:
    (.req_body | body) as $c | (.resp_body | body) as $r
    | (($r.version // null) != null or ($r.cipher_suite // null) != null) as $answered
    | (($r.extensions.supported_versions // []) | nums | first // ($r.version | tonumber? // 0)) as $v
    | ($r.group | tonumber? // 0) as $g
    | [($c.extensions.supported_groups // []) | nums[] | select(grease | not) | group_name] as $offered
    | owner as $own
    # The sensor recorded some handshakes without the socket they ran on (seen for the server side of
    # PostgreSQL): no address, no port, no pod. Such a row is nobody's, and says so, and is not the node's.
    | ((.local_port // -1) < 0 and $own.pod == "") as $nosocket
    | {scope: (if $nosocket then "unknown" else ($own.namespace | scope) end), pod: $own.pod, attributed: $own.attributed,
       role: (if (.trace_role | tostring) == "1" then "client" else "server" end),
       # An address outside the cluster is named by the server name the client asked for; one name has many addresses.
       peer: ((.remote_addr | who) as $w | ($c.extensions.server_name | first_text) as $sn
              | if $nosocket then "not known" elif $w == .remote_addr and $sn != "" then "outside the cluster" else $w end),
       peer_in_project: ((($podinfo[.remote_addr // ""].namespace // "") as $pn | $ns | index($pn)) != null),
       port: (if $nosocket then null elif (.trace_role | tostring) == "1" then .remote_port else .local_port end),
       server_name: ($c.extensions.server_name | first_text),
       version: (if $answered then ($v | version_name) else "" end),
       suite: (if $answered then ($r.cipher_suite | tonumber? // 0 | suite_name) else "" end),
       group: (if $g > 0 then ($g | group_name) else "" end),
       client_offered_pq: ($offered | any(pq)),
       client_offered: $offered}
    | . + {verdict: (if ($answered | not) then "unanswered" elif (.group | pq) then "pq" else "classical" end)};

  [$served[] | . + {verdict:
     (if .state == "tls" then
        (if ((.modern_client_gets.group // "") | pq) then "pq"
         elif ((.versions // []) | index("1.3")) then "classical"
         else "legacy" end)
      elif .state == "plaintext" then "plaintext"
      elif .state == "refused" then "refused"
      elif .state == "silent" then "silent"
      elif .state == "closed" then "closed"
      else "not probed" end)}] as $s

# A handshake in which the server asks for another key share (HelloRetryRequest) is recorded twice, once with
# the request and once with the ServerHello that follows. It is one connection: the record of the request is
# not counted, and the connection is marked as retried. A request that no ServerHello followed stays, as a
# handshake that was not answered. Records are matched by their socket, where the sensor has it.
| def retry: ((.resp_body | body).group_source // "") == "hello_retry_request";
  def socket: if (.local_port // -1) > 0 then "\(.pod // "")|\(.trace_role)|\(.local_addr):\(.local_port)|\(.remote_addr):\(.remote_port)" else null end;
  (reduce ($observed[] | select(retry | not) | socket // empty) as $k ({}; .[$k] = true)) as $finished
| (reduce ($observed[] | select(retry) | socket // empty) as $k ({}; .[$k] = true)) as $asked
| [$observed[] | select(retry)] | length as $retries
| [$observed[]
   | (socket) as $k
   | if retry then (select($k != null and ($finished[$k] | not)) | handshake + {verdict: "unanswered", retried: true})
     else handshake + {retried: ($k != null and ($asked[$k] // false))} end] as $all
| [$all[] | select(.scope == "project")]
  | group_by([.pod, .role, .peer, .port, .server_name, .version, .suite, .group, .client_offered_pq])
  | map(.[0] + {connections: length, retried: (map(select(.retried)) | length)}) as $o

# Everything else the sensor saw, listed and not counted: the cluster's own pods, the node's processes (the API
# server, the kubelet, the container runtime fetching images, the runner), and the sensor itself.
| [$all[] | select(.scope != "project")]
  | group_by([.scope, .pod, .role, .peer, .port, .server_name, .version, .suite, .group, .client_offered_pq])
  | map(.[0] + {connections: length, retried: (map(select(.retried)) | length)}) as $n

| {schema: "pqc-scan/v1alpha1", project: $project, scanned_at: $at, namespaces: $ns,
   cluster: {k3s: $k3s, pem_image: $pem},
   probe: {openssl: ($ARGS.named.openssl // "")},
   totals: {
     "served-pq": ([$s[] | select(.verdict == "pq")] | length),
     "served-classical": ([$s[] | select(.verdict == "classical")] | length),
     "served-legacy": ([$s[] | select(.verdict == "legacy")] | length),
     "served-plaintext": ([$s[] | select(.verdict == "plaintext")] | length),
     "served-refused": ([$s[] | select(.verdict == "refused")] | length),
     "served-silent": ([$s[] | select(.verdict == "silent")] | length),
     "served-old-tls": ([$s[] | select(.state == "tls" and (((.versions // []) | index("1.0")) or ((.versions // []) | index("1.1"))))] | length),
     "served-closed": ([$s[] | select(.verdict == "closed" or .verdict == "not probed")] | length),
     "observed-pq": ([$o[] | select(.verdict == "pq") | .connections] | add // 0),
     "observed-classical": ([$o[] | select(.verdict == "classical") | .connections] | add // 0),
     "observed-unanswered": ([$o[] | select(.verdict == "unanswered") | .connections] | add // 0),
     "observed-other": ([$n[] | select(.scope != "sensor") | .connections] | add // 0),
     "observed-sensor": ([$n[] | select(.scope == "sensor") | .connections] | add // 0),
     "hello-retries": $retries,
     "handshakes-seen": ($all | length)},
   served: $s, observed: $o, other: $n}
