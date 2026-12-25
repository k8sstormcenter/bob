# Maintainer: Constanze Roedig <constanze.roedig@gmail.com>
# SPDX-License-Identifier: Apache-2.0
# The report as markdown for the job summary.
def mark: {"pq": "post-quantum", "classical": "classical only", "legacy": "classical, no TLS 1.3",
           "plaintext": "no TLS", "refused": "TLS, refused the probe", "silent": "open, said nothing",
           "closed": "no answer", "not probed": "not probed"}[.] // .;
def cell: tostring | gsub("\\|"; "/");
# The TLS version and key exchange cells of one row of handshakes.
def kx: (if .verdict == "unanswered" then "not completed | " else "\(.version) | " end)
  + (if .verdict == "unanswered" then "" elif .group != "" then .group elif .version == "1.2" then "classical (TLS 1.2)" else "not seen" end);
# "12 (5 after a retry)": connections in which the server first asked for another key share.
def count: "\(.connections)" + (if (.retried // 0) > 0 then " (\(.retried) after a retry)" else "" end);
.totals as $t
| ($t["served-pq"] + $t["served-classical"] + $t["served-legacy"]) as $tls
| ($t["observed-pq"] + $t["observed-classical"]) as $seen
| "## Post-quantum TLS scan: \(.project)",
  "",
  "- **Ports that serve TLS:** \($tls), of which **\($t["served-pq"])** give a current client a post-quantum key exchange"
    + (if $t["served-legacy"] > 0 then ", \($t["served-legacy"]) have no TLS 1.3" else "" end)
    + (if $t["served-old-tls"] > 0 then ". \($t["served-old-tls"]) still accept TLS 1.0 or 1.1" else "" end) + ".",
  "- **Ports without TLS:** \($t["served-plaintext"]). Ports that did not answer: \($t["served-closed"])."
    + (if $t["served-refused"] > 0 then " **Ports that speak TLS and refused the probe: \($t["served-refused"])**; their key exchange is not known." else "" end)
    + (if $t["served-silent"] > 0 then " Ports that are open and said nothing to a TLS hello: \($t["served-silent"]); whether they speak TLS is not known." else "" end),
  "- **Connections the project made or took while it ran:** \($seen), of which **\($t["observed-pq"])** used a post-quantum key exchange"
    + (if $t["observed-unanswered"] > 0 then "; \($t["observed-unanswered"]) more were not completed" else "" end) + ".",
  "",
  "Namespaces `\(.namespaces | join("`, `"))` on k3s `\(.cluster.k3s)`, \(.scanned_at). A post-quantum key exchange here means an ML-KEM group, alone or hybrid, was negotiated.",
  "",
  "### What every declared port serves",
  "",
  "The ports of the project's Services and the ports its containers declare. A port a process listens on without declaring it is not probed.",
  "",
  "| Port | Result | A current client gets | Post-quantum groups accepted | TLS versions | Certificate key |",
  "|---|---|---|---|---|---|",
  (.served[] | "| `\(.target | cell)` | \(.verdict | mark) | "
     + (if .state == "tls" then "\(.modern_client_gets.group) over TLS \(.modern_client_gets.version) | \((.pq_groups | join(", ")) | if . == "" then "none" else . end) | \(.versions | join(", ")) | \(.certificate.key // "" | cell) \(.certificate.bits // "" | cell)"
        elif .state == "refused" then "alert \(.alert // "?") | | | "
        else " | | | " end) + " |"),
  "",
  "### What the project's own connections did",
  "",
  (if (.observed | length) == 0 then "The sensor saw no TLS handshake of these namespaces in the window." else
   "| Pod | Side | Peer | Port | Server name | TLS | Key exchange | Client offered post-quantum | Connections |",
   "|---|---|---|---|---|---|---|---|---|",
   (.observed[] | "| `\(.pod | cell)`\(if .attributed == "address" then " (by address)" else "" end) | \(.role) | \(.peer | cell) | \(.port) | \(.server_name | cell) | \(kx) | \(if .client_offered_pq then "yes" else "no" end) | \(count) |")
   end),
  "",
  "A row that says the client offered post-quantum but the key exchange is classical names the server as the side to change, and the other way round. \"After a retry\" means the server did not take the group the client sent a key for and asked for another (HelloRetryRequest); such a connection is counted once.",
  "",
  "### Everything else the sensor saw",
  "",
  "Listed, not counted. Of the \($t["handshakes-seen"]) handshakes on the node in the window, \($seen + $t["observed-unanswered"]) are the project's (above), \($t["observed-other"]) belong to the cluster and the node, and \($t["observed-sensor"]) to the sensor itself. *cluster* is a pod outside the project's namespaces, *node* a process outside any pod (the API server, the kubelet, the container runtime fetching the project's images, the runner), *sensor* the PEM. A peer in bold is a pod of the project: that row is a connection of the project seen from its other end.",
  "",
  (if ((.other // []) | length) == 0 then "None." else
   "| Whose | Pod | Side | Peer | Port | Server name | TLS | Key exchange | Client offered post-quantum | Connections |",
   "|---|---|---|---|---|---|---|---|---|---|",
   (.other[] | "| \(.scope) | \(if .pod != "" then "`\(.pod | cell)`" else "" end) | \(.role) | \(if .peer_in_project then "**\(.peer | cell)**" else (.peer | cell) end) | \(.port // "") | \(.server_name | cell) | \(kx) | \(if .client_offered_pq then "yes" else "no" end) | \(count) |")
   end)
