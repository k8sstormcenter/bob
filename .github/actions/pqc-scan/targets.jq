# Maintainer: Constanze Roedig <constanze.roedig@gmail.com>
# SPDX-License-Identifier: Apache-2.0
# The TCP ports of one namespace as "<name> <address> <port> <server name>": every port of every Service with
# a cluster address, and every declared container port that no such Service leads to.
.items as $i
| [$i[] | select(.kind == "Service" and .spec.type != "ExternalName" and ((.spec.clusterIP // "None") | . != "None" and . != ""))] as $services
| ($services | map(.metadata.name)) as $names
| [$i[] | select(.kind == "EndpointSlice") | select(.metadata.labels["kubernetes.io/service-name"] as $n | $names | index($n))
   | (.ports // [])[] as $p | (.endpoints // [])[] | (.addresses // [])[] | "\(.):\($p.port)"] as $behind
| ($services[] | . as $s | (.spec.ports // [])[] | select((.protocol // "TCP") == "TCP")
   | "svc/\($s.metadata.namespace)/\($s.metadata.name):\(.port) \($s.spec.clusterIP) \(.port) \($s.metadata.name).\($s.metadata.namespace).svc"),
  ($i[] | select(.kind == "Pod" and .status.phase == "Running" and .status.podIP != null) | . as $p
   | [.spec.containers[] | (.ports // [])[] | select((.protocol // "TCP") == "TCP") | .containerPort] | unique[]
   | select("\($p.status.podIP):\(.)" as $k | $behind | index($k) | not)
   | "pod/\($p.metadata.namespace)/\($p.metadata.name):\(.) \($p.status.podIP) \(.) -")
