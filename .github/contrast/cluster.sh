#!/usr/bin/env bash
set -uo pipefail
K3S_VERSION=${K3S_VERSION:-v1.33.3+k3s1}
K0S_VERSION=${K0S_VERSION:-v1.33.3+k0s.0}
CILIUM_VERSION=${CILIUM_VERSION:-1.20.5}

down() {
  [ -x /usr/local/bin/k3s-uninstall.sh ] && /usr/local/bin/k3s-uninstall.sh > /tmp/k3s-uninstall.log 2>&1
  if command -v k0s >/dev/null 2>&1; then
    sudo k0s stop > /tmp/k0s-stop.log 2>&1
    sudo k0s reset >> /tmp/k0s-stop.log 2>&1
    sudo rm -f /usr/local/bin/k0s
  fi
  return 0
}

nodes_ready() {
  for i in $(seq 1 60); do kubectl get nodes --no-headers 2>/dev/null | grep -q . && break; sleep 3; done
  kubectl wait --for=condition=ready node --all --timeout=300s
}

k3s_up() {
  for try in 1 2 3; do
    curl -sfL https://get.k3s.io | INSTALL_K3S_VERSION=$K3S_VERSION sh -s - --write-kubeconfig-mode 644 "$@" && break
    [ $try = 3 ] && return 1
    echo "k3s install failed, try $try: again in 30 s"; sleep 30
  done
  mkdir -p ~/.kube && sudo cp /etc/rancher/k3s/k3s.yaml ~/.kube/config && sudo chown "$(id -u):$(id -g)" ~/.kube/config
}

up() {
  command -v helm >/dev/null 2>&1 || curl -fsSL https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | bash
  case "$1" in
    k3s)
      k3s_up || return 1
      nodes_ready || return 1
      runc=""; mnt=""; what="k3s $K3S_VERSION with Flannel" ;;
    k3s-cilium)
      k3s_up --cluster-cidr=10.98.0.0/16 --service-cidr=10.99.0.0/16 --cluster-dns=10.99.0.10 --flannel-backend=none --disable-network-policy || return 1
      for i in $(seq 1 30); do kubectl get nodes --no-headers 2>/dev/null | grep -q . && break; sleep 2; done
      helm repo add cilium https://helm.cilium.io > /dev/null
      helm install cilium cilium/cilium --version $CILIUM_VERSION -n kube-system --set operator.replicas=1 --set ipam.mode=cluster-pool --set ipam.operator.clusterPoolIPv4PodCIDRList=10.98.0.0/16 > /tmp/cilium-install.log 2>&1 || { tail -5 /tmp/cilium-install.log; return 1; }
      kubectl -n kube-system rollout status ds/cilium --timeout=300s || return 1
      nodes_ready || return 1
      runc=""; mnt=""; what="k3s $K3S_VERSION with Cilium $CILIUM_VERSION" ;;
    k0s)
      for try in 1 2 3; do
        curl -sSf https://get.k0s.sh | sudo K0S_VERSION=$K0S_VERSION sh && break
        [ $try = 3 ] && return 1
        sleep 30
      done
      sudo k0s install controller --single > /tmp/k0s-install.log 2>&1 && sudo k0s start || { tail -5 /tmp/k0s-install.log; return 1; }
      for i in $(seq 1 60); do sudo k0s kubeconfig admin > /tmp/k0s.kubeconfig 2>/dev/null && [ -s /tmp/k0s.kubeconfig ] && break; sleep 3; done
      mkdir -p ~/.kube && cp /tmp/k0s.kubeconfig ~/.kube/config && chmod 600 ~/.kube/config
      nodes_ready || { kubectl get nodes,pods -A; return 1; }
      kubectl apply -f https://raw.githubusercontent.com/rancher/local-path-provisioner/v0.0.31/deploy/local-path-storage.yaml > /dev/null || return 1
      kubectl patch storageclass local-path -p '{"metadata":{"annotations":{"storageclass.kubernetes.io/is-default-class":"true"}}}' > /dev/null || return 1
      runc=/var/lib/k0s/bin/runc; mnt=/var/lib/k0s; what="k0s $K0S_VERSION with kube-router" ;;
    *) echo "unknown cluster kind $1 (k3s, k3s-cilium, k0s)"; return 2 ;;
  esac
  printf 'export BOB_RUNC=%s BOB_RUNC_MNT=%s CLUSTER_KIND=%s\n' "$runc" "$mnt" "$1" > /tmp/cluster.env
  if [ -n "${GITHUB_ENV:-}" ]; then
    echo "BOB_RUNC=$runc" >> "$GITHUB_ENV"
    echo "BOB_RUNC_MNT=$mnt" >> "$GITHUB_ENV"
    echo "CLUSTER_KIND=$1" >> "$GITHUB_ENV"
  fi
  echo "cluster: $what, pods $(kubectl get nodes -o jsonpath='{.items[0].spec.podCIDR}')${runc:+, runc at $runc}"
}

import() {
  [ -f /tmp/cluster.env ] && . /tmp/cluster.env
  if [ "${CLUSTER_KIND:-k3s}" = k0s ]; then sudo k0s ctr images import -; else sudo k3s ctr images import -; fi
}

case "${1:-}" in
  up) up "${2:-k3s}" ;;
  down) down ;;
  import) import ;;
  *) echo "usage: cluster.sh up <k3s|k3s-cilium|k0s> | down | import"; exit 2 ;;
esac
