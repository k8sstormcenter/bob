# pqc-scan

Answers one question about a project that runs on Kubernetes: **which of its TLS already uses a post-quantum key exchange, and which does not.**

The action installs the project on a throwaway k3s on the GitHub runner, the way the project publishes itself, and looks at its TLS from two sides:

1. **What every port serves.** Every TCP port of every Service and every declared container port in the project's namespaces is asked, with OpenSSL 3.5, which TLS versions and key-exchange groups it accepts, and what a current client gets by default.
2. **What the project's own connections did.** A standalone PEM, the Pixie edge module run on its own, reads the ClientHello and ServerHello of every handshake on the node from the kernel. That shows the connections the project opens itself: to the API server, to registries, to webhooks, to whatever it is configured to talk to. A project without a single listening TLS port still shows up here.

The sensor image is built in the open in [k8sstormcenter/pixie](https://github.com/k8sstormcenter/pixie), a fork of pixie-io/pixie: [source](https://github.com/k8sstormcenter/pixie/tree/release/pem-direct/v0.1.0-rc.3/src/vizier/services/agent/pem), [release workflow](https://github.com/k8sstormcenter/pixie/blob/release/pem-direct/v0.1.0-rc.3/.github/workflows/pem_direct_release.yaml). Its source is 100 percent Pixie code under [Apache-2.0](https://github.com/k8sstormcenter/pixie/blob/release/pem-direct/v0.1.0-rc.3/LICENSE).

The result is a table in the job summary, and a JSON report, a CycloneDX CBOM and the raw data as an artifact. The cluster exists only on the runner and ends with the job; what the action sends anywhere is the artifact it uploads to the run. The action needs no secret, no account and no image that is not public.

## Use it in your project

Add one workflow to the project's repository. [EXAMPLES.md](EXAMPLES.md) has five to start from, one of them for a list of projects, and [AGENTS.md](AGENTS.md) is the order of work for an agent that adds the scan to a project. `install` holds the commands a user of the project would type; use the chart, operator or manifest the project publishes, and pin the version.

```yaml
name: pqc-scan
on:
  workflow_dispatch:
  schedule:
    - cron: "17 4 * * 1"

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-22.04
    timeout-minutes: 30
    steps:
      - uses: k8sstormcenter/bob/.github/actions/pqc-scan@<commit>
        with:
          project: kyverno
          namespaces: kyverno
          install: |
            helm repo add kyverno https://kyverno.github.io/kyverno/
            helm install kyverno kyverno/kyverno --version 3.10.0 --namespace kyverno --create-namespace
```

`<commit>` is the full SHA of the commit of this repository you want to run, from the [history of the action](https://github.com/k8sstormcenter/bob/commits/main/.github/actions/pqc-scan). Pin a commit, not a branch: the action runs privileged on your runner.

To scan what a pull request builds instead of the last release, check the repository out first and install from the working tree. The commands run in the workspace:

```yaml
      - uses: actions/checkout@v7
      - uses: k8sstormcenter/bob/.github/actions/pqc-scan@<commit>
        with:
          namespaces: kyverno
          install: helm install kyverno ./charts/kyverno --namespace kyverno --create-namespace
```

A project that only talks when it has work to do gets that work in `exercise`:

```yaml
          exercise: |
            kubectl create namespace demo
            kubectl -n demo run web --image=nginx:1.29 --port=80
```

## Inputs

| Input | Default | |
|---|---|---|
| `install` | required | Shell commands that install the project. `kubectl` and `helm` point at the cluster |
| `namespaces` | required | The namespaces the project installs into, separated by spaces |
| `project` | the repository | Name for the report |
| `exercise` | | Shell commands that make the project do its work |
| `observe-seconds` | `60` | How long the project runs before its connections are read |
| `ready-timeout` | `1800` | Seconds the install may take at most until every workload is ready. The scan stops much earlier when nothing can come of it, see below |
| `require-pq` | `false` | Fail when there is TLS without a post-quantum key exchange. A port that speaks TLS and refused the probe fails it as well: its key exchange is not known. A port without TLS does not |
| `k3s-version` | `v1.33.3+k3s1` | k3s release |
| `pem-image` | pinned by digest | The standalone PEM, released as PEM Direct. It is signed by its release workflow and carries an SBOM and a build provenance; [how to verify them](https://github.com/k8sstormcenter/pixie/blob/release/pem-direct/v0.1.0-rc.3/src/vizier/services/agent/pem/PEM_DIRECT_VERIFY.md) |
| `tools-image` | pinned by digest | Base image of the probe |
| `out-dir` | `$RUNNER_TEMP/pqc-scan` | Directory for the result files. The cluster's `kubeconfig` is in it until the job ends |
| `artifact-name` | `pqc-scan` | Name of the uploaded artifact. Empty uploads nothing. Give every job of a matrix its own name |

### Waiting for the install

`install` needs no `--wait` and no `--timeout`: the scan watches the workloads in `namespaces` itself while the commands run. It goes on as soon as all of them are ready, and it keeps waiting as long as something moves: a pod starts, a container gets ready, an image arrives. It stops, with the reason as an annotation, in the job summary and in the output `failure`, when

- a command of `install` fails;
- a container cannot start as it is (a Secret is missing, its image does not exist, it exits after every start) and nothing else has moved for a minute;
- nothing at all has moved for six minutes;
- `ready-timeout` is over.

Use `--wait` only between two charts when the second needs the first, cert-manager for instance.

## Outputs

| Output | |
|---|---|
| `report` | Path of the report as JSON, schema `pqc-scan/v1alpha1` |
| `summary` | Path of the report as markdown |
| `cbom` | Path of the cryptography bill of materials, CycloneDX 1.6 JSON |
| `served-pq` | Ports that give a current client a post-quantum key exchange |
| `served-classical` | Ports with TLS 1.3 and no post-quantum key exchange |
| `served-legacy` | Ports with TLS and no TLS 1.3 |
| `served-plaintext` | Ports that answer without TLS |
| `served-refused` | Ports that speak TLS and refused the probe's handshake; their key exchange is not known |
| `served-silent` | Ports that are open and answered a TLS hello with nothing |
| `served-old-tls` | Ports with TLS that still accept TLS 1.0 or 1.1 |
| `observed-pq` | Connections of the project that used a post-quantum key exchange |
| `observed-classical` | Connections of the project that used a classical one |
| `observed-unanswered` | Handshakes of the project for which the sensor recorded no ServerHello. A hello to a port that stays silent leaves no record and is not in this number |
| `observed-other` | Handshakes of the cluster and the node, listed and not counted |
| `observed-sensor` | Handshakes of the sensor itself |
| `hello-retries` | Handshakes in which the server asked for another key share (HelloRetryRequest). Each is one connection |
| `handshakes-seen` | Every handshake the sensor recorded in the window |

## Reading the report

A **post-quantum key exchange** means that an ML-KEM group was negotiated, alone or as a hybrid such as `X25519MLKEM768`. That is the part of TLS that protects today's traffic against being recorded now and decrypted later. The pre-standard Kyber groups (`X25519Kyber768Draft00`) are named in the report and not counted as post-quantum.

- *What every declared port serves* has one row per port of the project's Services and per port its containers declare. A port a process listens on without declaring it is not probed. "A current client gets" is the handshake of a client that offers `X25519MLKEM768` first and the classical groups after it, as the Go clients in the CI runs do (Go offers it by default since 1.24).
  - **no TLS**: the port answered the hello with bytes that are not TLS.
  - **TLS, refused the probe**: the port answered with a TLS alert. It speaks TLS and did not accept this client, for a reason a scan cannot remove: it wants a server name, a version or a group the probe does not have. Its key exchange is not known, and the alert number is in the row.
  - **open, said nothing**: the port took the connection and sent nothing, or closed it. Whether it speaks TLS is not known; a protocol that starts TLS later looks like this.
  - **no answer**: nothing took the connection.
  - A port that still accepts TLS 1.0 or 1.1 is counted in `served-old-tls` and named in the summary. It does not change the row's result, which is about the key exchange.
- *What the project's own connections did* has one row per kind of connection. "Client offered post-quantum" tells who has to change: offered and not negotiated means the server declined; not offered means the client is the older side. "12 (5 after a retry)" in the last column means that in five of the twelve the server did not take the group the client sent a key for and asked for another one (HelloRetryRequest). The sensor records such a handshake twice; the report counts it once.
- *Everything else the sensor saw* is the rest, listed and not counted. Nothing the sensor recorded is left out of the report:
  - **cluster**: pods outside the project's namespaces, such as the metrics server of k3s;
  - **node**: processes outside any pod. The API server and the kubelet are here, and so is the container runtime fetching the project's images, which shows whether the registries the project is published on accept a post-quantum key exchange. The runner's own housekeeping is in here too;
  - **sensor**: the PEM itself. It is the only thing the scan adds to the cluster.
  - **unknown**: handshakes the sensor recorded without the socket they ran on, so that neither the pod nor the peer is known. Seen for the server side of PostgreSQL connections; the same connections are in the report in full from their client side, when the client is a pod.

  A peer in bold in that table is a pod of the project: the row is one of the project's connections seen from its other end.
- A handshake belongs to the project when the process that made or took it runs in a pod of the project's namespaces. Where the sensor could not name the pod of a process, the pod that holds the local address is taken, and the row says "(by address)". A connection between two pods of the project is there twice, once from each end, and is counted twice.
- The certificate column is there because the key exchange is only half: the certificates seen in the CI runs are all signed with RSA or ECDSA, and the report does not count that against a port.

## The CBOM

`cbom.json` holds the same findings as a CycloneDX 1.6 cryptography bill of materials, for tools that collect those:

- one `protocol` asset per port that serves TLS and per kind of connection the project made or took, with the TLS version, the cipher suite, and references to the key-exchange groups;
- one `algorithm` asset per group, cipher and hash, with its NIST quantum security level (`0` for what a quantum computer breaks); a hybrid group is a `combiner` that depends on its two parts;
- one `certificate` asset per certificate a port presented, with its signature algorithm;
- where each was found, as `evidence.occurrences`, and what the scan concluded, as `pqc-scan:` properties.

Only the project's own handshakes are in it; the rest of what the sensor saw is in `report.json` under `other`. CI validates the file with `cyclonedx-cli`.

## What it does not tell you

- Only the namespaces named are scanned, and only connections that happen while the scan watches. A code path that was not exercised is not in the report.
- TLS over TCP only. QUIC is not read.
- The probe starts TLS at once. A port that upgrades to TLS inside its own protocol (PostgreSQL up to 16, SMTP, and others that use STARTTLS) is reported as "no TLS" or "open, said nothing" in the first table; its handshakes still appear in the second when something connects to it. PostgreSQL 17 also takes a TLS handshake directly and is probed like any other TLS port.
- The probe connects from the node, not from a pod. A NetworkPolicy does not apply to it: a port that the policy closes to every pod is still reported with what it serves.
- The sensor records a handshake when the answer to the ClientHello arrives. A hello that is never answered leaves no record, so `observed-unanswered` does not count connections to a port that stays silent; the first table shows such a port as "open, said nothing".
- For TLS 1.2 the sensor does not read the group; such a connection is counted as classical, which it is.
- The probe is a client without a certificate. A port that demands one is reported with what its handshake allowed up to that point.
- The scan shows the defaults of one install. A setting that turns a group on or off elsewhere is not found by it.
- It judges the key exchange and nothing else. The signature of a certificate and of a handshake is reported and not judged, although signatures have to move to post-quantum algorithms as well.
- A TLS 1.3 connection that resumes a session without a new key exchange shows no group to the sensor. It is listed with key exchange "not seen" and counted as not post-quantum.
- A pod on the host's network shares the node's address. A handshake of such a pod that the sensor cannot attribute to a process is listed under the node.
- The probe's image is pinned by digest; the packages it adds at run time (bash, jq, OpenSSL) are the current ones of that Alpine release, and the k3s installer is fetched by the tag of the k3s release. `report.json` names the OpenSSL version that probed.

## What it needs

- A GitHub-hosted `ubuntu-22.04` or `ubuntu-latest` runner, or a Linux machine with `sudo`, Docker, Go, `jq`, `kubectl` and `helm`. The sensor loads eBPF programs and runs privileged; do not point the action at a machine you share.
- In the CI runs so far each of the three projects took about three minutes, install included.
- Network access to GitHub, to the registries of the project's images, to `ghcr.io` for the sensor and to the Alpine package mirror for OpenSSL.

## Graduated CNCF projects

The 41 graduated projects in the CNCF landscape on 2026-12-24 ([source](https://landscape.cncf.io/api/projects/all.json)), by whether there is something to install into a cluster. The grouping is ours.

| | Projects |
|---|---|
| Installs into a cluster from its own chart, operator or manifest | Argo, cert-manager, Cilium, CoreDNS, Crossplane, CubeFS, Dapr, Dragonfly, Envoy (as Envoy Gateway), etcd, Falco, Fluentd, Flux, Harbor, Istio, Jaeger, Karmada, KEDA, Knative, KubeEdge, Kubeflow, KubeVirt, Kyverno, Linkerd, NATS, Open Policy Agent (as Gatekeeper), OpenTelemetry (the Collector), Prometheus, Rook, SPIRE, TiKV, Vitess |
| Is the cluster or its runtime; the scan sees it only as the other end of a connection | Kubernetes, containerd, CRI-O |
| A specification, a library or a command-line tool; nothing to install | Buildpacks, CloudEvents, Helm, in-toto, SPIFFE, The Update Framework |

CI in this repository runs the action for CNCF projects whose install failed at first, with the commands that fixed it: Armada, Artifact Hub, Atlantis, Cadence, CAIPE, Capsule and Confidential Containers (`.github/workflows/ci-pqc-scan-action.yaml`).
