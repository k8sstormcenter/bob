<!--
Maintainer: Constanze Roedig <constanze.roedig@gmail.com>
SPDX-License-Identifier: Apache-2.0
Licensed under the Apache License, Version 2.0; see LICENSE.
All trademarks are expressly reserved.
-->
🥳 We were selected by the eBPF Foundation for their [Community& Advocacy Fellowship](https://ebpf.foundation/ebpf-foundation-announces-2026-community-advocacy-fellowship-recipients/)

🚨 Newly released: the counterpart [Sovereign-SOC-Chart](https://github.com/k8sstormcenter/soc/blob/main/skaffold.yaml) that contains the (alpha) runtime security stack, for which this tool is built.

The draft spec maybe found [here](https://github.com/k8sstormcenter/sbob-spec/blob/main/spec/sbob-v0.3.2.md) , this repo is using `simulated attacks only`, so if you see a CNCF application getting a detection, that means we could detect the `weakness`, not that it `has` a weakness. This is not a pen-test-tool!

### 🗺️ Roadmap — coming soon

| | Feature | When |
|---|---|---|
| 1 | MCP server: produce an SBOB for your own application | soon |
| 2 | Signature fragment release of node-agent | ~January 2027 (fork and open PR to upstream) |
| 3 | Auto-suggestion of SBOBs from discovery in a live cluster | TBD |

# Software Bill of Behavior SBOB 

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/k8sstormcenter/bob/badge)](https://scorecard.dev/viewer/?uri=github.com/k8sstormcenter/bob) [![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16510/badge)](https://www.bestpractices.dev/projects/16510)

Imagine a software vendor distills all their knowledge of their own testing into a standard file and ships it `with each update` . Just like a Container Package-Insert (Packungsbeilage) 📦📃🩻


An SBOB is a profile that provides contrast between intended benign and malicious runtime behaviors. 

It's understood to be an abstraction of linux kernel level behavior to express `intent` across systems:

- **to explicitly test for false-negatives**: each attack type can be verified as 'blind' or 'detectable'
- **for continuous anomaly detection at runtime**: allows end-users to calibrate their Detection/Reponse 

 ![Flux helm-controller: simulated post-exploitation signatures under its bound SBoB, step by step](docs/contrast/flux-helm.gif) 

 🚨GOAL for 2027: 90 percent of all CNCF projects (that run on linux-k8s) get an SBOB 

<img width="3226" height="2744" alt="BoBverticalboth_registered" src="https://github.com/user-attachments/assets/4696c374-289b-4449-9a5d-81f3682c01a2" />

`scale is hard in security` and thats the main reason why a solid runtime expectation `needs` to be distributed from the entity that has the knowledge of the implementation details AND the test cases AND the tooling AND the requirements.


**Trademark:** Bill of Behavior is a registered trademark by Constanze Roedig, all rights reserved  





### Stay informed when more applications get SBOBs
Subscribe to the newsletter [https://billofbehavior.com](https://fusioncore.kit.com/86141f7462), follow us on [Linkedin](https://www.linkedin.com/in/croedig/), or talk to us on [slack](https://join.slack.com/t/k8sstorm/signup) 






### Format/Spec
[Specification](https://billofbehavior.com/bob/docs/spec/) for the [Kubescape reference implementation](https://kubescape.io/docs/operator/bill-of-behavior/).






## Does your application have a good SBoB?

```mermaid
flowchart LR
    app(["Your application<br/>as Kubernetes manifests"]):::bring
    traffic(["Its usual traffic<br/>a client doing what users do"]):::bring
    learn["Learn<br/>what it executes,<br/>opens, connects to"]:::tool
    gen["Generalize<br/>allow list + subtract list<br/>for its ecosystem"]:::tool
    replay["Usual traffic again,<br/>SBoB bound"]:::tool
    sim["Simulate<br/>common CVE types<br/>of that ecosystem"]:::tool
    kpi{"D · N · P<br/>all zero?"}:::outcome
    sbob(["An SBoB to ship<br/>with your release"]):::outcome
    fix(["Improve the traffic,<br/>run again"]):::bring

    app --> learn
    traffic --> learn
    learn --> gen --> replay
    replay -->|"must stay silent"| sim
    sim -->|"every step must alert"| kpi
    kpi -->|yes| sbob
    kpi -->|no| fix

    classDef bring fill:#e8f1ff,stroke:#3b6fd4,stroke-width:2px,color:#12284c
    classDef tool fill:#ffffff,stroke:#57606a,stroke-width:2px,color:#1f2328
    classDef outcome fill:#e3f6e8,stroke:#2e8b57,stroke-width:2px,color:#0f3d24
```

Blue is yours, white is bobctl, green is the result.

- **You bring the usual traffic.** Only you know what normal looks like: a client that reads, writes, logs in, runs the backup.
- **bobctl finds the ecosystem** (native code, JVM, Node.js, Go, PHP) and writes the SBoB: a broad allow list, and a subtract list of what stays denied.
- **bobctl simulates the common CVE types of that ecosystem**: a shell started by the server, a download tool, a credential file read. Stand-ins only; nothing is exploited.
- **D, N, P**: steps not detected, alerts under your usual traffic, additional alerts on different infrastructure

| | |
|---|---|
| ![MongoDB](docs/contrast/mongodb.gif) | **MongoDB as unknown to bobctl:** only applicationtype=database. |
| ![nginx](docs/contrast/nginx2root.gif) | **Nginx2root.** nginx serving static files over TLS, under the same check. |

The GIF at the top of this page is Flux's helm-controller. In each GIF: left, what was tried and detected; middle, the SBoB (allow list as bars, subtract list below); right, D, N and P.

## An SBoB in fragments

One file per container is still the simplest SBoB. The examples now also come as a **bundle**: the same content split into fragments, so that each party writes and signs only what it knows.

| fragment | holds | written by |
|---|---|---|
| `base` | what the software needs wherever it runs: its programs, the files they open | the vendor |
| `overlay` | later additions, for example what operators run inside the container (a backup, a dump) | whoever operates it |
| `admission` | what the place of deployment adds: the network peers | the platform |
| `runtime` | what the container runtime itself does while it sets a container up or enters it, before the program starts | learned per cluster; examples follow |

- A bundle governs one container and is named `<label>-<container>`. The agent assembles it from every fragment that carries that name.
- Under `example/`, the fragments sit beside the SBoB they add up to: `cp-redis.yaml` and `cp-redis.base.yaml`, `cp-redis.overlay-operations.yaml`, `cp-redis.admission.yaml`. An init container has its own: `cp-<app>.init-<container>.base.yaml`.
- `bobctl bundle base.yaml operations.yaml --name <label>-<container> -d out/` writes the fragments from an SBoB or from a base and its overlays.
- The fragments here are unsigned. The agent only assembles fragments signed by a key that its trust policy lists for that class, and a bundle that does not verify denies everything. Sign them with your own keys; signing and the trust policy ship with the agent release on the roadmap above.

## What else is new

- **Narrower path patterns.** A changing part inside a path segment is now a pattern of its own: `/etc/envoy/..⋯` matches the dated directory of a mounted ConfigMap and nothing else in `/etc/envoy`, where the SBoB used to allow any name there. bobctl writes these since v0.1.32; they need an agent that understands them (kubescape-operator chart `1.41.0-duckling231` or later).
- **The runtime stage is kept apart.** What `runc` does to start a container, or to enter it for a `kubectl exec`, is no longer mixed into the application's profile. It is learned into a document of its own class, `runtime`.
- **Host fingerprint.** A learned profile of a node comes in parts, and each part records what it was learned on: the kernel part its kernel release, build and architecture; the packages part the OS and its package database; the runtime part the container runtime, the CNI and their versions. The label `sbob/host-fingerprint` is a short hash of those fields, so two nodes with the same kernel, the same packages or the same runtime are recognisable as such, and a host fragment is not mistaken for one of another kernel.
- **A second cluster.** Every SBoB is bound once more on a fresh cluster with another network plugin and other pod and service addresses. Alerts that appear only there are the P in D, N, P.
- **Incomplete learning is refused.** `bobctl generalize --require-complete` and `bobctl learn --require-complete` reject a learned profile when the sensor did not see the container from its start.
- **Parked applications.** An application that cannot pass for a reason outside its SBoB is listed in `.github/contrast/parked.txt` with the reason and shown as parked, neither pass nor fail. Today: PostgreSQL, whose learned profile exceeds the storage size limit.

## Using bobctl

```bash
curl -fsSL -o bobctl https://github.com/k8sstormcenter/bob/releases/download/v0.1.33/bobctl-linux-amd64
chmod +x bobctl && sudo mv bobctl /usr/local/bin/
```
Release binaries are cosign-signed (`bobctl-linux-amd64.sigstore.json`). Versions are currently being published in rapid succession, verbs and functionality are changing.

| You want to | Run |
|---|---|
| fetch what the agent learned | `bobctl get <profile> -n NS -o yaml > profiles/app.yaml` |
| turn it into an SBoB | `bobctl generalize -d profiles/ --sbob <label>-<container> -n NS -o sbob.yaml` |
| check that the agent will accept it | `bobctl validate --file sbob.yaml` |
| put it on the cluster | `bobctl apply -f sbob.yaml -n NS`, then label the pod template `kubescape.io/user-defined-profile: <label>` |
| split it into fragments | `bobctl bundle sbob.yaml --name <label>-<container> -d fragments/` |
| see what changed between two versions | `bobctl diff --file-a old.yaml --file-b new.yaml` |
| check recorded alerts against it, offline | `bobctl replay -p sbob.yaml -a alerts/` |
| run a suite of your own against it | `bobctl simulate --suite suite.yaml -n NS` |

The simulation of common CVE types and the three numbers run in this repository's `Contrast` workflow; its steps are not published. `bobctl --help` lists more verbs. They maintain the examples here, and you do not need them to start.

### Examples

| Path | What |
|---|---|
| `example/argo/`, `example/cert-manager/`, `example/cloudnative-pg/`, `example/distribution/`, `example/envoy/`, `example/falco/`, `example/flux/`, `example/keycloak/`, `example/opentelemetry/`, `example/strimzi/`, `example/zot/` | SBoBs the `Contrast` workflow produced, one directory per CNCF project |
| `example/contrast/` | SBoBs the `Contrast` workflow produced for all other software, one file per application |
| `example/nats/` | a walkthrough for an application nobody prepared: from an empty cluster to a bound SBoB for NATS, with the public bobctl only |
| `example/php2shell/`, `example/php2shell-wordpress/` | the two applications that are also tested with a real exploit as shown at [KubeConNA](https://www.youtube.com/watch?v=FMKW3oa5g5g) |
