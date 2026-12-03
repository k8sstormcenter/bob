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
- **bobctl finds the ecosystem** (native code, JVM, Node.js, Go, PHP, Python) and writes the SBoB: a broad allow list, and a subtract list of what stays denied.
- **bobctl simulates the common CVE types of that ecosystem**: a shell started by the server, a download tool, a credential file read. Stand-ins only; nothing is exploited.
- **D, N, P**: steps not detected, alerts under your usual traffic, additional alerts on different infrastructure

| | |
|---|---|
| ![MongoDB](docs/contrast/mongodb.gif) | **MongoDB as unknown to bobctl:** only applicationtype=database. |
| ![nginx](docs/contrast/nginx2root.gif) | **Nginx2root.** nginx serving static files over TLS, under the same check. |

The GIF at the top of this page is Flux's helm-controller. In each GIF: left, what was tried and detected; middle, the SBoB (allow list as bars, subtract list below); right, D, N and P.

## An SBoB now comes in pieces 🧩

One file per container still works. But `nobody knows everything`: the vendor knows the software, you know your backups, your platform knows your network. So the same SBoB now also ships as a **bundle** of fragments, and everybody writes (and signs) only the piece they actually know.

| fragment | what's in it | who knows that |
|---|---|---|
| `base` | what the software needs anywhere: its programs, the files they open | the vendor |
| `overlay` | what you run inside the container on top: a backup, a dump | you, operating it |
| `admission` | who it talks to in `this` cluster | your platform |
| `runtime` | what runc does to set the container up, before your program even starts. Every entry says who did it: `/runc` | learned per cluster |
| `runtime` (the `-exec` file) | what runc adds when somebody gets `in`: a `kubectl exec`, an exec probe | learned per cluster |

- One bundle per container, named `<label>-<container>`. The agent glues together every fragment carrying that name.
- In `example/` the pieces sit right next to the whole: `cp-redis.yaml` = `cp-redis.base.yaml` + `cp-redis.overlay-operations.yaml` + `cp-redis.admission.yaml` + `cp-redis.runtime.yaml` + `cp-redis.runtime-exec.yaml`. Init containers get their own.
- `bobctl bundle sbob.yaml --name <label>-<container> -d fragments/` cuts an SBoB into pieces for you.
- 🔏 The example fragments are `signed`, with the demo keys that sit in this repo (`example/deprecated/redis/distros/signed-bundles/keys/`). The kubescape-operator chart `1.41.0-duckling245` trusts exactly those keys, so the examples bind out of the box. ⚠️ Everybody has those keys: they prove `nothing`. For anything real, bring your own keys and your own trust policy. The agent only takes a fragment that is signed by a key it trusts for that kind of fragment, and a bundle that doesn't verify means deny-all.

## Also new

- **Tighter paths.** `/etc/envoy/..⋯` now means the dated ConfigMap directory and nothing else. Before, we had to allow any name in there, which is exactly where an attacker would drop a file. Needs bobctl v0.1.32 or newer and the kubescape-operator chart `1.41.0-duckling231` or newer.
- **runc is not your app.** What the container runtime does to start a container, or to get you in with `kubectl exec`, no longer pollutes the application's profile. It gets its own two fragments, and every entry names the process that did it. That replaces the old `anything called runc may do anything` exception. The agent only takes them when its trust policy lists the `runtime` class.
- **Know what it was learned on.** 🔎 Every learned profile now says in plain text where it comes from: `sbob/host-fingerprint-parts: {"arch":"amd64","cgroupVersion":"v2","kernelRelease":"6.8.0-1073-azure","osImage":"Ubuntu 22.04.5 LTS","runtime":"containerd","runtimeVersion":"2.0.5-k3s2",…}`. Readable by a human, no decoder ring, with a short hash of the same fields next to it for machines (`sbob/host-fingerprint`). `bobctl fingerprint sbob.yaml` prints both. Needs the kubescape-operator chart `1.41.0-duckling243` or newer.
- **Your node gets an SBoB too.** A node's profile comes in parts: `node-kernel`, `node-packages`, `node-runtime`, and your own. What a GitHub hosted runner looks like sits in `example/host/`: its `kernel` and its `runtime` part. ⚠️ A host profile binds only in the namespace of the bob-deamon installation: label the node `sbob/user-defined-profile=<binding>` and apply its fragments with `-n <agent namespace>`.
- **It says which spec it speaks.** Every SBoB and every fragment carries `sbob/spec-version`.
- **Same SBoB, different cluster.** Every SBoB gets bound a second time on a fresh cluster with a different CNI and different addresses. If it only alerts there, it wasn't portable: that's the P in D · N · P.
- **No half-learned profiles.** If the sensor wasn't watching from the container's first breath, `--require-complete` says no.
- **PostgreSQL sits this round out.** Its learned profile is too fat for storage right now, so it's parked in `.github/contrast/parked.txt` with that reason until storage can take it. The run shows it as parked, with no pass and no fail.

## Installing bob-daemon 🐝

`bob-daemon` is the agent that watches your containers, `bob-keeper` stores what it learned. Both images are public: no registry login, no pull secret.

```bash
git clone https://github.com/k8sstormcenter/bob && cd bob
make bob-daemon KUBESCAPE_CHART_VER=1.41.0-duckling245
```

Or with plain helm:

```bash
helm upgrade --install kubescape \
  https://github.com/k8sstormcenter/helm-charts/releases/download/kubescape-operator-1.41.0-duckling245/kubescape-operator-1.41.0-duckling245.tgz \
  -n honey --create-namespace \
  --values https://raw.githubusercontent.com/k8sstormcenter/bob/main/kubescape/values.yaml \
  --set nodeAgent.image.repository=docker.io/billofbehavior/bob-daemon \
  --set storage.image.repository=docker.io/billofbehavior/bob-keeper
```

- The chart is still called `kubescape-operator`. The names change with the next chart.
- The namespace you install into (`honey` above) is the one host profiles bind in.

## Using bobctl

```bash
curl -fsSL -o bobctl https://github.com/k8sstormcenter/bob/releases/download/v0.1.34/bobctl-linux-amd64
chmod +x bobctl && sudo mv bobctl /usr/local/bin/
```
Release binaries are cosign-signed (`bobctl-linux-amd64.sigstore.json`). `v0.1.34` is the LTS line: the verbs in the table below stay compatible within it, except `replay` and `simulate`, which are still `experimental`. `bobctl --help` says which is which.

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
| `example/argo/`, `example/cert-manager/`, `example/cloudnative-pg/`, `example/distribution/`, `example/envoy/`, `example/flux/`, `example/keycloak/`, `example/kyverno/`, `example/opentelemetry/`, `example/prometheus/`, `example/zot/` | SBoBs the `Contrast` workflow produced, one directory per CNCF project |
| `example/contrast/` | SBoBs the `Contrast` workflow produced for all other software, one file per application |
| `example/host/` | the node itself: kernel and runtime fragments of a GitHub hosted runner, one directory per runner image |
| `example/nats/` | a walkthrough for an application nobody prepared: from an empty cluster to a bound SBoB for NATS, with the public bobctl only |
| `example/php2shell/`, `example/php2shell-wordpress/` | the two applications that are also tested with a real exploit as shown at [KubeConNA](https://www.youtube.com/watch?v=FMKW3oa5g5g) |
