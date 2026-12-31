# pqc-scan: examples

One complete workflow, and four changes to it. Copy the workflow to `.github/workflows/pqc-scan.yaml`, put a commit in place of `<commit>`, and change `install` and `namespaces` to your project. Inputs, outputs and the report are explained in the [README](README.md).

`<commit>` is the full SHA of the newest commit in the [history of the action](https://github.com/k8sstormcenter/bob/commits/main/.github/actions/pqc-scan). A run takes about three minutes and builds a cluster, so do not run it on every push.

| You want | Go to |
|---|---|
| to scan a released Helm chart | [1](#1-a-released-helm-chart) |
| to scan a manifest, or a project that is idle until it is used | [2](#2-a-manifest-and-work-for-the-project) |
| to scan what a pull request builds | [3](#3-the-image-a-pull-request-builds) |
| to fail the job on a result | [4](#4-your-own-rule-on-the-result) |
| to scan many projects from one list | [5](#5-many-projects-from-one-list) |

The sensor image is built in the open in [k8sstormcenter/pixie](https://github.com/k8sstormcenter/pixie), a fork of pixie-io/pixie: [source](https://github.com/k8sstormcenter/pixie/tree/release/pem-direct/v0.1.0-rc.3/src/vizier/services/agent/pem), [release workflow](https://github.com/k8sstormcenter/pixie/blob/release/pem-direct/v0.1.0-rc.3/.github/workflows/pem_direct_release.yaml). Its source is 100 percent Pixie code under [Apache-2.0](https://github.com/k8sstormcenter/pixie/blob/release/pem-direct/v0.1.0-rc.3/LICENSE).

## 1. A released Helm chart

```yaml
name: pqc-scan
on:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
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

The tables are in the run's summary. `report.json`, `report.md` and `cbom.json` are in the artifact `pqc-scan`.

Keep these three in every variant:

- the action pinned to a commit, never a branch;
- `permissions: contents: read` and no secret;
- a GitHub-hosted runner, `ubuntu-latest` or `ubuntu-22.04`.

## 2. A manifest, and work for the project

A webhook, a gateway or a database opens no connection until something uses it. `exercise` is that use. Replace the `with:` block of example 1:

```yaml
        with:
          project: cert-manager
          namespaces: cert-manager
          install: |
            kubectl apply -f https://github.com/cert-manager/cert-manager/releases/download/v1.22.0/cert-manager.yaml
          exercise: |
            cat >"$RUNNER_TEMP/certificate.yaml" <<'EOF'
            apiVersion: cert-manager.io/v1
            kind: ClusterIssuer
            metadata:
              name: selfsigned
            spec:
              selfSigned: {}
            ---
            apiVersion: cert-manager.io/v1
            kind: Certificate
            metadata:
              name: example
              namespace: default
            spec:
              secretName: example-tls
              dnsNames:
                - example.internal
              issuerRef:
                name: selfsigned
                kind: ClusterIssuer
            EOF
            timeout 180 bash -c 'until kubectl apply -f "$0"; do sleep 5; done' "$RUNNER_TEMP/certificate.yaml"
            kubectl -n default wait --for=condition=Ready certificate/example --timeout=120s
```

- The action waits for every workload of `namespaces` before `exercise` starts. `install` needs no `--wait`.
- The retry loop is there because the API server trusts a new webhook only a moment after its rollout.
- What `exercise` creates outside `namespaces` is not in the report.

## 3. The image a pull request builds

Build the image, put it into the cluster's image store, and install the chart from the working tree. Replace the trigger and the steps of example 1:

```yaml
on:
  pull_request:
    paths:
      - Dockerfile
      - charts/**
```

```yaml
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - uses: k8sstormcenter/bob/.github/actions/pqc-scan@<commit>
        with:
          project: myproject
          namespaces: myproject
          install: |
            docker build -t myproject:pr .
            docker save myproject:pr | sudo k3s ctr images import -
            helm install myproject ./charts/myproject --namespace myproject --create-namespace \
              --set image.repository=myproject --set image.tag=pr --set image.pullPolicy=Never
```

- `install` runs after the cluster is up, which is why the import is part of it.
- `pullPolicy=Never` makes the pod run the image that was just built.
- Without `paths`, every pull request builds a cluster.

## 4. Your own rule on the result

`require-pq: true` fails the job for any TLS without a post-quantum key exchange, also for connections the project opens to others. This variant fails only for what the project serves itself. Give the scan step an `id` and add one step after it:

```yaml
      - id: scan
        uses: k8sstormcenter/bob/.github/actions/pqc-scan@<commit>
        with:
          project: kyverno
          namespaces: kyverno
          install: |
            helm repo add kyverno https://kyverno.github.io/kyverno/
            helm install kyverno kyverno/kyverno --version 3.10.0 --namespace kyverno --create-namespace

      - name: Every port of ours that serves TLS gives a post-quantum key exchange
        env:
          REPORT: ${{ steps.scan.outputs.report }}
        run: |
          jq -r '.served[]
            | select(.verdict == "classical" or .verdict == "legacy")
            | "\(.target) serves TLS \(.modern_client_gets.version // "?") with \(.modern_client_gets.group // "no group")"' "$REPORT" | tee "$RUNNER_TEMP/not-pq.txt"
          test ! -s "$RUNNER_TEMP/not-pq.txt"
```

The verdicts for a port are `pq`, `classical`, `legacy`, `plaintext`, `refused`, `silent` and `closed`. The counts are also outputs of the step, for example `steps.scan.outputs.served-pq`.

## 5. Many projects from one list

One repository scans a list of projects, one job each. This is how [cncf/sbom](https://github.com/cncf/sbom/blob/main/.github/workflows/pqc-scan-cncf.yaml) scans the CNCF projects. The list is a JSON file in the repository:

```json
{"include": [
  {"project": "kyverno", "namespaces": "kyverno",
   "install": "helm repo add kyverno https://kyverno.github.io/kyverno/\nhelm install kyverno kyverno/kyverno --version 3.10.0 --namespace kyverno --create-namespace\n"}
]}
```

```yaml
name: pqc-scan
on:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  matrix:
    runs-on: ubuntu-latest
    outputs:
      matrix: ${{ steps.m.outputs.matrix }}
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - id: m
        run: echo "matrix=$(jq -c '{include: [.include[] | {project}]}' pqc-matrix.json)" >> "$GITHUB_OUTPUT"

  scan:
    name: ${{ matrix.project }}
    needs: matrix
    strategy:
      fail-fast: false
      max-parallel: 10
      matrix: ${{ fromJSON(needs.matrix.outputs.matrix) }}
    runs-on: ubuntu-latest
    timeout-minutes: 45
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - id: entry
        env:
          PROJECT: ${{ matrix.project }}
        run: |
          entry=$(jq -e -c --arg p "$PROJECT" '.include[] | select(.project == $p)' pqc-matrix.json)
          delimiter="pqc-$(date +%s%N)-$RANDOM"
          {
            echo "namespaces=$(jq -r '.namespaces' <<<"$entry")"
            echo "install<<$delimiter"
            jq -r '.install' <<<"$entry"
            echo "$delimiter"
          } >> "$GITHUB_OUTPUT"

      - uses: k8sstormcenter/bob/.github/actions/pqc-scan@<commit>
        with:
          project: ${{ matrix.project }}
          namespaces: ${{ steps.entry.outputs.namespaces }}
          install: ${{ steps.entry.outputs.install }}
          artifact-name: pqc-scan-${{ matrix.project }}

      - name: Show cluster state on failure
        if: failure()
        env:
          KUBECONFIG: ${{ runner.temp }}/pqc-scan/kubeconfig
        run: |
          [ -s "$KUBECONFIG" ] || exit 0
          kubectl get pods -A -o wide
```

- `artifact-name` must differ per job. Two jobs of one run cannot upload an artifact of the same name.
- Only the project names go through the job output. Each scan job reads its `install` from the file: GitHub drops a job output that contains anything matching a secret, and install commands are free text.
- `fail-fast: false` keeps one project's failure from cancelling the others.
- The cluster's kubeconfig stays at `$RUNNER_TEMP/pqc-scan/kubeconfig` until the job ends, so a step after a failed scan can still look at the pods.
- `k3s-version` sets the Kubernetes release for all projects when the default is too old for one of them.

## When to run it

| Trigger | Use it for |
|---|---|
| `workflow_dispatch` | A scan when somebody asks for one. Start with this |
| `schedule`, weekly | Images that are rebuilt without a commit: the key exchange changes with the Go or OpenSSL version of the build |
| `pull_request` with `paths` | Changes to the image or the chart, as in example 3 |

## What ran

The commands of examples 1 to 4 ran on a GitHub-hosted runner. Example 5 is the workflow of cncf/sbom without its choice of maturity level; that workflow scanned 122 projects in one run on `ubuntu-latest`.
