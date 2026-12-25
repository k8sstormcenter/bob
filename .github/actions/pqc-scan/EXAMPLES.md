# pqc-scan: examples

Four workflows for a project's own repository. Copy one to `.github/workflows/pqc-scan.yaml`, change `install` and `namespaces` to your project, and start it. What the inputs, the outputs and the report mean is in the [README](README.md).

Each example ran as it stands here on a GitHub-hosted runner, with its trigger replaced by a push to a test branch. One run takes about three minutes and builds a cluster, so none of them runs on every push.

All four have this in common:

- the action is pinned to a commit of this repository. `e9182f7…` is the commit that added it; newer ones are in the [history of the action](https://github.com/k8sstormcenter/bob/commits/main/.github/actions/pqc-scan);
- `permissions: contents: read` and no secret. The scan needs neither a token nor an account;
- `runs-on: ubuntu-22.04`, the runner the action is tested on.

## 1. A released Helm chart, started by hand

The smallest one. It scans what a user gets who installs the published chart, and runs only when somebody presses *Run workflow*.

```yaml
name: pqc-scan
on:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-22.04
    timeout-minutes: 30
    steps:
      - uses: k8sstormcenter/bob/.github/actions/pqc-scan@e9182f79b79b29ee4a14514311d5059ad8623eae
        with:
          project: kyverno
          namespaces: kyverno
          install: |
            helm repo add kyverno https://kyverno.github.io/kyverno/
            helm install kyverno kyverno/kyverno --version 3.10.0 --namespace kyverno --create-namespace --wait --timeout 10m
```

The tables are in the run's summary; `report.json`, `report.md` and `cbom.json` are in the artifact `pqc-scan`.

## 2. A manifest, and something for the project to do

Not every project has a chart, and many open their connections only when they are used. Here the install is the manifest of a release, and `exercise` has the project issue a certificate, so that the API server calls the project's webhook while the sensor watches. The schedule runs it every Monday.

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
      - uses: k8sstormcenter/bob/.github/actions/pqc-scan@e9182f79b79b29ee4a14514311d5059ad8623eae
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
            # The webhook takes a moment after the rollout until the API server trusts it.
            timeout 180 bash -c 'until kubectl apply -f "$0"; do sleep 5; done' "$RUNNER_TEMP/certificate.yaml"
            kubectl -n default wait --for=condition=Ready certificate/example --timeout=120s
```

The action waits for every Deployment, StatefulSet and DaemonSet of the namespaces before `exercise` starts, so `install` does not have to wait itself. Whatever `exercise` creates outside the project's namespaces is not part of the report.

## 3. The image a pull request builds

The examples above scan a release. This one scans the change: it builds the image from the pull request, puts it into the cluster's image store and installs the chart from the working tree. `install` runs after the cluster is up, which is why the import is part of it.

```yaml
name: pqc-scan
on:
  pull_request:
    paths:
      - Dockerfile
      - charts/**

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-22.04
    timeout-minutes: 30
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: k8sstormcenter/bob/.github/actions/pqc-scan@e9182f79b79b29ee4a14514311d5059ad8623eae
        with:
          project: myproject
          namespaces: myproject
          install: |
            docker build -t myproject:pr .
            docker save myproject:pr | sudo k3s ctr images import -
            helm install myproject ./charts/myproject --namespace myproject --create-namespace \
              --set image.repository=myproject --set image.tag=pr --set image.pullPolicy=Never \
              --wait --timeout 10m
```

Change the image name, the chart's path and the three `--set` values to what your chart calls them. `pullPolicy=Never` makes sure the pod runs the image that was just built and not one from a registry. This example ran with a one-file TLS server and a two-template chart standing in for a project.

## 4. Your own rule on the result

`require-pq: true` fails the job for any TLS without a post-quantum key exchange, the connections the project opens to others included. A project often cannot change what the other side offers. This workflow fails only for what the project serves itself and leaves the rest as a report.

```yaml
name: pqc-scan
on:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-22.04
    timeout-minutes: 30
    steps:
      - id: scan
        uses: k8sstormcenter/bob/.github/actions/pqc-scan@e9182f79b79b29ee4a14514311d5059ad8623eae
        with:
          project: kyverno
          namespaces: kyverno
          install: |
            helm repo add kyverno https://kyverno.github.io/kyverno/
            helm install kyverno kyverno/kyverno --version 3.10.0 --namespace kyverno --create-namespace --wait --timeout 10m

      - name: Every port of ours that serves TLS gives a post-quantum key exchange
        env:
          REPORT: ${{ steps.scan.outputs.report }}
          SERVED_PQ: ${{ steps.scan.outputs.served-pq }}
          CONNECTIONS_CLASSICAL: ${{ steps.scan.outputs.observed-classical }}
        run: |
          echo "ports with a post-quantum key exchange: $SERVED_PQ"
          echo "connections of the project without one, not judged here: $CONNECTIONS_CLASSICAL"
          jq -r '.served[]
            | select(.verdict == "classical" or .verdict == "legacy")
            | "\(.target) serves TLS \(.modern_client_gets.version // "?") with \(.modern_client_gets.group // "no group")"' "$REPORT" | tee "$RUNNER_TEMP/not-pq.txt"
          test ! -s "$RUNNER_TEMP/not-pq.txt"
```

The numbers are outputs of the step, the details are in the file the output `report` points to. Its verdicts for a port are `pq`, `classical`, `legacy`, `plaintext`, `refused`, `silent` and `closed`; the README says what each one stands for.

## When to run it

| Trigger | Use it for |
|---|---|
| `workflow_dispatch` | A scan when somebody asks for one. The default to start with |
| `schedule`, weekly | A project whose images or base images are rebuilt without a commit: the key exchange changes with the Go or OpenSSL version of the build |
| `pull_request` with `paths` | Changes to the image or the chart, as in example 3. Without `paths` every pull request builds a cluster |
