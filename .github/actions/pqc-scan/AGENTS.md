# pqc-scan: for agents

For an agent that was asked to add this scan to the CI of a project. People read the [README](README.md) and the [examples](EXAMPLES.md); this page is the order of work and the mistakes to avoid.

## What you add

One file in the project's repository, `.github/workflows/pqc-scan.yaml`. A repository that scans a list of projects adds a second one, the list. Nothing else: no secret, no permission beyond `contents: read`, no change to the project's code, chart or other workflows.

## Find out first

1. **How the project is installed.** Take the commands from the project's own installation page, with the version pinned. Not from a blog and not from memory. Leave the chart's defaults alone: the scan is of what users get.
2. **Which namespaces the install creates.** All of them go into `namespaces`. A namespace that is missing from the list is left out of the report without an error.
3. **Whether the project opens connections on its own.** A controller that talks to the API server does. A webhook, a gateway or a database is only called when something uses it; for those, write the smallest real use as `exercise`.
4. **When the maintainers want it to run.** If nobody said, it runs by hand (`workflow_dispatch`). A run builds a cluster and takes about three minutes; do not put it on every push.

## Write the workflow

Start from the example that fits and change `install`, `namespaces` and `project`:

| The project | Start from |
|---|---|
| publishes a Helm chart | [example 1](EXAMPLES.md#1-a-released-helm-chart) |
| publishes a manifest, or does nothing until it is used | [example 2](EXAMPLES.md#2-a-manifest-and-work-for-the-project) |
| wants the scan on pull requests that change the image or the chart | [example 3](EXAMPLES.md#3-the-image-a-pull-request-builds) |
| wants the job to fail on a result | [example 4](EXAMPLES.md#4-your-own-rule-on-the-result), or `require-pq: true` |
| is a list of projects scanned from one repository | [example 5](EXAMPLES.md#5-many-projects-from-one-list) |

Keep these as they are in the examples:

- `uses: k8sstormcenter/bob/.github/actions/pqc-scan@<full commit SHA>`. Take the newest commit from the [history of the action](https://github.com/k8sstormcenter/bob/commits/main/.github/actions/pqc-scan). Never a branch name: the action runs privileged on the runner.
- `permissions: contents: read`, a GitHub-hosted runner (`ubuntu-latest` or `ubuntu-22.04`), a `timeout-minutes`.
- If the repository pins the actions it uses by commit, pin `actions/checkout` the same way.

Leave these out unless the maintainers ask for them:

- `require-pq` or any step that fails the job on a result. The scan is a report first.
- A schedule.
- Anything that sends the report somewhere: a commit, a comment, an upload to another service. The artifact of the run is where it lives.

## A list of projects

For a repository that scans many projects, as cncf/sbom does for the CNCF projects:

- One matrix job per project, `fail-fast: false`, and a `max-parallel` so the runners are not all taken at once.
- `artifact-name: pqc-scan-${{ matrix.project }}`. With the default name every job after the first fails at the upload.
- Pass only the project names through the job output and read `install` and `namespaces` from the list file inside the scan job. GitHub drops a job output that contains anything matching a secret.
- Set `k3s-version` once for all projects when one of them needs a newer Kubernetes than the default.
- To see why a project did not come up, add a step with `if: failure()` and `KUBECONFIG: ${{ runner.temp }}/pqc-scan/kubeconfig`. The cluster is still there until the job ends.
- One project's install that fails is that project's row to fix in the list. Do not take the project out to make the run green.

## Run it once before you hand it over

`workflow_dispatch` only starts a workflow that is on the default branch. To run yours from the branch you work on, add a push trigger for that branch, push, read the run, and take the trigger out again before the change is merged:

```yaml
on:
  workflow_dispatch:
  push:
    branches:
      - add-pqc-scan
```

The run is right when:

- the job is green and its summary starts with `Post-quantum TLS scan: <project>`;
- *What every declared port serves* has a row for every port you know the project has. A project's port that is missing means a namespace is missing from `namespaces`;
- *What the project's own connections did* is not empty for a project that talks to anything. If it is empty, the project opened no TLS connection while the scan watched: add `exercise` or raise `observe-seconds`;
- the artifact `pqc-scan`, or the name given as `artifact-name`, holds `report.json`, `report.md` and `cbom.json`.

## When the run fails

The reason is an annotation named `pqc-scan` on the run's page.

| Annotation | What it means | What to do |
|---|---|---|
| `namespace <ns> does not exist after the install` | `namespaces` names something the install did not create | Correct `namespaces` |
| `<project>: the install failed: …` | A command of `install` returned an error; its message is the rest of the line. `no matches for kind … cert-manager.io` means the chart needs cert-manager first; `field not declared in schema` means Helm 4 rejects a field of the chart, `--server-side=false` installs it as Helm 3 did | Fix the `install` commands the way the project documents it. They run with `bash -euo pipefail` in the workspace, so the first failing command ends them |
| `<project> cannot get ready: <pod>, container <name>: …` | The container cannot start as it is: a Secret or a setting is missing, or its image does not exist. For a container that exits, the line ends with its last error message | Give it what it asks for in `install`. A placeholder is enough where only the start depends on it. Do not raise `ready-timeout`: waiting does not help |
| `<project>: nothing has moved for <n>s; not ready: …` | The pods run and do not get ready. They are listed above the message with their events | Read the logs of the pod named |
| `<project> is not ready after <n>s (ready-timeout)` | It was still making progress | Raise `ready-timeout` |
| `line <n> failed: bash -euo pipefail …/exercise.sh` | A command of `exercise` returned an error | The command's own message is at the end of the step's log |
| `require-pq: there is TLS without a post-quantum key exchange` | The gate did what it is for | Nothing to fix in the workflow. Report the rows |
| `k3s did not install`, `the PEM did not start`, `the PEM did not answer`, `the probe did not run` | The scan itself failed, not the project | Run it again once. If it fails the same way, report it to `k8sstormcenter/bob` with the log of the step |

Do not make a failing run green with `continue-on-error`, with a retry loop around the action, or by taking a namespace out.

## What to report

- The link to the run, and the two tables as they are.
- For a row without a post-quantum key exchange, who would have to change. "Client offered post-quantum" in the second table tells it: offered and not negotiated means the server declined; not offered means the client is the older side.
- Do not call a classical result a vulnerability, and do not change the project to turn a row green in the same change. For most ports the key exchange is decided by the Go or OpenSSL version the release was built with; the fix is a rebuild, and that is the maintainers' decision.
- What the scan does not see is in the README under *What it does not tell you*. Say which of those limits apply to the project, for example a database port that starts TLS inside its own protocol.

## Where the sensor comes from

When a maintainer asks what runs privileged on their runner: the sensor image is built in the open in [k8sstormcenter/pixie](https://github.com/k8sstormcenter/pixie), a fork of pixie-io/pixie: [source](https://github.com/k8sstormcenter/pixie/tree/release/pem-direct/v0.1.0-rc.3/src/vizier/services/agent/pem), [release workflow](https://github.com/k8sstormcenter/pixie/blob/release/pem-direct/v0.1.0-rc.3/.github/workflows/pem_direct_release.yaml). Its source is 100 percent Pixie code under [Apache-2.0](https://github.com/k8sstormcenter/pixie/blob/release/pem-direct/v0.1.0-rc.3/LICENSE). The image is pinned by digest in the action and signed by that workflow; the README links how to verify it.

## Never

- `pull_request_target`, a write permission, or a secret in this workflow. A workflow that needs one of them is wrong.
- A self-hosted runner that is shared with other jobs. The sensor loads eBPF programs and sees every handshake on the machine.
