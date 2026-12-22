<!--
Maintainer: Constanze Roedig <constanze.roedig@gmail.com>
SPDX-License-Identifier: Apache-2.0
Licensed under the Apache License, Version 2.0; see LICENSE.
All trademarks are expressly reserved.
-->

# Onboarding a New Application with Public `bobctl`

This guide walks end-users and upstream maintainers through creating, validating, bundling, and binding a **Software Bill of Behavior (SBoB)** for any Kubernetes or Helm application using only the public `bobctl` CLI and `bob-daemon` runtime agent.

It focuses specifically on **installer-deployed applications where you do not have an upstream functional test suite**: official Helm charts, operators, and multi-tier manifests deployed the way production users install them.

For a concrete 25-minute single-service walkthrough from an empty cluster, see [`example/nats/README.md`](../example/nats/README.md).

---

## End-to-End Workflow

```mermaid
flowchart LR
    chart(["Official Helm chart /<br/>operator / manifest"])
    preflight["1. Pre-flight & Discover<br/>bobctl conditions<br/>bobctl discover"]
    learn["2. Deploy & Learn<br/>bobctl learn<br/>--require-complete"]
    gen["3. Generalize & Portable<br/>bobctl generalize<br/>bobctl portable"]
    verify_offline["4. Validate & Contrast<br/>bobctl validate<br/>bobctl contrast"]
    bundle["5. Bundle & Bind<br/>bobctl bundle<br/>bobctl apply --bind"]
    check(["6. Two-Part Check<br/>0 benign alerts +<br/>expected anomaly alerts"])

    chart --> preflight --> learn --> gen --> verify_offline --> bundle --> check
```

---

## 1. Prerequisites & Installing `bob-daemon`

### What you need

- **A disposable Linux Kubernetes cluster** where the host kernel and container runtime are directly visible to eBPF (`k3s` or `k0s` installed natively on a Linux VM is recommended; Docker-in-Docker clusters hide host `runc` boundaries unless configured specifically).
- Standard CLI tools: `kubectl`, `helm`, `make`, `python3`, `jq`.
- This repository checked out (for the `Makefile` and `scripts/enable-rules.py`) and a cosign-signed public `bobctl` release (`v0.2.4` or newer; use `v0.2.4-rc2` while in pre-release):

```bash
git clone https://github.com/k8sstormcenter/bob && cd bob

BOBCTL_VER=v0.2.4-rc2
curl -fsSL -o bobctl "https://github.com/k8sstormcenter/bob/releases/download/${BOBCTL_VER}/bobctl-linux-amd64"
chmod +x bobctl && sudo mv bobctl /usr/local/bin/
bobctl version
```

### Install `bob-daemon` and enable file-access detection (`R0002`)

Always start `bob-daemon` and wait for its eBPF tracers to finish attaching **before** deploying the target application. If a container starts before `bob-daemon` is watching `runc`, the resulting profile will be marked `sbob/completion: partial` and rejected by `--require-complete`.

```bash
# Install bob-daemon + bob-keeper into namespace 'honey' with an 8-minute learning window
make bob-daemon BOB_CHART_VER=1.41.0-duckling287 BOB_LEARN_PERIOD=8m

# Wait for storage and all node-agent eBPF tracers to finish starting
kubectl -n honey rollout status deploy/bob-keeper --timeout=300s
make wait-bob-daemon

# Enable R0002 (unexpected file access), which ships off in the default ruleset
kubectl -n honey get rules.rules.sbob default-rules -o json \
  | python3 scripts/enable-rules.py R0002 \
  | kubectl replace -f -
```

> **Custom `runc` paths:** `bob-daemon` watches `/usr/bin/runc` and `/var/lib/rancher/k3s/data/current/bin/runc` by default. If your node places `runc` elsewhere (check on the node with `ps -eo args | grep -oE '[^ ]*/bin/containerd-shim-runc-v2'`), pass `BOB_RUNC=/path/to/runc` (and `BOB_RUNC_MNT=/mount` if on a separate mount) to `make bob-daemon`.

---

## 2. Install the Application the Way Real Users Install It

Follow the repository's golden rule ([`AGENTS.md`](../AGENTS.md)): **always install an application the way its real users install it.**

- **Use the upstream installer:** official Helm chart, upstream operator, or published release manifest. Never hand-write a minimal `Deployment` around a container image when an upstream chart or operator exists. Charts and operators add `initContainers`, entrypoint wrapper scripts, readiness/liveness probes, sidecars, and `ConfigMap`/`Secret` mount layouts that materially change runtime behavior.
- **Pin every version and image tag:** pin `--version` on Helm charts and avoid floating `:latest` tags so the learned behavior corresponds to an exact, reproducible release.
- **Isolate synthetic traffic generators:** if you run an in-cluster load generator (`curl`, `k6`, or a client script), either run it in an excluded namespace (for example `chain-loadgen`, which `bob-daemon/values.yaml` excludes) or keep it in its own `Deployment` without binding an SBoB to the client pod.

---

## 3. Autodiscovering Benign Traffic, Endpoints & Safe Operator Checks

When onboarding a third-party chart or COTS package, you rarely have an upstream end-to-end test suite ready to point at a live cluster. `bobctl` provides both **offline manifest pre-flight** and **live namespace discovery** to bootstrap benign functional tests (`tests.yaml`) and subtract-safe operator checks (`ops.yaml`).

### Step 3a: Offline pre-flight from a rendered Helm chart

Before touching the cluster, render the chart without hook objects (`--no-hooks`) to inspect its structural security conditions and extract candidate probes, Service routes, and operator commands:

```bash
helm template myapp <repo>/<chart> --version <pinned-version> -n myapp --no-hooks > manifest.yaml

# Inspect Kubernetes design conditions & traits (service-account RBAC, mounts, shared namespaces, egress)
bobctl conditions --manifest manifest.yaml

# Generate initial benign HTTP/probe tests and subtract-safe operator commands offline
bobctl discover --manifest manifest.yaml --out-tests tests.yaml --out-ops ops.yaml
```

### Step 3b: Deploy and run live namespace discovery

Install the chart into its target namespace, wait for rollout, and let `bobctl discover` inspect the live resources and endpoints:

```bash
helm install myapp <repo>/<chart> --version <pinned-version> -n myapp --create-namespace
kubectl -n myapp rollout status deployment,statefulset --timeout=300s

# Discover live endpoints, probes, and safe operator checks
bobctl discover -n myapp --out-tests tests.yaml --out-ops ops.yaml
```

Live `bobctl discover` harvests:

- **Helm `test` hooks** (`helm.sh/hook: test` / `test-success`) defined by the chart maintainer;
- **Pod `startupProbe`, `readinessProbe`, and `livenessProbe` targets**, including HTTP and HTTPS (`:443`) health endpoints;
- **Service, Ingress, OpenAPI (`/openapi.json`, `/swagger.json`), and Prometheus metrics (`/metrics`) routes**;
- **Bounded HTML link discovery** across unauthenticated landing pages so template and static-asset code paths are exercised;
- **Subtract-safe operator commands** (`--version`, configuration syntax checks such as `-t` or `check`) written to `ops.yaml` using direct binary execution rather than shell pipelines or downloaders that would collide with post-exploitation subtract signatures.

### Step 3c: Augmenting `tests.yaml` (or a `traffic` client) for real workflows

Autodiscovery covers probes, public routes, and health checks, but **an SBoB is only as complete as the benign workflows exercised during learning**. Review `tests.yaml` (a `FunctionalTestSuite` manifest) and augment it — or run a companion `traffic` Deployment like [`example/nats/traffic.yaml`](../example/nats/traffic.yaml) — to cover:

1. **Authenticated workflows (sessions, CSRF tokens, API headers):**
   - Exercise login, read, write, and logout flows using cookie jars (`curl -c /tmp/cookies.txt -b /tmp/cookies.txt`), extracted CSRF tokens, or API headers read from files (`curl -H @/var/run/secrets/api-header`).
   - **CRITICAL CREDENTIAL RULE — Never pass secrets in CLI `argv`:** never invoke `curl -u admin:s3cr3t`, `curl -H "Authorization: Bearer ghp_..."`, `mysql -ps3cr3t`, or `--password=...` inside a watched container. `bob-daemon` records process `argv` in the learned `RuntimeProfile`; `bobctl validate` and `examplecheck` reject credential-shaped strings, and custom passwords in `argv` would leak into your profile. Always pass credentials via environment variables, mounted files, stdin, or `-H @file` / `--config` files, and run external HTTP clients outside watched application containers.
2. **Background workers, queues & cron schedules:**
   - Enqueue at least one real job so background worker containers (Celery, Sidekiq, queue consumers) load their Python/JVM/Node modules, open temporary workspaces, and talk to their broker and database inside the learning window.
   - If the chart includes scheduled tasks or `CronJob`-driven endpoints that only fire hourly, trigger one run manually during the learning window.
3. **Benign `401` / `403` / `404` refusals:**
   - Include at least one unauthenticated request (`expectedStatus: 401` or `403`) and one unknown-path request (`expectedStatus: 404`) in `tests.yaml` so authentication middleware, error templates, and audit loggers execute during learning rather than first loading on anomalous traffic in production.

Example `FunctionalTestSuite` structure (`tests.yaml`):

```yaml
apiVersion: bobctl.k8sstormcenter.io/v1alpha1
kind: FunctionalTestSuite
metadata:
  name: myapp-benign
target:
  service: myapp
  namespace: myapp
  port: 8080
  scheme: http
tests:
  - name: readiness
    http:
      method: GET
      path: /healthz
      expectedStatus: 200
  - name: api-list
    http:
      method: GET
      path: /api/v1/items
      expectedStatus: 200
  - name: unauthenticated-refusal
    http:
      method: GET
      path: /api/v1/admin
      expectedStatus: 401
  - name: missing-route
    http:
      method: GET
      path: /does-not-exist
      expectedStatus: 404
```

---

## 4. Learning & Verifying Profile Completeness

Drive your benign traffic and safe operator commands while `bobctl learn` polls the namespace until every `RuntimeProfile` reaches `ready`:

```bash
# Option A: Autodiscover + drive benign checks automatically during the learn window
bobctl learn -n myapp --autodiscover --require-complete --timeout 10m

# Option B: Drive your curated FunctionalTestSuite on every poll tick
bobctl learn -n myapp --functional-tests tests.yaml --require-complete --timeout 10m
```

If you also maintain in-container operator commands (backups, `nats-server -t`, `nginx -t`, `redis-cli ping`, CLI health checks), run them 2–3 times during the `BOB_LEARN_PERIOD` window before `bob-daemon` seals the profile.

### Reading saturation output & the Golden Rule of `sbob/status`

- **Watch saturation:** `bobctl learn` reports profile progress across poll ticks. A healthy run shows `execs`, `opens`, and network peers climbing on the first cycle of traffic and then flattening (saturating) before the learning window closes. If counts are still climbing on the final tick, lengthen `BOB_LEARN_PERIOD` (for example `12m`) so late warm-up tasks are not cut off.
- **`--require-complete` is mandatory for shipping profiles:** it fails immediately if any profile has `sbob/completion: partial` (meaning `bob-daemon` missed container startup or dropped ring-buffer events). Fix this by ensuring `bob-daemon` is healthy *before* installing the workload and rolling the workload cleanly.
- **Golden Rule — Wait for `ready` on running containers, NEVER `completed`:**
  - Long-running containers (`Deployment`, `StatefulSet`, `DaemonSet`) transition from `learning` to **`sbob/status: ready`**. They **never** reach `completed` while the container is still running.
  - **`sbob/status: completed`** is set *only* when a container terminates (such as an `initContainer` or a finished `Job` pod).
  - Never write custom `kubectl` loops waiting for `grep -q completed` on a server pod — use `bobctl learn -n <ns> --require-complete`.

### Export the learned profiles

Once `bobctl learn` succeeds, list and export the learned container `RuntimeProfile` (and optional `runtime` stage profile) to disk:

```bash
mkdir -p myapp-sbob/in

# List all learned RuntimeProfiles in the namespace
bobctl get -n myapp -o wide

# Export the container's learned RuntimeProfile (excluding the separate runtime-stage fragment)
P=$(kubectl get runtimeprofiles -n myapp \
  -l 'sbob/workload-name=myapp,sbob/workload-container-name=myapp,sbob/fragment-class!=runtime' \
  -o jsonpath='{.items[0].metadata.name}')
bobctl get "$P" -n myapp -o yaml > myapp-sbob/in/learned.yaml
```

---

## 5. Generalizing, Making Portable, Validating & Splitting into Fragments

### 5.1 Read live pod conditions (`bobctl conditions`)

Collect the Kubernetes design traits that hold for the live pod and its `ServiceAccount` RBAC (`shared-pid`, `open-egress`, `token-mounted`, etc.) so `generalize` subtracts the matching post-exploitation signatures:

```bash
POD=$(kubectl -n myapp get pods -l app.kubernetes.io/name=myapp -o jsonpath='{.items[0].metadata.name}')
TRAITS=$(bobctl conditions -n myapp --pod "$POD" --container myapp -o traits)
echo "Detected deployment traits: $TRAITS"
```

### 5.2 Generalize into an SBoB (`bobctl generalize`)

Merge the learned profile(s), fold ephemeral paths (PIDs, pod UIDs, rotated ConfigMap symlinks `/etc/myapp/..⋯`), detect the language ecosystem, and attach the subtract list:

```bash
# Run `bobctl signatures list` to see available --signature-type values
# (e.g. web-app, database, cache, queue, proxy, cicd), or use --conservative
# when the workload role is unknown or mixed.
bobctl generalize \
  -d myapp-sbob/in \
  --sbob myapp-myapp \
  -n myapp \
  --require-complete \
  --exec-form regex \
  --signature-type web-app \
  --trait auto $(for t in $(echo "$TRAITS" | tr ',' ' '); do printf -- '--trait %s ' "$t"; done) \
  --ecosystem auto \
  --entry-binary registry \
  --open-tool-args \
  --script-skeletons \
  --keep-rule-syscalls \
  --capped-exec regex \
  --drop-endpoints \
  -o myapp-sbob/sbob.raw.yaml | tee myapp-sbob/generalize.log
```

Key flags to understand:

| Flag | Purpose |
|---|---|
| `--sbob <label>-<container>` | Names the SBoB `<binding-label>-<container-name>` and sets `sbob/managed-by: User`. |
| `--exec-form regex` | Writes generalized argument vectors as compact `argsRegex` expressions (requires chart `1.41.0-duckling164+`; omit for `both` on mixed fleets). |
| `--signature-type <type>` / `--conservative` | Subtracts known post-exploitation signatures for that application class (`web-app`, `database`, `queue`, etc.), or uses `--conservative` when onboarding an unfamiliar/multi-role component. Any signature entry that conflicts with observed benign behavior is automatically left out and logged as `not subtracting`. |
| `--trait auto` + `--trait <cond>` | Combines language runtime traits found in the profile with Kubernetes pod/RBAC traits from `bobctl conditions`. |
| `--ecosystem auto --entry-binary registry` | Inspects learned opens and the image's entry binaries (`go`, `jvm`, `node`, `python`, `php`, `native`) so runtime code/library directories are allowed cleanly per process without opening the whole filesystem. |
| `--sensitive-paths <glob>` | Marks custom secret or key mount paths (for example `--sensitive-paths '/etc/myapp/tls/*'`) as sensitive so broad directory wildcards never swallow application credentials. |

Always inspect `myapp-sbob/generalize.log`: verify the detected `signature traits:` and review every `not subtracting` line to confirm the workload genuinely needed that capability.

### 5.3 Make network peers portable (`bobctl portable`)

Learned profiles initially record cluster-local Pod and Service IP addresses. Rewrite them into cluster-portable Kubernetes identities (`serviceRef`, `podSelector`, `host`, and external DNS names, while dropping loopback):

```bash
bobctl portable -n myapp \
  --file myapp-sbob/sbob.raw.yaml \
  --out myapp-sbob/sbob.portable.yaml
```

### 5.4 Validate and inspect contrast (`bobctl validate` & `bobctl contrast`)

Run offline structural validation and check the profile against its behavioral contrast envelope:

```bash
# Verify schema, regex compilation, wildcard validity, and zero leaked run-IDs or credentials
bobctl validate --file myapp-sbob/sbob.portable.yaml

# Inspect inferred application type, behavioral envelope, and separable / ambiguous / blind rules
bobctl contrast --profile myapp-sbob/sbob.portable.yaml --type auto
```

How to read `bobctl contrast`:

- **Envelope deviations:** highlights if a workload behaves more broadly than its class normally requires (for example, a `database` container spawning `/bin/sh` or compilers). Known, intentional deviations can be documented with `--expect <property> --strict` in CI.
- **Separable / Ambiguous / Blind rules:**
  - **Separable:** post-exploitation behaviors cleanly blocked/detected because normal traffic never touches them (e.g., `shell-spawn` in a distroless/Go service, `credential-read` on `/etc/shadow`, `metadata-egress` to `169.254.169.254`).
  - **Ambiguous:** behaviors where the binary is legitimately executed, so detection relies on tighter `argsRegex` or path boundaries rather than binary-level deny.
  - **Blind:** behaviors the workload itself performs by design (e.g., a GitOps controller running `git` and `helm`), showing you where defense-in-depth (`NetworkPolicy`, RBAC least privilege, `admission` fragments) matters most.

### 5.5 Split into fragments (`bobctl split` & `bobctl bundle`)

You can apply `sbob.portable.yaml` as a single `RuntimeProfile`, or cut it into a **fragment bundle** so vendors, operators, and platform teams each own only their piece:

```bash
# Optional: if you recorded in-container operator commands in ops.yaml, split them out first
# bobctl split myapp-sbob/sbob.portable.yaml -d myapp-sbob/in \
#   --operations ops.yaml --base myapp-sbob/base-only.yaml --overlay myapp-sbob/operations.yaml

# Write the container fragment bundle (<label>-<container>)
bobctl bundle myapp-sbob/sbob.portable.yaml \
  --name myapp-myapp \
  -d myapp-sbob/fragments/
```

What `bobctl bundle` produces under `fragments/`:

| Fragment class | File written | What it contains | Typical owner |
|---|---|---|---|
| `base` | `base.yaml` | Executables (`execs`), file `opens`, capabilities, syscalls, `rulePolicies` | Upstream vendor / chart maintainer |
| `admission` | `admission.yaml` | Portable `ingress` and `egress` network peers | Cluster / platform team |
| `overlay` | `overlay-<name>.yaml` | Extra `execs` and `opens` from operator tasks (`bobctl split` overlays) | Day-2 operations team |
| `runtime` | `runtime.yaml` / `runtime-exec.yaml` | Container creation (`runc`) capabilities/opens (when `--runtime` / `--runtime-exec` are supplied) | Node / platform runtime |

- **Init containers get their own bundle:** for every `initContainer` named `<init>` in the pod, learn (waiting for `sbob/status: completed`, since init containers exit!), generalize, and bundle it under `--name <label>-<init>`.
- **Signing note:** `bobctl` emits unsigned YAML documents. Our `make bob-daemon` target defaults to `BOB_SIGNATURES=off` for local onboarding and evaluation. When `BOB_SIGNATURES=on` (or when `bundleTrustPolicy` enforcement requires signed fragments), every fragment in a bundle must be signed by a key trusted for its `sbob/fragment-class`; an unverified bundle fails closed.

---

## 6. Atomic Binding & Two-Part Verification

### 6.1 Apply and bind the SBoB

A pod is bound to its SBoBs by setting `sbob/user-defined-profile: <label>` on the **pod template**. `bob-daemon` then binds `<label>-<container>` for every container in that pod from its first instruction on restart.

**Option A — Bind via Helm values (recommended for Helm-installed apps so upgrades keep the label):**

```bash
# Apply the portable SBoB (or every YAML in myapp-sbob/fragments/)
for f in myapp-sbob/fragments/*.yaml; do
  bobctl apply -f "$f" -n myapp
done

# Add sbob/user-defined-profile: myapp to the chart's podLabels / podTemplate and roll
helm upgrade myapp <repo>/<chart> --version <pinned-version> -n myapp --reuse-values \
  --set-string 'podLabels.sbob/user-defined-profile=myapp'
kubectl -n myapp rollout status deployment,statefulset --timeout=300s
```

*(Check `helm show values <repo>/<chart>` for the chart's exact pod-template label key, such as `podLabels`, `podAnnotations` sibling `podLabels`, or `podTemplate.merge.metadata.labels`.)*

**Option B — Direct atomic apply & bind via `bobctl apply --bind`:**

```bash
bobctl apply -f myapp-sbob/sbob.portable.yaml -n myapp --bind deployment/myapp
kubectl -n myapp rollout status deployment/myapp --timeout=300s
```

*(If a pod has a sidecar or init container you have not profiled yet during iterative development, pass `--allow-uncovered <other-container>` with `--bind`.)*

### 6.2 Part 1: The Silent Check (Zero Benign Alerts)

Capture the **new** bound pod's UID, run your usual traffic (`tests.yaml` or `traffic` client) for 3–5 minutes plus your normal operator commands from `ops.yaml`, and verify **zero alerts** fire for that pod:

```bash
POD=$(kubectl -n myapp get pods -l app.kubernetes.io/name=myapp -o jsonpath='{.items[0].metadata.name}')
UID_NOW=$(kubectl -n myapp get pod "$POD" -o jsonpath='{.metadata.uid}')

# Run benign suite + safe operator checks against the bound pod
# ...

# Count alerts emitted by bob-daemon for this exact pod UID and container
kubectl -n honey logs ds/bob-daemon --since=10m | grep -a '"RuleID"' | sed 's/^[^{]*//' \
  | jq -r --arg u "$UID_NOW" \
    'select(.RuntimeK8sDetails.podUID==$u and .RuntimeK8sDetails.containerName=="myapp")
     | [.RuleID, .RuntimeProcessDetails.processTree.comm, (.BaseRuntimeMetadata.arguments.message // "")] | @tsv' \
  | sort | uniq -c
```

**Expected output:** completely empty (`0` lines).

If a benign line appears:
- Either a legitimate code path / periodic task did not run during Step 4 — add it to `tests.yaml`, unbind (`bobctl unbind deployment/myapp -n myapp`), and re-learn;
- Or use `bobctl propose` against the shadow profile to inspect the missing residual as a candidate `overlay` fragment.

### 6.3 Part 2: The Anomaly Check (Out-of-Profile Detection)

Verify that enforcement is genuinely active (not silently unbound or still learning) by running harmless stand-in actions that the application never performs:

```bash
kubectl -n myapp exec "$POD" -c myapp -- sh -c \
  'id; cat /etc/shadow > /dev/null 2>&1; wget -qO- -T 3 http://169.254.169.254/latest/meta-data/ 2>/dev/null; true'
```

*(For distroless containers without `sh`, even attempting `kubectl exec` of any binary in the image with unlearned arguments, or reading an unlearned file via an existing tool, exercises `R0001`/`R0040`/`R0002`.)*

Re-run the `jq` log query from Step 6.2. You should immediately see alerts for:
- Unexpected process / shell execution (`R0001` / `R0040`),
- Unexpected credential file access (`R0002` / `R0010` on `/etc/shadow`),
- Unexpected egress to cloud instance metadata (`R0011` / `R0005` on `169.254.169.254`).

---

## 7. Multi-Container & Multi-Tier Application Tips

Real Helm charts (for example, a web frontend + Python background worker + MariaDB + Redis/Valkey) deploy several pods and often multiple containers per pod:

1. **One pod label binds every container in that pod:**
   - If a pod carries `sbob/user-defined-profile: myapp-web` and has containers `nginx`, `app`, and `initContainer` `wait-for-db`, `bob-daemon` looks up:
     - `myapp-web-nginx`
     - `myapp-web-app`
     - `myapp-web-wait-for-db`
   - Profile every container in the pod (waiting for `sbob/status: completed` on `wait-for-db` and `sbob/status: ready` on `nginx` and `app`).
2. **Use distinct profile labels and `--signature-type` per tier:**
   - Web / API Deployment (`sbob/user-defined-profile: myapp-web`) → `--signature-type web-app`
   - Python / Celery worker Deployment (`sbob/user-defined-profile: myapp-worker`) → `--conservative` (or `--signature-type web-app` if HTTP-driven)
   - MariaDB / PostgreSQL StatefulSet (`sbob/user-defined-profile: myapp-mariadb`) → `--signature-type database`
   - Valkey / Redis StatefulSet (`sbob/user-defined-profile: myapp-valkey`) → `--signature-type database` (or `cache`)
3. **Run `bobctl portable` while the whole stack is live in the namespace:**
   - Running `bobctl portable -n myapp` while all Services and StatefulSets exist lets `bobctl` resolve every east-west connection (`web -> valkey:6379`, `web -> mariadb:3306`, `worker -> valkey:6379`) to stable `serviceRef` entries rather than ephemeral pod IPs, keeping `admission.yaml` portable across clusters and CNIs.
