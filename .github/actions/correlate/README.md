# Correlate runtime use with vulnerabilities

One step, no cluster required by the caller. It joins what a container was seen to use (its learned
profile) with the packages of its image (an SBOM) and their findings, and says which vulnerable packages
had code executed or mapped by the application.

It needs `bobctl` `v0.2.3` or later. Put it on the `PATH` or name it with `bobctl:`.

## With BOMHort

BOMHort holds the SBOM of the image and its findings. The step looks the SBOM up by the image digest in
the learned profile, runs `bobctl correlate`, and can upload an OpenVEX document scoped to that SBOM.

```yaml
- uses: k8sstormcenter/bob/.github/actions/correlate@main
  with:
    learned: learned/redis
    bomhort-url: https://bomhort.example
    bomhort-token: ${{ secrets.BOMHORT_TOKEN }}
    bomhort-upload: "false"
```

- The SBOM must list the files of each package, or every package is `unknown-no-files`.
- The SBOM must be registered under the digest the learned profile names in `spec.imageID`.
- What BOMHort receives when upload is enabled: one `under_investigation` statement per undecided finding
  on a package the application executed or mapped. The note names the file and program. Never
  `not_affected`. A finding somebody already decided is left alone.
- `bomhort-upload` defaults to `"true"` for compatibility. The public Correlate workflow defaults its
  manual `upload_openvex` input to `false`.

## Self-contained real workflow

The public `Correlate` workflow performs its real work only on `workflow_dispatch`. It creates a
throwaway kind cluster, installs BOMHort from its published chart, generates a ClickHouse password and
API key inside the job, and never prints them. Repository secrets are not required.

Learning uses public bob-daemon chart `1.41.0-duckling262` and public `billofbehavior` images with
anonymous pulls. Maintainers can select an existing public Contrast run or use the newest usable
artifacts. The dispatch gets the SBOM first, then installs public bob-daemon, ClickHouse and BOMHort.
If no raw RuntimeProfile exists for an application, it starts the application with the sensor already
ready and runs `bobctl learn --require-complete` with a benign FunctionalTestSuite that drives live
application traffic. An optional `functional_tests` input supplies a custom suite. Bundled suites cover
Redis and Tomcat; the Tomcat path also runs `bobctl simulate` and keeps before/after raw profiles. The
resulting `runtime-observed.yaml` is captured directly from Kubernetes. Generalized SBoBs are rejected:
correlation accepts only raw, complete shadow-profiles with ready or completed status. No private daemon
installation or credential is required.

SBOM source: if the `official_sbom` input contains a URL, the workflow downloads that official SBOM.
Otherwise a pinned Waybill v0.21.0 binary, verified by SHA-256, scans the learned image digest and emits
SPDX with per-file evidence. No operator or custom image is built. The generated SBOM is cached by
application, image digest and Waybill version so later dispatches can reuse it. Either SBOM goes to the
job-local BOMHort. Real Grype runs only over that SBOM, never over the image.

Credentials and the BOMHort installation stay job-local and are deleted with the cluster. Only the
Waybill-generated SBOM is retained in GitHub's cache for reuse. Uploaded artifacts contain
`correlate.json`, `correlate.md`, `runtime.openvex.json` and the raw `runtime-observed.yaml`. Tomcat
artifacts also contain the before/after simulation profiles and `simulation-steps.json`. Retention is
seven days.

Pull requests use fake BOMHort and a fake SBOM-only Grype. They do not create a cluster, pull an image,
contact a live BOMHort or download Grype's vulnerability database.

## Grype over an existing SBOM

Set `grype` to an executable to include Grype's findings alongside BOMHort's findings. The action invokes
it only as `grype sbom:<path-to-existing-sbom>`; it never scans or catalogs an image.

```yaml
- uses: k8sstormcenter/bob/.github/actions/correlate@main
  with:
    learned: learned/redis
    bomhort-url: https://bomhort.example
    bomhort-token: ${{ secrets.BOMHORT_TOKEN }}
    bomhort-upload: "false"
    grype: /usr/local/bin/grype
```

## With files

```yaml
- uses: k8sstormcenter/bob/.github/actions/correlate@main
  with:
    learned: learned/redis
    sbom: redis.spdx.json
    vulns: |
      grype-sbom.json
```

## Outputs

- `result`: correlation JSON, schema `bobctl.correlate/v1alpha1`.
- `result-sha256`: SHA-256 of the exact result file bytes.
- `summary`: prioritized findings as markdown.
- `openvex`, `uploaded`, and `sbom-id`.

The result path and hash are written to the job summary. The lists name packages and vulnerability ids
and are added only with `job-summary: "true"`. The workflow also adds a runtime-count/CVE visualization
table directly to the GitHub summary; artifact upload remains enabled.

## Outside GitHub

`correlate.sh` is the whole step: the inputs are the environment variables at its top. It needs `bobctl`,
`curl` and `jq`. `GRYPE` is optional and must name an executable when set.

`prepare-sbom.sh` gets or generates the SBOM before runtime setup. `learn-runtime-profile.sh` is the
separate visible learning step. It validates raw profiles, or uses public bob-daemon and `bobctl learn`
when none exists. `runtime-tools.sh` supplies the shared pinned tools.
`install-bomhort.sh` is the dispatch-only local-cluster installer. It needs `APP`, `IMAGE_ID`,
`NAMESPACE`, `SBOM` and `RUNNER_TEMP`. It writes the job-local URL, token and ingested SBOM id to
`GITHUB_OUTPUT` for the correlate step. Do not run it in pull-request checks.

## What the result means

- Evidence is per file of a package. Functions are not checked.
- Not observed means no evidence in the learn window. It does not mean unreachable.
- A package without vulnerability data is unknown, not clean.
