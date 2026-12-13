# Correlate runtime use with vulnerabilities

One step, no cluster and no SBOM generation. It joins what a container was seen to use (its learned
profile) with the packages of its image (an existing SBOM) and their findings, and says which vulnerable
packages had code executed or mapped by the application.

It needs `bobctl` `v0.1.37` or later. Put it on the `PATH` or name it with `bobctl:`.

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
- The SBOM must already be registered under the digest the learned profile names in `spec.imageID`.
- What BOMHort receives when upload is enabled: one `under_investigation` statement per finding that has
  no deciding VEX status and sits on a package the application executed or mapped. The note names the file
  and the program. Never `not_affected`. A finding somebody already decided is left alone.
- `bomhort-upload` defaults to `"true"` for compatibility. The public Correlate workflow defaults its
  manual `upload_openvex` input to `false`.

The public workflow reads `BOMHORT_URL` and `BOMHORT_TOKEN` from repository secrets only in its manual
`workflow_dispatch` jobs. Both are required and must be created by the repository owner. Missing secrets
stop the job before any Contrast or BOMHort work. Tokens are never printed.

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

The real workflow downloads Grype and updates its vulnerability database only during `workflow_dispatch`.
Pull requests use a fake SBOM-only Grype and fake BOMHort, with no registry pull, live BOMHort call or
Grype database download.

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
and are added only with `job-summary: "true"`. Public workflow artifacts contain only result files and
have seven-day retention.

## Outside GitHub

`correlate.sh` is the whole step: the inputs are the environment variables at its top. It needs `bobctl`,
`curl` and `jq`. `GRYPE` is optional and must name an executable when set.

## What the result means

- Evidence is per file of a package. Functions are not checked.
- Not observed means no evidence in the learn window. It does not mean unreachable.
- A package without vulnerability data is unknown, not clean.
