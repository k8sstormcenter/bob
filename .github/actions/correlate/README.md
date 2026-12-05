# Correlate runtime use with vulnerabilities

One step, no cluster. It joins what a container was seen to use (its learned profile) with the
packages of its image (an SBOM) and their findings, and says which vulnerable packages had code
executed or mapped by the application.

It makes no SBOM and matches no vulnerabilities. Both come from BOMHort or from files.

It needs a `bobctl` whose `correlate` has `--openvex` and `--summary`: a release after `v0.1.36`. Put it on the
`PATH` or name it with `bobctl:`.

## With BOMHort

BOMHort holds the SBOM of the image and its findings. The step looks the SBOM up by the image
digest in the learned profile, runs `bobctl correlate`, and uploads an OpenVEX document scoped to
that SBOM.

```yaml
- uses: k8sstormcenter/bob/.github/actions/correlate@main
  with:
    learned: learned/redis          # one container's learned profiles, before generalize
    bomhort-url: https://bomhort.example
    bomhort-token: ${{ secrets.BOMHORT_TOKEN }}
```

- The SBOM must list the files of each package (Waybill does), or every package is `unknown-no-files`.
- The SBOM must be registered under the digest the learned profile names in `spec.imageID`.
- What BOMHort receives: one `under_investigation` statement per finding that has no deciding VEX
  status and sits on a package the application executed or mapped. The note names the file and the
  program. Never `not_affected`. A finding somebody already decided is left alone.
- `bomhort-upload: "false"` keeps the document local.

## With files

```yaml
- uses: k8sstormcenter/bob/.github/actions/correlate@main
  with:
    learned: learned/redis
    sbom: redis.spdx.json
    vulns: |
      grype-image.json
      grype-sbom.json
```

## Outputs

`result` (JSON, schema `bobctl.correlate/v1alpha1`), `summary` (markdown), `openvex`, `uploaded`, `sbom-id`.
The lists name packages and vulnerability ids. They go to the job summary only with `job-summary: "true"`.

## Outside GitHub

`correlate.sh` is the whole step: the inputs are the environment variables at its top. It needs
`bobctl`, `curl` and `jq`.

## What the result means

- Evidence is per file of a package. Functions are not checked.
- Not observed means no evidence in the learn window. It does not mean unreachable.
- A package without vulnerability data is unknown, not clean.
