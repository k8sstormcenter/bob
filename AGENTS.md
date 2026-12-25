# Instructions for agents

## Install every application the way its users install it

An application in this repository is always installed the way an end user most likely installs it.

- For a CNCF project, use the installer the upstream project itself publishes: its official Helm chart, its operator or its install manifest.
- Where a project publishes none, use the distribution or version that is most commonly used.
- Do not hand-write a Deployment around the image when an upstream installer exists.
- Pin the installer and its version, and record both next to the workload.

The reason: an operator or a chart changes what a container does (init containers, wrapper scripts, probes, sidecars, paths). An SBoB learned from an install nobody uses does not fit the installs people have.

## Scanning a project's TLS with pqc-scan

`.github/actions/pqc-scan` reports which TLS of a project already uses a post-quantum key exchange. When asked to run it for a project, or to add it to a project's repository:

- Read `.github/actions/pqc-scan/README.md` first, then `.github/actions/pqc-scan/AGENTS.md`: it has the order of work, how to try the workflow once from a branch, and what each failure means. Start from one of the workflows in `.github/actions/pqc-scan/EXAMPLES.md`; pin the action to a commit.
- `install` holds the upstream installer at a pinned version, as the section above says. Take the commands from the project's own installation page, not from a blog or from memory, and leave the chart's defaults alone: the scan is of what users get.
- `namespaces` lists every namespace the installer creates. Check with `kubectl get namespaces` after a trial install; a project whose namespace is missing from the list is silently left out of the report.
- Add `exercise` only when the project opens connections only under load, and say in the workflow what it stands for.
- Do not set `require-pq` in a project's repository unless its maintainers ask for the gate. The scan is a report first.
- Report the two tables as they are. Do not turn a classical result into a finding against the project: for most ports the key exchange is decided by the Go or OpenSSL version the release was built with, and the fix is a rebuild, not a change of the project.
- The scan needs no secret. A workflow that adds one, or that pushes anything, is wrong.

