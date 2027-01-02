<!--
Maintainer: Constanze Roedig <constanze.roedig@gmail.com>
SPDX-License-Identifier: Apache-2.0
Licensed under the Apache License, Version 2.0; see LICENSE.
All trademarks are expressly reserved.
-->
# PUBLISHED DEMO KEYS — COMPROMISED BY DESIGN. DO NOT TRUST.

Every private key in this directory is committed to a public git repository.
Anyone on the internet has them. They exist so the demo and the component tests
are reproducible from a clean checkout, and for no other reason.

**Treat any signature made by these keys as unsigned.** They authenticate
nothing. A fragment or trust policy signed with them proves only that someone
read this directory.

| Key | Role in the demo |
|---|---|
| `root.pem` | Signs the trust policy. Its public half is compiled into the demo `node-agent` image as the root of trust. |
| `vendor.pem` | Profiles: signs the `base`-class learned profile. Rules: signs `overlay`-class bundle rules. |
| `operator.pem` | Profiles: signs `admission`- and `overlay`-class fragments. Rules: signs the `base`-class user baseline. |

`vendor.pem` and `operator.pem` each hold the key and, after it, the self-signed certificate of that key (subject `local-key`, valid 2026 to 2046). The Contrast workflow reads the keys from this directory, makes no copy of them and no other key, and puts that certificate into every fragment it signs, so the certificate of an example SBoB changes only when the key does.

## Never do this in a real cluster

- Do **not** run a real workload against a `node-agent` image that embeds
  `root.pem`'s public key. Any attacker can then sign a trust policy that names
  their own signing key, and the whole chain — policy, fragments, enforced
  profile — becomes attacker-controlled.
- Do **not** copy these keys into a production trust policy, values file, or
  Secret.
- Do **not** treat a green demo run as evidence that a real deployment is
  signed. It is evidence that the plumbing works.

## What a real deployment does instead

Generate your own keys, keep the private halves offline, and rebuild
`bob-daemon` with your own root public key. The signing keys never touch the cluster: only
public-key fingerprints (in the trust policy) and the root public key (compiled
into the image) are deployed.
