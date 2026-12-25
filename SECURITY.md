# Security policy

## Report a vulnerability

Do not report a vulnerability in a public issue or pull request.

Use the [private vulnerability report](https://github.com/isochore/rhodamine/security/advisories/new) of GitHub. Only the maintainers can read it.

Include this information:

* the version or the commit
* the version of Kubernetes, the kernel, and the CNI
* the policies and the steps that show the problem
* the effect, for example which guard the data passed

Rhodamine has one maintainer, so this policy gives no fixed time for an answer. The maintainer examines the report, tells you the result in the same report, and publishes a GitHub security advisory together with the correction. The advisory names you if you agree.

## Supported versions

Rhodamine is beta software. Only the latest release gets security corrections. The project does not change older releases.

## What is a vulnerability

These examples are vulnerabilities:

* Data passes a guard with `enforcementMode: Enforce`, and the policy does not permit it.
* A label becomes lower without a declassifier that has a grant.
* A component accepts an envelope that is false, changed, or used before.
* A pod gets access to the label, the lease, or the keys of a different pod or node.
* A component permits a flow in a failure for which the documentation says that it denies the flow.

The [threat model](docs/internals/threat-model.md) lists the components that Rhodamine trusts and the attacks that it stops. [Limits](docs/limits.md) has the known limits. A known limit is not a vulnerability. Report it if its effect is larger than these documents say.
