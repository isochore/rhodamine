# Governance

Rhodamine has one maintainer. [MAINTAINERS.md](MAINTAINERS.md) has the GitHub handle.

## Decisions

The maintainer decides which changes the project accepts, when it makes a release, and what the design is. There is no vote, and no second person approves the changes of the maintainer.

Decisions are public, except for vulnerability reports and conduct reports. A change to the design starts with an issue. The documents in [docs/internals](docs/internals) and [docs/concepts](docs/concepts) record the design. A pull request that changes the design also changes them, and [Design decisions](docs/internals/design-decisions.md) gets the reason. If the maintainer does not accept a proposal, the issue or the pull request has the reason.

If you disagree with a decision, write your reason there. The maintainer decides again. There is no further step.

## Risks for users

Consider these risks before you depend on Rhodamine:

* If the maintainer stops, no other person can merge a change, make a release, or answer a vulnerability report.
* No independent person reviews the changes of the maintainer.
* There is no fixed time for an answer to an issue, a pull request, or a report.

The [Apache 2.0 license](LICENSE) permits you to continue the project in a fork.

## New maintainers

A contributor can become a maintainer after accepted changes that show knowledge of a part of the system. The maintainer decides. A pull request adds the GitHub handle and the area to MAINTAINERS.md.

This document describes a project with one maintainer. The pull request that adds the second maintainer must also change this document. It must define how the maintainers review the changes of each other, and how they decide if they do not agree.
