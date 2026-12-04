# Security policy

## Supported versions

SqlWard is a release candidate and not yet published. Security fixes are
prepared on the current development branch; no version has a public support
window until the first owner-approved release.

## Reporting a vulnerability

Do **not** open a public issue for a vulnerability. Once the public repository is
available, report privately through GitHub Security Advisories for the
`sqlward` repository. Before publication, report to the repository owner
through the same private channel used for release decisions.

Include the affected commit, dialect and request shape, the observed result, and
whether the issue requires malformed input, oversized input, concurrency or a
specific catalog configuration. Do not include customer SQL, credentials,
tokens, host paths or personal data.

## Scope

In scope:

- parser crashes or unbounded resource use caused by untrusted SQL
- fabricated lineage edges, or ambiguity reported as a successful edge
- HTTP/SDK contract mismatches or unsafe diagnostics
- dependency, build, container or CI supply-chain issues
- secrets or private provenance material in the public release candidate

Out of scope:

- SQL execution behavior (the engine never executes input SQL)
- correctness of a customer's catalog or warehouse metadata
- vulnerabilities in optional commercial or private integrations that are not
  part of the public release
