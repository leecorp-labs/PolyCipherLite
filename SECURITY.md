# Security policy

## Supported versions

Only the latest release receives security fixes. See the [releases](https://github.com/leecorp-labs/PolyCipherLite/releases).

## Reporting a vulnerability

Do not open a public issue. Report it privately through
[GitHub Security Advisories](https://github.com/leecorp-labs/PolyCipherLite/security/advisories/new)
(**Security → Report a vulnerability** in this repository).

Include the affected version or commit, the steps to reproduce and the expected impact. Never
include real keys, passwords or user data.

You will get an answer within a few days. Once the fix is released, the report is published with
credit to you, unless you prefer otherwise.

## Scope

PolyCipherLite has no released version yet and has not been reviewed by
third parties: do not use it to protect real data yet.

In scope, above all: anything that reveals sealed data or keys without the
right key or passphrase (the file layer `aeadvfs`, the value layer `codec`,
the keyring), a tampered, moved or rolled-back page or value that is
accepted, a way around grants, limits, the seal or the login exchange of
`pclited`, and script injection in the web console. What is protected and
what is not covered is in [THREAT-MODEL.md](THREAT-MODEL.md).
