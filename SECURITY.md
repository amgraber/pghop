# Security

Please report vulnerabilities privately through [GitHub's security advisories](https://github.com/amgraber/pghop/security/advisories/new), not in a public issue.

These count as vulnerabilities:

- anything that makes pghop write to a scanned server or run SQL from a rules file
- a password or connection string in output or a snapshot
- a feed that is accepted with a bad signature
- a database or index name that can forge report output

A wrong or missing rule is a normal issue, even when it concerns a CVE.

Fixes go into the latest release. Release files have checksums and a build attestation, which you can check with `gh attestation verify FILE --repo amgraber/pghop`.
