# Security policy

## Reporting a vulnerability

Please do not report exploitable vulnerabilities in a public issue. If GitHub
private vulnerability reporting is enabled for this repository, use the
repository's **Report a vulnerability** option. Otherwise, contact the
maintainer privately through GitHub before making a public disclosure. Do not
include real credentials, session cookies, or sensitive victim URLs in a
report.

Include the affected component, impact, reproduction conditions, and any
potentially relevant version or commit. Allow time for investigation and a
coordinated fix before public disclosure.

## Security scope and limitations

PHISHPRINT is an offline, heuristic URL investigation tool. It does not visit
the submitted destination or query DNS or external reputation services.
Results are not a guarantee of safety or maliciousness. Sanitization uses
heuristics and cannot guarantee detection of every secret format.

For local development, keep `.env`, databases, database backups, and generated
credentials out of Git. Use a unique CSRF signing secret and HTTPS in deployed
environments. Review [README.md](README.md) and
[docs/authentication.md](docs/authentication.md) for setup and limitations.
