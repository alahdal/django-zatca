# Security Policy

## Supported versions

Until 1.0, only the latest released `0.x` version is supported with security fixes. After 1.0, the previous minor version will also receive security fixes for 6 months.

## Reporting a vulnerability

Please **do not open a public GitHub issue** for security reports.

Email the maintainer directly: `alahdal@ymail.com`. Include:

- A description of the issue.
- Steps to reproduce, or a minimal proof-of-concept.
- The affected version(s).
- Your assessment of the impact.

You will get an acknowledgement within 7 days. We aim to ship a fix within 30 days for critical issues, 90 days for lower-severity ones, after which the issue will be disclosed publicly.

## Out of scope

- Issues in dependencies (`cryptography`, `lxml`, `Django`) — report those upstream.
- Misconfiguration of `ZATCA_FERNET_KEY` or `ZATCA_TENANT_MODEL` in a consuming project.
