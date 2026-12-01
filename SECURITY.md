# Security Policy

## Supported Versions

Security fixes are applied to the latest `0.3.x` release line on `main`.

| Version | Supported |
| :--- | :--- |
| `0.3.x` (`main`) | Yes |
| `< 0.3.0` | No |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues or pull requests.

Instead, use [GitHub Private Vulnerability Reporting](https://github.com/William-BnCRocks/sluice/security/advisories/new) on this repository to submit a confidential report.

When reporting an issue, please include:
1. The affected package(s) (`http-wire`, `tls`, `pki`, `http-server`, `client`, `acme`, etc.) and build profile (`-Dprofile=core|tls|h2|full`).
2. A minimal reproduction input, `SimNet` test case, or `sluice-audit` probe demonstrating the behavior.
3. The expected security invariant vs. the observed behavior.

We review reports promptly and coordinate fixes alongside an updated regression test in `zig build test`, `zig build audit`, and `zig build live-audit`.
