# Security policy

## Reporting
Please do not publish exploitable details in public issues. Contact the repository maintainers privately once a security contact is configured.

## Scope
DevMind treats scanned repositories as untrusted data. It does not execute source files or install dependencies. ZIP handling includes path validation, symlink rejection, and resource limits.

## Important deployment warning
The built-in HTTP server is intended for local use. It does not implement authentication, authorization, CSRF protection for a public deployment, TLS, rate limiting, or tenant isolation. Do not expose it directly to the internet. Put it behind a properly configured, reviewed deployment stack before any network exposure.

## Disclosure
Include the affected version, reproduction steps, impact, and a proposed mitigation where possible. Do not include real secrets or private repository contents.
