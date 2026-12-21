# Threat model

## Assets
- Host filesystem outside the temporary extraction root.
- Availability of the local analysis service.
- Confidentiality of repository source uploaded by a user.

## Untrusted inputs
- ZIP metadata and file paths.
- File contents and source-code text.
- JSON impact requests.

## Mitigations
- ZIP traversal and absolute-path rejection.
- Symlink rejection.
- Archive, entry-count, total-size, and per-file-size limits.
- Temporary extraction with automatic cleanup.
- Static parsing only; no code execution or dependency installation.
- HTML escaping for user-controlled dashboard content.
- Content Security Policy and `nosniff` response header.

## Residual risks
- Resource exhaustion within configured limits.
- Parser and heuristic false positives/negatives.
- Local server has no authentication and is not suitable for direct public exposure.
- Standard-library HTTP server is not a hardened production application server.
- Static analysis cannot prove absence of vulnerabilities.
