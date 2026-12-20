# ThreadCast 2.0.0-rc.1

Release candidate prepared on 2026-12-20 for deployment evaluation.

## Included

- Authenticated LAN discovery and mutual TLS file distribution, checksum verification, retries and atomic publication.
- Resumable ordinary-file transfers, optional encrypted storage and recovery, receiver storage limits and staging cleanup.
- Named jobs, recipient groups, distribution strategies, shared bandwidth limits, negotiated compression and connection reuse.
- Optional SQLite delivery history, local operational controls and a supervisor-friendly health checker.
- Updated configuration/reference documentation, Linux and Windows deployment templates, and upgrade/rollback instructions.
- Cross-platform CI configuration, reusable packaged smoke tests and a local performance baseline.
- Contributor and community documentation, issue/PR templates, and the MIT licence notice bundled in the zipapp.

## Validation and release gates

Local Linux integration and packaged smoke tests are recorded in [VALIDATION.md](./VALIDATION.md). This candidate requires a green hosted CI matrix and a successful two-machine trial on the intended network before production release. Windows execution and separate-host deployment remain unverified locally.

## Deployment

Use `dist/threadcast.pyz` with `dist/threadcast.ini`; verify the accompanying `SHA256SUMS`. Provision credentials separately. Review the [operations guide](./docs/OPERATIONS.md), retain the previous application/configuration for rollback, and transfer disposable files before enabling cleanup or deletion policies. The example configuration is not a ready-to-run production identity.

The candidate changes the application version label; it does not change the negotiated wire protocol or encrypted-storage format. No public release or repository tag is created by the local build.
