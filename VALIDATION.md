# Validation — 2026-12-20

Validated locally on Linux with Python 3.15.2, OpenSSL-generated temporary certificates, and cryptography 50.0.0. Loopback sockets were enabled for integration checks.

- `python -m unittest discover -s tests -v`: **24 passed, no skips** after updating the example INI and fixing the upgrade-test fixture to set its control directory through ConfigParser rather than insert a duplicate option.
- `.venv/bin/python -m unittest discover -s tests -v` before the documentation/configuration update: 22 passed, 2 skipped because that virtual environment lacks the optional cryptography dependency. The system-Python run above includes both encrypted-storage tests.
- `python threadcast.py --validate-config --json`: passed for the updated example.
- `python tools/build_zipapp.py`: rebuilt `dist/threadcast.pyz`; `dist/threadcast.ini` is an identical copy of the updated example.
- `python tools/smoke_zipapp.py`: passed with a copied zipapp in a temporary deployment directory and an unrelated working directory. Checks version/help, default-INI lookup, exact archive/source contents, absence of embedded credentials/configuration, temporary PKI provisioning and verification, named-job/group TLS transfers of empty/small/compressed files, include/exclude filters, repeat delivery, live status/health/staging cleanup, SQLite delivery records, benchmark, graceful shutdown and invalid-configuration rejection.

Artifact SHA-256 (2.0.0-rc.1): `1686a4cce4cca4d7f259575fa699e91960f2678185f6c28b8ed49c22e24cfe3f`.

These checks cover the local Linux environment. Windows, separate physical hosts, routed-network discovery and production credentials were not exercised. No production deployment was performed.

## Operational additions

- Re-ran the full suite after portability updates: **24 passed, no skips**.
- Added a parsed/locally checked GitHub Actions workflow for eight Linux/Windows and Python-version combinations, with packaged smoke tests and checksum-bearing deployment artifacts. Hosted CI has not run in this workspace.
- Rebuilt and smoke-tested the distributable with the new monitoring helper, covering healthy responses, low-space alerts, certificate-expiry alerts and invalid journal-check usage.
- `systemd-analyze verify deploy/threadcast.service`: passed. No service was installed or started.
- Added a Windows registration template with a WhatIf preview. PowerShell is unavailable here, so the template has not been parsed or executed on Windows.
- Recorded a local two-receiver performance baseline in `docs/PERFORMANCE.md` and a physical-host acceptance checklist in `docs/OPERATIONS.md`. No external hosts were accessed.

## Release candidate 2.0.0-rc.1

- Source launcher and rebuilt zipapp both report `ThreadCast 2.0.0-rc.1`.
- Full integration suite: **24 passed, no skips**.
- Packaged smoke test: passed, including an exact check of the candidate version.
- Refreshed `dist/SHA256SUMS` for the zipapp and example INI; release notes are in `RELEASE_NOTES.md`.
- No repository tag or public release was created; this workspace does not expose a usable Git repository.

## Open-source project presentation

- Reorganised the public README and retained the detailed reference in `docs/REFERENCE.md`.
- Checked local links and heading anchors across 12 Markdown files; issue-form YAML parsed and field IDs validated.
- Added contributor/security/conduct guidance, roadmap, changelog, issue and PR templates, and editing/line-ending conventions.
- Rebuilt the candidate with the MIT licence notice embedded; the packaged smoke check verifies the exact licence contents.
- Re-ran integration tests: **24 passed, no skips**. Packaged smoke check passed. Refreshed artifact checksums.
- Hosting setup, private reporting channels and hosted CI results remain unverified; no public repository settings were changed.

## Repository import preparation

- Preserved the destination repository’s existing Mark Chisholm copyright notice alongside contributor attribution. Rebuilt the candidate and rechecked its bundled licence and packaged transfer smoke test.
- Selected source, tests, configuration, documentation and project templates for publication; credentials, local state, caches and generated build outputs are excluded.
