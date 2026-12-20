# Security policy

## Release status

The current version, **2.0.0-rc.1**, is a release candidate. Security fixes are developed against the current source; no long-term maintenance branches or response-time guarantees are established. Previous development snapshots are not designated supported releases.

Read the [security limitations](./docs/REFERENCE.md#security-limitations) and [operations guide](./docs/OPERATIONS.md) before deployment. ThreadCast depends on trusted peer enrolment, protected private keys, application-controlled data directories, and appropriate OS permissions. Authenticated discovery does not encrypt advertisement metadata.

## Reporting a vulnerability

Do not put vulnerability details, exploit material, private keys, storage keys, sensitive logs, or production data in a public issue or pull request.

If this repository’s **Security → Report a vulnerability** option is available, use it to submit a private report. Private reporting availability has not been confirmed for this local checkout. If it is unavailable, ask a maintainer to establish a private reporting channel, sharing only that a confidential security report is pending. Wait for that channel before providing sensitive details. There is no verified project security email address listed here.

A private report should include the affected version, platform, relevant configuration with secrets removed, observed impact, and a minimal reproducible description. Coordinate disclosure with maintainers; do not assume that a fix or advisory has been published until confirmed.

## Maintainer publication checklist

Before inviting security reports publicly, enable private vulnerability reporting in the hosting repository or add a verified private contact to this policy. Triage reports confidentially, confirm affected versions, prepare regression coverage, and publish an advisory and upgrade instructions when a fix is released. Do not request production credentials from reporters.
