# Roadmap

This is a list of intended next steps, not a delivery schedule. Proposals and reproducible deployment feedback are welcome in the issue tracker.

## Before a stable 2.0.0 release

- [ ] Run and review the complete hosted Linux/Windows CI matrix.
- [ ] Complete the [two-machine acceptance trial](./docs/OPERATIONS.md#two-machine-acceptance-trial) on the intended network.
- [ ] Exercise Windows startup-task installation, restart behaviour, permissions, and logs on a real host.
- [ ] Establish and verify a private security-reporting channel.
- [ ] Review release notes, supported platforms, artefact checksums, and tagged source together.

## After deployment feedback

- Measure throughput and resource use with representative file counts, slower receivers, and simultaneous jobs.
- Evaluate delivery-freshness and stalled-work alerts against real producer expectations.
- Improve troubleshooting and upgrade guidance based on observed operator problems.

Changes to wire or storage formats, broader synchronisation semantics, and new runtime dependencies need design discussion and compatibility planning before implementation.
