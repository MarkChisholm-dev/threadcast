# ThreadCast

**File distribution for trusted networks.**

Push files from one server to multiple receivers with authenticated peer discovery, mutual TLS 1.3, and verified delivery. Run from source or deploy a single Python zipapp. The core uses only the Python standard library.

**2.0.0-rc.1 · Release candidate · Python 3.10+ · MIT**

[Getting started](#getting-started) · [Documentation](#documentation) · [Contributing](./CONTRIBUTING.md) · [Security](./SECURITY.md) · [Release notes](./RELEASE_NOTES.md)

## What it does

- **Discover and distribute.** Find receivers over authenticated UDP broadcast or unicast, or configure direct IPv4 targets.
- **Verify delivery.** Transfer over mutually authenticated TLS, check SHA-256 content hashes, and publish completed files atomically.
- **Recover interrupted work.** Resume ordinary-file transfers, retry failures, and optionally retain delivery history in SQLite.
- **Organise delivery.** Use named jobs, recipient groups, distribution strategies, schedules, and shared bandwidth limits.
- **Operate without a dashboard.** Query status, peers, queues, and health through the CLI. Optional compression and encrypted storage are available.

ThreadCast fits application-controlled file distribution on trusted networks. It is not an authoritative filesystem mirror: it does not replicate permissions, empty directories, or deletions that occurred while a sender was stopped. See [delivery semantics and limits](./docs/REFERENCE.md#delivery-semantics-and-limits) before enabling source cleanup or remote deletion.

## Project status

This is a release candidate for evaluation. The [validation record](./VALIDATION.md) includes 24 passing local integration tests and a passing packaged smoke test on Linux. Hosted CI, Windows execution, and a physical two-machine trial remain release gates. A configured CI matrix is not a claim that every platform has passed.

## Getting started

You need Python 3.10+ with TLS 1.3 support. OpenSSL is required to generate certificates and test fixtures. The optional `cryptography` package is required only for encrypted storage and recovery.

From a source checkout:

```sh
python threadcast.py --version
python threadcast.py --help
python threadcast.py --validate-config
```

Before starting a service:

1. Follow [credential provisioning](./docs/REFERENCE.md#provision-credentials). Issue a distinct certificate for each peer and retain the CA signing key on the provisioning machine.
2. Edit [threadcast.ini](./threadcast.ini) on each host. Set its certificate identity, credential paths, data directories, explicit peer allowlist, and sender targets.
3. Verify each host’s credentials with `python threadcast.py --verify-cert`.
4. Start the receiver, then the sender, on their respective hosts:

```sh
# Receiver host
python threadcast.py --client

# Sender host
python threadcast.py --server
```

Place completed files in the sender’s outgoing directory. For producer handoff, write a `.part` file, close it, then rename it into place. Overwrite, source cleanup, and remote deletion are disabled in the example configuration.

### Deploy a zipapp

```sh
python tools/build_zipapp.py
```

Copy `dist/threadcast.pyz` and `threadcast.ini` alongside separately provisioned credentials, then run `python threadcast.pyz --client` or `--server`. Paths in the INI resolve relative to that INI. To prepare and verify the complete local deployment pair, see [build and smoke-test instructions](./docs/REFERENCE.md#tests).

## Documentation

| Guide | Contents |
|---|---|
| [Reference](./docs/REFERENCE.md) | Provisioning, CLI, configuration, jobs, transfer semantics, and security limits |
| [Operations](./docs/OPERATIONS.md) | Service setup, monitoring, troubleshooting, upgrades, rollback, and a two-machine acceptance trial |
| [Example configuration](./threadcast.ini) | Defaults and a commented named-job example |
| [Release notes](./RELEASE_NOTES.md) / [Changelog](./CHANGELOG.md) | Candidate scope and recorded changes |
| [Validation](./VALIDATION.md) / [Performance](./docs/PERFORMANCE.md) | Checks performed, measurements, and their limits |
| [Roadmap](./ROADMAP.md) | Next milestones and open validation work |

## Development

Tests use temporary credentials, directories, and local sockets. OpenSSL must be on `PATH`. Install the optional storage dependency to include encrypted-storage coverage:

```sh
python -m pip install cryptography
python -m unittest discover -s tests -v
python tools/build_zipapp.py
```

See [CONTRIBUTING.md](./CONTRIBUTING.md) for environment setup, packaged smoke tests, source layout, and pull request guidance. The [CI workflow](./.github/workflows/ci.yml) defines Linux/Windows checks across Python 3.10, 3.13, 3.14, and 3.15.

## Community

Bug reports with reproducible examples, documentation improvements, and focused pull requests are welcome. Use the repository’s issue tracker for non-sensitive bugs and feature proposals. Read the [security policy](./SECURITY.md) before reporting a possible vulnerability, and follow the [code of conduct](./CODE_OF_CONDUCT.md).

## License

ThreadCast is distributed under the [MIT License](./LICENSE). Copyright © 2026 ThreadCast contributors.
