# Contributing to ThreadCast

Thanks for helping improve ThreadCast. Documentation, reproducible bug reports, deployment feedback, and focused code changes are all useful contributions. Read the [code of conduct](./CODE_OF_CONDUCT.md) and use the [security policy](./SECURITY.md) for sensitive reports.

## Before making a change

Search existing issues and pull requests. For substantial changes to transfer semantics, configuration, storage, or deployment, open an issue describing the problem and proposed behaviour before investing in an implementation. Small fixes and documentation improvements can go straight to a pull request.

Keep a pull request focused on one problem. Include a concrete before/after example and explain compatibility changes. Avoid unrelated formatting changes. Never include real credentials, storage keys, private network details, or production data in reports, fixtures, logs, or commits.

## Development setup

Use Python 3.10+ and an OpenSSL executable on `PATH`. Create an isolated environment from the repository root:

```sh
python -m venv .venv
# Linux / macOS
. .venv/bin/activate
# Windows PowerShell, instead of the line above
# .venv\Scripts\Activate.ps1
python -m pip install cryptography
```

The application core has no third-party dependencies. Installing `cryptography` enables the optional encrypted-storage tests; omitting it skips that coverage. No package installation of ThreadCast itself is needed.

## Checks

```sh
python -m unittest discover -s tests -v
python threadcast.py --validate-config --json
python tools/build_zipapp.py
python -c "import shutil; shutil.copyfile('threadcast.ini', 'dist/threadcast.ini')"
python tools/smoke_zipapp.py
```

Tests and the smoke check need permission to open local sockets. They provision disposable certificates and use temporary directories. A restricted sandbox may need local-socket access enabled. Do not point tests at a live deployment.

Run checks relevant to your change. For changes affecting transfer or packaging behaviour, run the integration suite and packaged smoke test. For documentation-only changes, verify commands, examples, and links. Include results and any skipped coverage in the pull request. CI covers Linux/Windows and several Python versions; record platform limitations explicitly.

`python tools/measure.py` runs a Linux-only development benchmark using disposable files and loopback receivers. See [the baseline](./docs/PERFORMANCE.md) before interpreting its numbers.

## Source layout

| Area | Files |
|---|---|
| CLI and configuration | `threadcast.py`, `threadcast_core/cli.py`, `threadcast_core/config.py` |
| Discovery and framing | `threadcast_core/discovery.py`, `threadcast_core/protocol.py` |
| Transfer lifecycle | `threadcast_core/service.py`, `threadcast_core/sender.py`, `threadcast_core/receiver.py` |
| Jobs, pacing and history | `threadcast_core/jobs.py`, `threadcast_core/journal.py` |
| Storage and recovery | `threadcast_core/storage.py`, `threadcast_core/staging.py` |
| Credentials | `threadcast_core/security.py`, `threadcast_core/provision.py` |
| Operations | `threadcast_core/control.py`, `threadcast_core/operations.py`, `tools/check_health.py` |
| Tests and packaging | `tests/`, `tools/build_zipapp.py`, `tools/smoke_zipapp.py` |

Use the standard library unless an optional dependency has a clear need. Follow nearby code conventions and preserve compatibility with Python 3.10. Validate new configuration options, document defaults, and use bounded resource limits. Changes must preserve authenticated transport, peer identity checks, path validation, integrity checks, and fail-closed configuration behaviour.

Add tests that exercise observable behaviour or a regression rather than duplicating implementation details. Update the example INI and reference when adding settings or commands. Discuss wire/storage compatibility explicitly when changing formats.

## Review and licensing

Repository maintainers review changes for correctness, compatibility, clarity, and test evidence; review availability is not guaranteed. Contributors may be asked to narrow a change or supply a reproducible example. Version labels and release preparation are maintainer decisions.

By submitting a contribution, you agree that it may be distributed under the project’s [MIT License](./LICENSE). Keep existing attribution and include appropriate notices for any third-party material. No contributor licence agreement is currently required.
