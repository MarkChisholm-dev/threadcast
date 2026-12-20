# Deployment and operations

## Prepare a host

Build and smoke-test the deployment pair as described in the README. Keep an untouched previous zipapp and INI for rollback. Run as a dedicated account with access only to its data, log, journal, control and credential paths. Start with overwrite, source cleanup and remote deletion disabled.

Provision a unique certificate per host on a trusted machine. Install only that host’s certificate/key, trusted CA certificate and shared discovery key; keep the CA signing key offline. Set the peer name to its SAN and configure explicit peer allowlists. Set up matching receiver namespaces for named jobs. Run `--validate-config` and `--verify-cert` as the service account. The first validates settings; the second checks credential readiness. Install optional cryptography in the exact interpreter used by the service if encrypted storage is enabled.

Set absolute data paths when installing the INI outside the application directory. Confirm clocks, available storage, UDP discovery rules and inbound receiver TCP rules. For routed networks, use unicast discovery or direct IP targets with IP SAN certificates. Run in the foreground first and transfer disposable files before installing a supervisor.

## Linux service template

Use `deploy/threadcast.service` after creating the `threadcast` account and the required directories. The template expects:

| Location | Owner/access |
|---|---|
| `/opt/threadcast/threadcast.pyz` | Administrator-owned, readable by the service |
| `/etc/threadcast/threadcast.ini` and `certs/` | Administrator-owned, service can read its own credentials |
| `/var/lib/threadcast` | Service-owned, mode 0700; writable data, logs, ledger and control state |

Set `paths.source` and `paths.destination` below `/var/lib/threadcast`, `general.control_directory = /var/lib/threadcast/control`, and `journal.path = /var/lib/threadcast/threadcast.db`. Put enabled log/audit files there too. The template makes the rest of the filesystem read-only and hides home directories, so the default home-based control directory must be overridden. Expand `ReadWritePaths` only if data genuinely lives elsewhere. Select the role in the INI.

After reviewing paths, install the unit and start it:

```sh
sudo install -m 0644 deploy/threadcast.service /etc/systemd/system/threadcast.service
sudo systemctl daemon-reload
sudo systemctl enable --now threadcast
sudo systemctl status threadcast
sudo journalctl -u threadcast -n 100
```

Run controls under the same account and INI, for example:

```sh
sudo -u threadcast /usr/bin/python3 /opt/threadcast/threadcast.pyz --config /etc/threadcast/threadcast.ini --status
```

SIGTERM requests a graceful shutdown. The unit permits 45 seconds before systemd may force termination; increase this if configured operation timeouts need longer.

## Windows startup task

Review `deploy/register-task.ps1`. Use a dedicated service account with **Log on as a batch job**, read access to the application and credentials, and write access to data/state directories. Restrict those directories’ ACLs to administrators and the service account. Use absolute paths in the INI and an explicit `control_directory` accessible to that account. Configure file logging because Task Scheduler does not collect stderr as a service journal.

From elevated PowerShell, preview then register:

```powershell
.\deploy\register-task.ps1 -Python 'C:\Python313\python.exe' -WhatIf
.\deploy\register-task.ps1 -Python 'C:\Python313\python.exe'
Start-ScheduledTask -TaskName ThreadCast
Get-ScheduledTaskInfo -TaskName ThreadCast
```

The script prompts for credentials rather than accepting a password on the command line. It creates an at-startup task, prevents overlapping instances, removes the execution time limit, and retries failures three times at one-minute intervals. It does not start the task immediately. Stopping a task can force termination; use a console Ctrl+C for a graceful manual shutdown. Resumable transfers recover ordinary staged content after abrupt termination. Review service logs after any forced stop.

## Health checks and failures

Run `tools/check_health.py` with the same Python, account, role and INI as the live service. This helper uses only the standard library and can be copied alongside the deployment pair:

```sh
python tools/check_health.py --app dist/threadcast.pyz --config /path/to/live.ini --role server --minimum-free-bytes 10737418240 --certificate-warning-days 30 --check-failed
```

Exit codes: **0** healthy, **1** threshold alert, **2** failed query or invalid response/configuration. Output is JSON. `--check-failed` requires a journaled server; omit it on receivers or senders without journaling. A failed row remains an alert until a successful retry updates it; the query returns up to 1,000 recent failed rows. Schedule this helper through your existing monitoring system and route nonzero results to its alert channel. No notifications or scheduled tasks are installed automatically.

For a failed delivery, inspect `--failed`, check receiver logs and disk space, confirm the source is stable and the target is reachable, then request `--retry-failed`. A source may remain because an intended recipient is offline. If destination content differs while overwrite is disabled, resolve the conflict deliberately before retrying. For staging pressure, inspect space and expiry, then use `--cleanup-staging`; active partials are protected.

Health is a point-in-time service snapshot. It does not detect all stalled producers or prove delivery freshness. Monitor expected business files and delivery deadlines separately; compare journal history and destination checksums with your producer’s expected inventory.

## Two-machine acceptance trial

Use disposable source/destination directories on two actual target hosts. Keep all deletion settings disabled during the trial.

1. Record OS/Python versions, file systems, host identities, ports, firewall profile and the intended recipient list. Validate configuration and certificates under each service account.
2. Start both services. Check discovery with `--discover` and the running service’s `--peers`. Confirm that the selected peer identity matches the intended recipient.
3. Transfer an empty file, text, a large incompressible file, nested paths, and many small files. Compare SHA-256 checksums at both ends. For encrypted storage, use `--verify-encrypted` with the transfer-relative path.
4. Interrupt a large transfer by disconnecting the network, restore it and verify final content. Repeat with a receiver process kill/restart and a sender restart. Check journal state, source retention and staging cleanup. Encrypted storage restarts from zero.
5. Test a conflicting destination with overwrite off, receiver storage limits using a disposable small quota, and an unavailable named recipient. Existing content and source files should remain intact. Resolve each condition and retry.
6. Reboot each host and confirm the supervisor starts the service with the intended account, paths and credentials. Check logging and health monitoring after startup.
7. Stage a replacement certificate and exercise the documented restart/reload procedure. Check identity and subsequent delivery. Keep the previous configuration available for rollback.
8. Record elapsed transfer time and total bytes, peak memory, receiver free space and failure reasons. Repeat on the intended network/interface rather than extrapolating from loopback results.

## Release and rollback

CI runs integration tests and the packaged smoke test on Linux/Windows with Python 3.10, 3.13, 3.14 and 3.15. It installs the optional storage dependency so encrypted-storage coverage is included. Each successful matrix job saves the tested zipapp, example INI and SHA-256 manifest as a 14-day workflow artifact. These artifacts are not published releases. A green matrix is required before considering a release; workflow configuration alone is not evidence of a successful hosted run.

For an upgrade: stop services, take a consistent backup of the INI and optional SQLite ledger (including sidecars), preserve storage keys and transfer-relative paths, replace the zipapp, validate configuration/certificates as the service account, then restart and perform a disposable transfer. Do not replace local credentials with files from a release artifact. Keep new data separate when testing changes to storage format or encryption.

For rollback: stop the service, restore the previous zipapp and compatible INI, restore ledger state only from a consistent backup if needed, then restart and check a disposable transfer. Retain existing destination files and investigate before deleting staging or history. There is no automatic database migration/rollback mechanism.

Templates follow the [systemd execution settings](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html) and [Windows scheduled-task settings](https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/new-scheduledtasksettingsset). CI uses the official [checkout](https://github.com/actions/checkout) and [setup-python](https://github.com/actions/setup-python) actions.
