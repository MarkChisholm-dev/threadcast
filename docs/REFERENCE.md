# ThreadCast reference

Commands in this guide run from the repository root.

Current version: **2.0.0-rc.1** — release candidate. See the [release notes](../RELEASE_NOTES.md) for validation and remaining release gates.

**Discover. Connect. Distribute. Securely.** ThreadCast pushes files from a server's outgoing folder to one or more clients' incoming folders. IPv4 UDP broadcasts find peers; mutually authenticated TLS 1.3 connections carry files. The core uses only Python’s standard library. An optional SQLite delivery journal and optional encrypted storage are available; no central coordinator or GUI is required.

## Run from source or deploy one file

From a checkout, run `python threadcast.py` as before. The launcher imports the adjacent [threadcast_core](../threadcast_core/) package. To deploy without copying the source tree, run `python tools/build_zipapp.py` on the build machine. Copy **dist/threadcast.pyz** and **threadcast.ini** to the target alongside its separately provisioned credentials. Run `python threadcast.pyz --client` (or any command below, substituting `threadcast.pyz` for `threadcast.py`). No installer is required; both entry points default to the INI beside the launcher.

## Where to extend ThreadCast

| Change | Implementation |
|---|---|
| Add a CLI option or configuration setting | [CLI](../threadcast_core/cli.py) and [INI validation](../threadcast_core/config.py) |
| Change peer discovery or message framing | [UDP advertisements](../threadcast_core/discovery.py) and [wire protocol](../threadcast_core/protocol.py) |
| Add jobs, recipient groups or rate limits | [Job configuration and pacing](../threadcast_core/jobs.py) |
| Change live controls, metrics or persistent history | [Local control](../threadcast_core/control.py), [operations](../threadcast_core/operations.py) and [journal](../threadcast_core/journal.py) |
| Change scheduling, retry or delivery policy | [Sender](../threadcast_core/sender.py); worker and socket lifetimes belong to the [service](../threadcast_core/service.py) |
| Change how received bytes are stored | [Storage](../threadcast_core/storage.py) owns chunk encoding, stored size and checksum reads; the [receiver](../threadcast_core/receiver.py) handles transfer acknowledgements and atomic publication |
| Change peer authorization or certificate tooling | [Runtime TLS policy](../threadcast_core/security.py) is separate from [offline provisioning](../threadcast_core/provision.py) |

## Provision credentials

Use Python 3.10+ with TLS 1.3 support. A system OpenSSL executable is needed **only to generate certificates** (or test fixtures). Normal operation and the verification commands use Python's built-in SSL module.

On a trusted provisioning machine:

1. Run `python threadcast.py --init-ca` and `python threadcast.py --generate-discovery-key`. These create a CA certificate, its signing key, and a random 32-byte discovery key. Set the environment variable named by `private_key_password_env` before generation if you want encrypted PEM keys. The generation helpers use this variable for both key creation and signing.
2. Run `python threadcast.py --generate-cert server01`. It writes **the configured** `certificate` and `private_key` paths (default: certs/peer.crt and certs/peer.key). Securely install that pair on server01. Give every subsequent peer distinct output paths in a separate provisioning INI, or move the first pair to its final location before running `python threadcast.py --generate-cert client01`. Generation refuses to overwrite files.
3. Give each peer **only** its own leaf certificate and private key, a copy of ca.crt, and (for discovery) the same discovery.key. **Never copy the CA private key (ca.key) to a deployment machine.** Do not copy the entire provisioning directory. Keep keys outside incoming/outgoing trees. Generated files use owner-only permissions on POSIX; on Windows restrict directory ACLs to the administrator and service account.
4. Set `general.name` to the certificate identity on each machine. On client01 set `allowed_peers = server01`; on server01 set `allowed_peers = client01` and `targets = client01`. Run `python threadcast.py --verify-cert` on each machine; `--certificate-info` displays the validated leaf's public metadata. Neither requires a network listener.
5. Start the receiver with `python threadcast.py --client` and the sender with `python threadcast.py --server`. Put files in the server's outgoing directory. On Windows use `py -3` if needed.

**Existing PKI:** configure PEM paths instead of generating certificates. Supply the leaf first followed by any intermediates in the certificate file. Use a trusted CA bundle and leaf certificates suitable for both TLS client and TLS server authentication. Each leaf must have a concrete DNS or IP subjectAltName matching the configured peer name. Wildcard SANs and CN-only certificates do not establish a ThreadCast identity. Explicit IPv4 targets require that IP in the leaf's IP SAN; a certificate can carry both DNS and IP SANs. The issuing CA controls all these identities.

**Replacement:** stage and verify new credentials in separate paths, switch the INI, and restart. With `reload_credentials = true`, changes to the configured credential files are checked every two seconds; valid replacements apply to new connections, and invalid replacements retain the last valid credentials. INI changes still require a restart. To rotate CAs, first deploy a trust bundle containing both roots, replace peer certificates, then retire the old root. For discovery rotation, distribute a new 32-byte binary key securely. A transition can accept an old key with `discovery_key_rotation = true`, `previous_discovery_secret_file`, and `previous_discovery_secret_until` (an absolute Unix timestamp, at most seven days ahead). Advertisements use the current key; the old key is accepted only until that deadline. Coordinate activation across peers, then remove the old key settings. Without this overlap, peers using different keys cannot discover one another. The discovery key is not a TLS credential. Version 1 plaintext peers are not compatible.

### Commands

| Invocation | Effect |
|---|---|
| `python threadcast.py --config threadcast.ini` | Read this INI and use its mode. The default INI is beside the script. |
| `python threadcast.py --server` / `--client` | Override the configured role. |
| `python threadcast.py --discover` | Listen and list authenticated advertisements for one interval; never send files. Output includes role, name, endpoint and instance ID. |
| `python threadcast.py --server --once` | Observe, wait a scan/discovery interval, distribute one batch and exit. Exit 1 means incomplete; 2 means startup/configuration error. |
| `python threadcast.py --client --once` | Listen until a successful request, then stop accepting work. |
| `python threadcast.py --dry-run` | In server mode, scan an existing source and list planned recipients without connecting or changing files. In client mode, report the configured destination without listening for files. |
| `python threadcast.py --validate-config` | Validate INI syntax and settings without loading credentials or opening sockets; this does not verify deployment readiness. |
| `python threadcast.py --status --json` | Query the live service for metrics, storage free space, worker counts and certificate expiry. `--health` returns the same snapshot. |
| `python threadcast.py --peers` | Show discovery candidates and previously authenticated peers. |
| `python threadcast.py --queue` / `--history` / `--failed` | Query the live sender’s journal (up to 1,000 latest matching rows); with journaling disabled, report observed jobs instead. |
| `python threadcast.py --retry-failed` | Request an immediate scan from a live journaled sender. |
| `python threadcast.py --cleanup-staging` | Ask a live receiver to remove expired, inactive resumable partials. |
| `python threadcast.py --server --once --job docs` | Run only the enabled named job `docs`. `--once` bypasses its daily schedule. |
| `python threadcast.py --benchmark studio` | Send a disposable 256 KiB measurement to one configured, available recipient; no destination file is published. |
| `python threadcast.py --version` | Print the version without loading configuration. |

### Firewall and service setup

Allow inbound and outbound **UDP 5050** on all peers, and **inbound TCP 5051 on clients** from the server subnet (outbound TCP from servers). Use the configured ports if changed. Limit rules to trusted LAN interfaces/subnets; on Windows select the Private firewall profile. Broadcasts generally do not cross routers, VPNs, or Wi-Fi client isolation. Set `network.discovery_mode = unicast` and `discovery_addresses` to comma-separated peer IPv4 addresses for directed discovery, or use `combined` for both. Optional `discovery_interfaces` selects local IPv4 source interfaces for advertisements; it does not restrict the wildcard receive listener. Keep peer clocks within the configured timestamp tolerance (30 seconds by default) for discovery. Multiple clients on one host need different TCP ports. Discovery listens on the wildcard address for broadcasts; the OS routes outbound broadcasts. On multihomed machines where broadcast routing misses a network, use explicit client IP targets.

For Linux, a systemd service can use `ExecStart=/usr/bin/python3 /opt/threadcast/threadcast.py --config /etc/threadcast/threadcast.ini` with `Restart=on-failure` and an unprivileged service account. On Windows, use Task Scheduler: trigger **At startup**, select **Run whether user is logged on or not**, set the program to the full path to python.exe and arguments to the quoted script and configuration paths. The application stays in the foreground for its supervisor; it does not fork or install itself as a service. Grant the account access to the configured paths. Ctrl+C or SIGTERM requests shutdown.

## Configuration reference

Paths are relative to the INI, not the working directory. Both roles use the same schema.

| Section | Settings |
|---|---|
| general | `mode`: server or client. `name`: advertised display/target name. `log_level`: DEBUG, INFO, WARNING, ERROR or CRITICAL. Optional `log_file`, `log_max_bytes`, `log_backups` enable size-based rotation in addition to stderr. |
| network | `bind_address`: local client TCP listening interface (default all). `discovery_port`: common UDP port. `transfer_port`: advertised client TCP port, also the fallback port for direct IPs. `discovery_interval` and `connection_timeout` are seconds; TCP timeout is per blocking operation. |
| paths | `source` on servers, `destination` on clients. `recursive` includes subdirectories. `preserve_structure = false` sends basenames only; duplicate basenames stop that scan instead of silently choosing one. |
| distribution | `auto_discover = false` disables normal UDP discovery; use IP targets instead. `auto_transfer = false` disables automatic server scans; use --once for a manual batch. `targets`: *, case-sensitive advertised names, IPv4 addresses, or a comma-separated mixture, e.g. `studio,archive,192.168.1.24`. `scan_interval`: seconds between completed scans. |
| distribution (safety) | `overwrite` is receiver-side. `delete_after_transfer` removes a stable source only after all intended recipients confirm the same content; missing named targets block cleanup. `sync_deletions` must be enabled at both ends to remove previously delivered files after an external source deletion. The client checks the old checksum before deleting. Sender cleanup never triggers remote deletion. Both deletion options default off. |
| distribution (integrity) | SHA-256 of the incoming byte stream is always verified. `verify_checksum = true` on the client additionally rereads and hashes the staged file before publishing. Matching existing files are acknowledged without resending contents. |
| performance | `max_threads`: concurrent transfer workers. `chunk_size`: maximum buffer per stream in bytes. `max_retries`: additional tries per failed request per scan. `retry_delay`: seconds. `bandwidth_limit`: bytes/second shared across outbound transfers for a job, 0 for unlimited. |

### Delivery semantics and limits

- A metadata signature must match across scans; the sender checks again after reading before authorizing publication. For reliable producer handoff, write to a filename ending in `.part`, close it, then rename it into place. A scanner cannot distinguish a paused writer from a finished one.
- With resume enabled at both ends and negotiated protocol v3, ordinary received files stage in the private destination `.threadcast-stage` directory. Partials are bound to the sender certificate, job, path, size and checksum; resumption verifies the existing prefix. A different certificate after rotation starts a fresh partial. Encrypted storage and non-resumable transfers use unique sibling `.part` files. Overwrite uses atomic replacement; no-overwrite uses atomic hard-link creation, so that mode needs a destination filesystem supporting hard links (such as NTFS or ext4). Errors leave existing files intact. Inactive resumable partials expire after `staging_expiry_hours` (48 hours by default), checked at startup and every five minutes or via `--cleanup-staging`. An unclean kill may leave sibling `.part` files; remove those when no transfers are active. Only one receiver may own a destination staging directory at a time.
- Discovery, checksum caches and deletion history are in memory. The optional sender journal persists delivery assignments, attempts and receipts, but historical acknowledgements alone never authorize source deletion. Restarting a server rechecks existing files, not deletions that happened while it was down. This is distribution, not an authoritative filesystem mirror. An unchanged acknowledged source is not continually reverified on a running client. Peers expire after `peer_expiry_intervals` missed intervals plus one second (three by default).
- Wildcard recipients are those observed for that file version, not every computer that may eventually come online. Peer IDs identify running instances. A disappeared instance that did not acknowledge can conservatively block source cleanup. Use explicit named targets rather than wildcard for required receivers. New clients can receive files only while the source still exists.
- Use separate, application-controlled trees, portable names unique even ignoring case, and sufficient free space. Avoid overlapping names from independent servers unless intentional. No permission bits, ACLs, or empty directories are replicated.

## Security limitations

**TCP is always encrypted.** TLS 1.3 and mutual CA verification precede application frames, including filenames, paths, sizes, checksums, commands, acknowledgements and file bytes. The old inline shared secret is not used. The security settings `encryption`, `mutual_tls`, `verify_certificates`, `discovery_authentication` and `replay_protection` must be true; `allow_unencrypted` must be false. Unsupported settings or missing credentials fail closed. There is no plaintext fallback. Addresses, timing and traffic volume are still observable.

**Discovery is authenticated but not encrypted.** Advertisements expose peer name, hostname, instance ID, role, availability, timestamp, nonce and TCP port. HMAC-SHA-256 with the separate discovery key authenticates group membership, not individual identity. A bounded replay cache expires nonces and rejects new packets when full rather than evicting still-valid entries. Discovery results are candidates only. A sender validates the receiver's certificate SAN against the selected name/IP before offering any file; both sides enforce `allowed_peers` (comma-separated certificate SANs or * for any trusted peer). Use explicit allowlists and a dedicated CA when not every enrolled machine should send or receive files.

Set `crl_file` to a PEM certificate revocation list (or bundle of issuer CRLs) to enable leaf revocation checks; restart after updating it, or enable credential reload. Missing, stale or unsuitable CRLs fail verification. There is no automatic OCSP/CRL fetching. `handshake_timeout` (seconds) limits TLS admission; a separately bounded handshake pool prevents unauthenticated sockets from occupying transfer workers. Connection floods can still deny new admissions. Keep service hosts and their private keys protected.

### Optional encrypted storage

By default, received files are ordinary files. To encrypt their **contents** at rest, install the optional `cryptography` package on the receiver, set `storage.encrypt_at_rest = true`, and supply a separate random 256-bit key as 64 hex digits in the environment variable named by `storage.key_env`. Keep a secure backup of that key. Missing dependencies or key material stop startup; there is no plaintext fallback. Use a separate destination when enabling the feature: this does not migrate existing files or rekey them. Filenames, sizes and timestamps remain visible on disk.

The file layout is four ASCII bytes `TCG1`, a 12-byte random IV, AES-256-GCM ciphertext, then a 16-byte tag. The UTF-8 transfer-relative path (forward slashes) is authenticated additional data. For recovery, use the original key, IV, tag and relative path with a standard AES-GCM decryptor; do not release recovered data until tag verification succeeds. Preserve this path and key in backups. Staging, checksum comparisons and publication operate without writing plaintext. The per-file limit in this mode is 64 GiB minus 32 bytes.

Control frames and advertisements have size limits. The receiver rejects traversal, absolute paths, Windows device/stream names, symbolic links and reparse points. Keep local users and other programs from replacing directories or links in either tree during operation. This is not a sandbox against hostile local filesystem races. Optional receiver storage limits and a sender delivery journal are described below. Rotating audit output is a local log, not a tamper-resistant ledger. Protect the INI with OS permissions.

## Jobs, operations and resource controls

The bundled INI lists operational defaults and a commented named-job example. Paths stay relative to the INI. When any `[job:NAME]` sections exist, they replace the default job; disabled jobs are skipped. `--job NAME` filters the enabled jobs. Each named job has its own source and destination prefix, with optional `include`/`exclude` glob patterns, target list, priority (1–100), and `schedule = immediate` or local `HH:MM`. Daily jobs run after that time, once successfully per running process/day; restarting loses the daily marker. Higher priorities receive more file turns (capped at ten per turn).

```ini
[group:editors]
members = studio,archive

[job:docs]
source = ./outgoing/docs
destination = docs
targets = group:editors
include = *.txt,*.pdf
exclude = *.tmp
strategy = broadcast
schedule = immediate
priority = 1
```

On each receiver, add the matching namespace policy:

```ini
[receive:docs]
destination = docs
senders = server01
```

The destination prefix is below the receiver’s main destination. Job prefixes must not overlap. Named jobs require a matching receiver policy; default/legacy requests cannot write into reserved job namespaces. The global `allowed_peers` policy also applies. Per-job `recursive`, `preserve_structure`, `overwrite`, `delete_after_transfer`, `max_retries`, `retry_delay` and `bandwidth_limit` override their defaults; receiver overwrite permission remains necessary.

| Strategy | Delivery goal |
|---|---|
| `broadcast` | All observed selected recipients; missing explicit targets block completion when `require_all_targets = true` (default). |
| `archive` | Broadcast with replacement disabled, even if overwrite is otherwise enabled. |
| `replicate` | `replication_factor` distinct authenticated recipients (default 2), tried in target order. |
| `round_robin` | One recipient per file, rotating the initial target choice. |
| `first_available`, `failover` | One successful recipient, trying candidates in configured target order. |

Enable `[journal] enabled = true` on the sender to keep a SQLite ledger at `path`, outside all data trees. Interrupted `sending` rows become `pending` at startup. Completed deliveries and receipts expire after `retention_days`; pending and failed rows remain. Delivery still scans the current source and checks recipients after restart; the ledger is not an independent durable file queue. Preserve the database and its SQLite sidecar files together when making a consistent backup.

Local controls are enabled by `general.local_control = true`. Run queries with the same INI, role and OS account as the service; use `--client` or `--server` when overriding the INI role. The owner-only mailbox defaults to `~/.local/state/threadcast` on POSIX or `LOCALAPPDATA/threadcast` on Windows, with separate locations for each configuration and role. `control_directory` overrides its base directory relative to the INI; keep it outside data trees. Controls require a running continuous service; `--once`, `--dry-run`, `--discover` and `--benchmark` do not host a mailbox. Status counters reset on restart, and health is a snapshot rather than an end-to-end delivery probe.

| Settings | Behavior |
|---|---|
| `performance.global_bandwidth_limit`, `per_peer_bandwidth_limit` | Shared outbound pacing across jobs or per target; 0 disables the limit. Job `bandwidth_limit` also participates. Byte quantities accept `MB`, `MiB` and optional `/s`; the legacy `[performance] bandwidth_limit` remains an integer in bytes/second. |
| `max_queued_files`, `max_connections_per_peer`, `max_pending_connections` | Defaults: 10,000 inventory entries per job (scan fails if exceeded), 4 authenticated receiver connections per identity set, and TCP listen backlog 32. |
| `max_retry_delay`, `connection_reuse` | Retry delays grow exponentially up to 60 seconds by default; negotiated connection reuse defaults on. |
| `storage.maximum_file_size`, `minimum_free_space`, `maximum_storage` | Receiver admission limits, accepting byte quantities. Zero disables a limit. The example caps each incoming file at 100 GiB. Free-space reservations cover concurrent transfers; storage accounting includes regular files in the destination and staging directory. These are application checks, not OS quotas. |
| `storage.resume_transfers`, `staging_expiry_hours` | Resume defaults on; inactive partials expire after 48 hours. Encrypted files restart from zero. |
| `compression.enabled`, `algorithm`, `level`, `minimum_size` | Optional negotiated zlib records; enable on both peers. Default off, level 3, minimum 64 KiB. Common already-compressed extensions are skipped. |
| `logging.format`, `audit_enabled`, `audit_file`, `log_max_bytes`, `log_backups` | `text` or `json` formatting. Optional audit output copies application logs to a separate rotating file (10 MiB × 5 backups by default). Main log rotation remains under `[general]`. |
| `security.certificate_expiry_warning_days` | Warn when the local leaf certificate expires within this many days (default 30). |

Encrypted-storage recovery uses the original transfer-relative path, including any named-job prefix:

```sh
python threadcast.py --verify-encrypted incoming/docs/report.txt --relative-path docs/report.txt
python threadcast.py --decrypt incoming/docs/report.txt --relative-path docs/report.txt --output recovered.txt
```

Supply the original storage key through the configured environment variable. Recovery refuses to replace an existing output unless `--force` is provided.

## Deployment and monitoring

See the [operations guide](../docs/OPERATIONS.md) for provisioning, [systemd](../deploy/threadcast.service) and [Windows startup task](../deploy/register-task.ps1) templates, health-check exit codes, upgrades/rollback, and a two-machine acceptance checklist. The [local performance baseline](../docs/PERFORMANCE.md) records measured throughput and its limits.

`tools/check_health.py` reports service-query errors, disk-space thresholds, certificate expiry and optional journaled failures as JSON with supervisor-friendly exit codes. It queries a live service under the same account and configuration; it does not install notifications.

The [CI workflow](../.github/workflows/ci.yml) runs integration tests and the packaged smoke test across Linux/Windows and Python 3.10, 3.13, 3.14 and 3.15. Hosted results become available after the workflow is pushed to GitHub.

## Tests

From the project directory run `python -m unittest discover -s tests -v`. Tests use temporary directories and local sockets; no external services are required. OpenSSL is needed to generate ephemeral certificates; the encrypted-storage and recovery tests also need the optional cryptography package.

To rebuild a deployment pair and smoke-test the copied zipapp from an unrelated working directory:

```sh
python tools/build_zipapp.py
cp threadcast.ini dist/threadcast.ini
python tools/smoke_zipapp.py
```

The smoke test needs OpenSSL and permission to open loopback sockets. It uses temporary credentials and data, checks archive contents against source, transfers empty/small/compressed files through a named job, verifies filters and repeat delivery, and checks live controls, SQLite history, benchmarking and graceful shutdown. No deployment credentials are used.

MIT licensed; see [LICENSE](../LICENSE).
