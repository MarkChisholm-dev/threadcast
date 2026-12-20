# Local performance baseline

Measured on 2026-12-20 using `python tools/measure.py`, Python 3.15.2 on Linux 7.3.8 / glibc 2.44, AMD Ryzen 7 3700X. Temporary certificates, disposable data and two loopback receivers were used. These are single-run development observations, not a throughput guarantee or a LAN benchmark.

| Measurement | Result |
|---|---:|
| Receiver startup, two processes | 76.65 / 76.90 ms |
| Last receiver idle CPU, one-second sample | 0.0% |
| Last receiver resident memory | 29,388 KiB |
| Twelve 4 KiB files, one receiver | 0.98 MiB/s |
| One 16 MiB random file, one receiver | 213.66 MiB/s |
| One 16 MiB random file, two receivers, aggregate | 526.13 MiB/s |
| TLS handshake plus greeting, ten-connection average | 3.16 ms |
| zlib compression of 16 MiB random data | 308.62 ms |
| Inventory of 1,001 entries, peak Python allocation | 925 KiB |

The benchmark hashes source content before timing each transfer batch; receiver verification is included. Two-receiver throughput counts bytes delivered to both recipients. The idle sample and resident memory cover only the last receiver, not the whole system. The inventory allocation excludes OS cache and non-Python allocations. Compression is measured separately; the file-transfer measurements use raw streams. Small-file timing includes connection/handshake overhead. No fairness conclusion follows from these measurements.

Repeat on the intended hosts with representative files before tuning chunk size, concurrency, rate caps or compression. A network trial should include enough files to exceed cache effects, slower receivers, simultaneous jobs, and interruption recovery. Use `--benchmark PEER` only as a small connectivity/throughput probe; its 256 KiB sample is too short for capacity planning.
