"""Query a live ThreadCast service for supervisor-friendly operational alerts."""
import argparse
import json
from pathlib import Path
import ssl
import subprocess
import sys
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app', type=Path, required=True)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--role', choices=('server', 'client'))
    parser.add_argument('--minimum-free-bytes', type=int, default=0)
    parser.add_argument('--certificate-warning-days', type=int, default=30)
    parser.add_argument('--check-failed', action='store_true', help='Alert on journaled sender failures; requires journaling')
    args = parser.parse_args()
    if min(args.minimum_free_bytes, args.certificate_warning_days) < 0:
        parser.error('Thresholds must be nonnegative')
    command = [sys.executable, str(args.app.resolve()), '--config', str(args.config.resolve()), '--json']
    if args.role:
        command.append('--' + args.role)
    def query(operation):
        result = subprocess.run(command + [operation], capture_output=True, text=True, timeout=10)
        if result.returncode:
            raise ValueError(result.stderr.strip() or 'Service query failed')
        return json.loads(result.stdout)
    try:
        health = query('--health')
        alerts = []
        if health['storage_free'] < args.minimum_free_bytes:
            alerts.append('Available storage is below the configured threshold')
        remaining = ssl.cert_time_to_seconds(health['certificate_expiry']) - time.time()
        if remaining <= args.certificate_warning_days * 86400:
            alerts.append('Certificate is expiring within the configured warning period')
        if args.check_failed:
            if health['mode'] != 'server':
                raise ValueError('--check-failed requires a journaled server')
            failures = query('--failed')
            if not isinstance(failures, list):
                raise ValueError('--check-failed requires journaling enabled')
            if failures:
                alerts.append('Delivery journal contains failed transfers')
        print(json.dumps({'ok': not alerts, 'alerts': alerts, 'health': health}))
        return int(bool(alerts))
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
        print(json.dumps({'ok': False, 'error': str(exc)}))
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
