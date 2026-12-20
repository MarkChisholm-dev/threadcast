"""ThreadCast: authenticated LAN discovery and streaming file distribution."""

import argparse
import configparser
import logging
import json
import sqlite3
from . import control
from .operations import JsonLog
import signal
import threading
from logging.handlers import RotatingFileHandler
from pathlib import Path

from .common import VERSION
from .config import config
from .provision import provision
from .service import serve
from .storage import recover

def main(argv=None, *, default_config=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=default_config or Path(__file__).resolve().parents[1] / "threadcast.ini")
    roles = parser.add_mutually_exclusive_group()
    for role in ("server", "client"):
        roles.add_argument("--" + role, dest="mode", action="store_const", const=role)
    for flag in ("once", "discover", "dry-run"):
        parser.add_argument("--" + flag, action="store_true")
    parser.add_argument("--version", action="version", version="ThreadCast " + VERSION)
    management = parser.add_mutually_exclusive_group()
    for cmd in ("init_ca", "generate_discovery_key", "verify_cert", "certificate_info"):
        management.add_argument("--" + cmd.replace("_", "-"), dest="action", action="store_const", const=cmd)
    management.add_argument("--generate-cert", metavar="NAME")
    for cmd in ("status","peers","queue","history","failed","retry_failed","health","cleanup_staging","validate_config"):
        management.add_argument("--"+cmd.replace("_","-"),dest="operation",action="store_const",const=cmd)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--job", metavar="NAME")
    management.add_argument("--decrypt",type=Path)
    management.add_argument("--verify-encrypted",type=Path)
    management.add_argument("--benchmark",metavar="PEER")
    parser.add_argument("--relative-path")
    parser.add_argument("--output",type=Path)
    parser.add_argument("--force",action="store_true",help="Allow replacement of recovery output")
    args = parser.parse_args(argv)
    try:
        c = config(args.config, args.mode)
        if args.decrypt or args.verify_encrypted:
            output = (args.output or args.decrypt.with_name(args.decrypt.name+".recovered")) if args.decrypt else None
            checksum = recover(c,args.decrypt or args.verify_encrypted,args.relative_path,output,args.force)
            print(json.dumps({"sha256":checksum,"output":str(output) if output else None}))
            return 0
        if args.benchmark:
            args.mode = c.mode = "server"
        if args.operation:
            result = {"valid":True} if args.operation=="validate_config" else control.call(
                c.control_root or control.location(args.config,c.mode),args.operation)
            print(json.dumps(result,indent=None if args.json else 2))
            return 0
        if args.action or args.generate_cert:
            provision(c, args.action or "generate_cert", args.generate_cert)
            return 0
        handlers = [logging.StreamHandler()]
        if c.log_file:
            handlers.append(RotatingFileHandler(c.log_file, maxBytes=c.log_max_bytes,
                                                backupCount=c.log_backups, encoding="utf-8"))
        if c.log_format=="json":
            for handler in handlers:
                handler.setFormatter(JsonLog())
        if c.audit:
            audit = RotatingFileHandler(c.audit_path,maxBytes=c.audit_size,backupCount=c.audit_backups,encoding="utf8")
            audit.setFormatter(JsonLog())
            handlers.append(audit)
        logging.basicConfig(level=c.log_level, handlers=handlers, format="%(asctime)s %(levelname)s %(message)s")
        stop = threading.Event()
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, lambda *_: stop.set())
        logging.getLogger("threadcast").info("Configuration loaded; role=%s",c.mode)
        return serve(c, args, stop)
    except (OSError, ValueError, configparser.Error,sqlite3.Error) as exc:
        parser.exit(2, f"ThreadCast: {exc}\n")
