"""Parse and validate ThreadCast INI settings."""

import configparser
import ipaddress
import math
from types import SimpleNamespace

from .common import address, require, valid_dns

def config(path, mode=None):
    ini = configparser.ConfigParser(interpolation=None)
    with path.open(encoding="utf-8") as stream:
        ini.read_file(stream)
    c = SimpleNamespace()
    for section, keys in {
        "general": "mode name log_level",
        "network": "bind_address",
        "paths": "source destination",
        "distribution": "targets",
    }.items():
        for key in keys.split():
            value = ini.get(section, key).strip()
            require(value, f"Empty {section}.{key}")
            setattr(c, key, value)
    for section, keys in {
        "paths": "recursive preserve_structure",
        "distribution": "auto_discover auto_transfer overwrite delete_after_transfer sync_deletions verify_checksum",
    }.items():
        for key in keys.split():
            setattr(c, key, ini.getboolean(section, key))
    for section, key, low, high in [
        ("network", "discovery_port", 1, 65535), ("network", "transfer_port", 1, 65535),
        ("performance", "max_threads", 1, 256), ("performance", "chunk_size", 1, 16777216),
        ("performance", "max_retries", 0, 100), ("performance", "bandwidth_limit", 0, 2**63-1),
    ]:
        value = ini.getint(section, key)
        require(low <= value <= high, f"{key} must be between {low} and {high}")
        setattr(c, key, value)
    for section, key in [("network", "connection_timeout"), ("network", "discovery_interval"),
                         ("distribution", "scan_interval"), ("performance", "retry_delay")]:
        value = ini.getfloat(section, key)
        require(math.isfinite(value) and (value >= 0 if key == "retry_delay" else value > 0)
                and value <= 86400, f"Invalid {key}")
        setattr(c, key, value)
    c.mode = mode or c.mode
    require(c.mode in ("server", "client"), "mode must be client or server")
    require(c.log_level in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"), "Invalid log_level")
    ipaddress.IPv4Address(c.bind_address)
    require(len(c.name) <= 128 and (valid_dns(c.name) or address(c.name)), "Use a DNS or IPv4 certificate name")
    security_config(c, ini, path)
    c.targets = {item.strip() for item in c.targets.split(",")}
    require("" not in c.targets, "Empty target")
    c.source = (path.parent / c.source).absolute()
    c.destination = (path.parent / c.destination).absolute()
    c.log_file = ini.get("general", "log_file", fallback="").strip()
    if c.log_file:
        c.log_file = path.parent / c.log_file
    c.log_max_bytes = ini.getint("general", "log_max_bytes", fallback=1048576)
    c.log_backups = ini.getint("general", "log_backups", fallback=3)
    require(min(c.log_max_bytes, c.log_backups) > 0, "Invalid log rotation settings")
    operational_config(c, ini, path)
    return c


def security_config(c, ini, path):
    for key in ("encryption", "mutual_tls", "verify_certificates", "discovery_authentication", "replay_protection"):
        require(ini.getboolean("security", key, fallback=True), f"{key} is required")
    require(not ini.getboolean("security", "allow_unencrypted", fallback=False), "Plaintext is not supported")
    require(ini.get("security", "minimum_tls_version", fallback="TLSv1.3") == "TLSv1.3", "TLS 1.3 required")
    for key, default in (("certificate", "peer.crt"), ("private_key", "peer.key"),
                         ("ca_certificate", "ca.crt"), ("discovery_secret_file", "discovery.key")):
        setattr(c, key, (path.parent / ini.get("security", key, fallback="certs/" + default)).absolute())
    crl = ini.get("security", "crl_file", fallback="").strip()
    c.crl_file = path.parent / crl if crl else None
    c.password_env = ini.get("security", "private_key_password_env", fallback="THREADCAST_KEY_PASSWORD")
    c.allowed_peers = {x.strip().lower() for x in ini.get("security", "allowed_peers", fallback="*").split(",")}
    require(all(x == "*" or valid_dns(x) or address(x) for x in c.allowed_peers), "Invalid allowed_peers")
    c.tolerance = ini.getint("security", "discovery_timestamp_tolerance", fallback=30)
    c.handshake_timeout = ini.getfloat("security", "handshake_timeout", fallback=5)
    require(0 < c.tolerance <= 3600 and 0 < c.handshake_timeout <= 300, "Invalid security timeout")
    c.encrypt_at_rest = ini.getboolean("storage", "encrypt_at_rest", fallback=False)
    c.storage_env = ini.get("storage", "key_env", fallback="THREADCAST_STORAGE_KEY")


def byte_count(text):
    import re
    from decimal import Decimal
    match = re.fullmatch(r"(\d+(?:\.\d+)?)\s*([KMGT]?i?B)?(?:/s)?", str(text).strip(), re.I)
    require(match, "Invalid byte quantity")
    units = {"B": 1}
    for index, letter in enumerate("KMGT", 1):
        units[letter+"B"] = 1000**index
        units[letter+"IB"] = 1024**index
    amount = Decimal(match[1])*units[(match[2] or "B").upper()]
    require(amount == int(amount) and amount < 2**63, "Invalid byte quantity")
    return int(amount)


def operational_config(c, ini, path):
    c.job = "default"
    c.journal = None
    c.journal_enabled = ini.getboolean("journal","enabled",fallback=False)
    c.journal_path = (path.parent/ini.get("journal","path",fallback="threadcast.db")).absolute()
    c.retention = ini.getint("journal","retention_days",fallback=90)
    c.resume = ini.getboolean("storage","resume_transfers",fallback=True)
    c.expiry_hours = ini.getfloat("storage","staging_expiry_hours",fallback=48)
    require(0 < c.retention <= 36500 and 0 < c.expiry_hours <= 87600, "Invalid retention")
    for name in ("maximum_file_size", "minimum_free_space", "maximum_storage"):
        setattr(c, name, byte_count(ini.get("storage",name,fallback="0")))
    from .jobs import Pacer, load_jobs
    c.global_rate = byte_count(ini.get("performance","global_bandwidth_limit",fallback="0"))
    c.peer_rate = byte_count(ini.get("performance","per_peer_bandwidth_limit",fallback="0"))
    c.pacer = Pacer()
    c.max_files = ini.getint("performance","max_queued_files",fallback=10000)
    c.max_peer = ini.getint("performance","max_connections_per_peer",fallback=4)
    c.backlog = ini.getint("performance","max_pending_connections",fallback=32)
    c.retry_cap = ini.getfloat("performance","max_retry_delay",fallback=60)
    require(1 <= c.max_files <= 1000000 and 1 <= c.max_peer <= 256 and
            1 <= c.backlog <= 4096 and 0 <= c.retry_cap <= 86400,"Invalid resource limits")
    load_jobs(c, ini, path, byte_count)
    from .operations import Metrics
    import threading
    c.metrics = Metrics()
    c.retry_event = threading.Event()
    for job in c.jobs:
        job.metrics = c.metrics
    c.ipc = ini.getboolean("general","local_control",fallback=True)
    c.log_format = ini.get("logging","format",fallback="text")
    require(c.log_format in ("text","json"),"Invalid log format")
    c.audit = ini.getboolean("logging","audit_enabled",fallback=False)
    c.audit_path = path.parent/ini.get("logging","audit_file",fallback="threadcast-audit.log")
    c.audit_size = ini.getint("logging","log_max_bytes",fallback=10485760)
    c.audit_backups = ini.getint("logging","log_backups",fallback=5)
    require(c.audit_size>0 and c.audit_backups>0,"Invalid audit rotation")
    c.compression = ini.getboolean("compression","enabled",fallback=False)
    require(ini.get("compression","algorithm",fallback="zlib")=="zlib","Unsupported compression")
    c.level = ini.getint("compression","level",fallback=3)
    c.compress_min = byte_count(ini.get("compression","minimum_size",fallback="64KiB"))
    c.reuse = ini.getboolean("performance","connection_reuse",fallback=True)
    require(0 <= c.level <= 9,"Invalid zlib level")
    c.discovery_mode = ini.get("network","discovery_mode",fallback="broadcast")
    from .jobs import csv
    c.unicast = csv(ini.get("network","discovery_addresses",fallback=""))
    c.interfaces = csv(ini.get("network","discovery_interfaces",fallback=""))
    require(c.discovery_mode in ("broadcast","unicast","combined") and
            (c.unicast or c.discovery_mode=="broadcast") and all(address(v) for v in c.unicast+c.interfaces),
            "Invalid discovery mode, addresses or interfaces")
    c.peer_expiry = ini.getint("network","peer_expiry_intervals",fallback=3)
    require(1 <= c.peer_expiry <= 100,"Invalid peer expiry")
    for job in c.jobs:
        job.compression,job.level,job.compress_min,job.reuse = c.compression,c.level,c.compress_min,c.reuse
    c.warn_days = ini.getint("security","certificate_expiry_warning_days",fallback=30)
    c.reload = ini.getboolean("security","reload_credentials",fallback=False)
    c.rotation = ini.getboolean("security","discovery_key_rotation",fallback=False)
    previous = ini.get("security","previous_discovery_secret_file",fallback="").strip()
    c.previous_secret_path = path.parent/previous if previous else None
    c.previous_until = ini.getint("security","previous_discovery_secret_until",fallback=0)
    require(0 <= c.warn_days <= 3650,"Invalid certificate warning interval")
    require(not c.rotation or (previous and c.previous_until>0),"Rotation requires a previous key and absolute expiry")
    c.previous_secret = None
    configured_control = ini.get("general","control_directory",fallback="").strip()
    c.control_root = (path.parent/configured_control/c.mode).absolute() if configured_control else None
