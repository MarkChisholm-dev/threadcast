"""Distribution job configuration, receiver namespaces and bounded shared rate pacing."""
import copy
import re
import threading
import time
from pathlib import Path

from .common import address, require, valid_dns
from .storage import safe_parts


def csv(text):
    return [item.strip() for item in text.split(",") if item.strip()]


def load_jobs(c, ini, path, quantity):
    groups = {s[6:]:csv(ini[s]["members"]) for s in ini if s.startswith("group:")}
    def targets(text):
        names = []
        for item in csv(text):
            if item.startswith("group:"):
                require(item[6:] in groups, "Unknown recipient group")
                names.extend(groups[item[6:]])
            else:
                names.append(item)
        require(names and all(n == "*" or address(n) or valid_dns(n) for n in names), "Invalid targets")
        return list(dict.fromkeys(names))

    c.receivers = {}
    for section in ini:
        if section.startswith("receive:"):
            prefix = ini[section]["destination"]
            safe_parts(prefix)
            allowed = set(csv(ini[section]["senders"].lower()))
            require(allowed and all(n=="*" or valid_dns(n) or address(n) for n in allowed), "Invalid senders")
            c.receivers[section[8:]] = (prefix,allowed)
    def unique_prefix(existing, prefix):
        a = prefix.casefold().split("/")
        for other in existing:
            b = other.casefold().split("/")
            require(a[:len(b)] != b and b[:len(a)] != a, "Overlapping job destinations")
    prefixes = []
    for prefix,_ in c.receivers.values():
        unique_prefix(prefixes,prefix)
        prefixes.append(prefix)
    c.jobs = []
    sections = [s for s in ini if s.startswith("job:")]
    prefixes = []
    for section in sections or ["distribution"]:
        named = section != "distribution"
        job = copy.copy(c) if named else c
        options = ini[section]
        job.job = section[4:] if named else "default"
        require(re.fullmatch(r"[A-Za-z0-9_-]{1,64}", job.job) and (not named or job.job != "default"), "Invalid job name")
        job.enabled = options.getboolean("enabled",True)
        job.source = (path.parent/options.get("source",str(c.source))).absolute()
        job.prefix = options.get("destination",job.job) if named else ""
        if named:
            safe_parts(job.prefix)
            unique_prefix(prefixes,job.prefix)
            prefixes.append(job.prefix)
        job.order = targets(options.get("targets",ini["distribution"]["targets"]))
        job.targets = set(job.order)
        for key in ("recursive","preserve_structure","delete_after_transfer","overwrite"):
            setattr(job,key,options.getboolean(key,getattr(c,key)))
        job.includes = csv(options.get("include","*"))
        job.excludes = csv(options.get("exclude",""))
        job.priority = options.getint("priority",1)
        job.schedule = options.get("schedule","immediate")
        require(job.schedule=="immediate" or re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]",job.schedule),
                "Invalid local-time schedule")
        job.strategy = options.get("strategy",ini["distribution"].get("strategy","broadcast"))
        require(job.strategy in ("broadcast","archive","replicate","round_robin","first_available","failover"), "Invalid strategy")
        job.factor = options.getint("replication_factor",ini["distribution"].getint("replication_factor",2))
        job.require_all = options.getboolean("require_all_targets",ini["distribution"].getboolean("require_all_targets",True))
        job.bandwidth_limit = quantity(options.get("bandwidth_limit",str(c.bandwidth_limit)))
        job.max_retries = options.getint("max_retries",c.max_retries)
        job.retry_delay = options.getfloat("retry_delay",c.retry_delay)
        require(0 <= job.max_retries <= 100 and 0 <= job.retry_delay <= 86400 and
                1 <= job.factor <= 1024 and 1 <= job.priority <= 100, "Invalid job limits")
        if named:
            c.jobs.append(job)


class Pacer:
    """Reserve send times under a single lock, then wait outside it."""
    def __init__(self):
        self.lock = threading.Lock()
        self.next = {}

    def wait(self, c, peer, amount, stop):
        rates = (("global", c.global_rate), (("job",c.job),c.bandwidth_limit), (("peer",peer),c.peer_rate))
        with self.lock:
            now = time.monotonic()
            if len(self.next)>1024:
                self.next = {k:v for k,v in self.next.items() if v>now}
            start = max([now]+[self.next.get(k,0) for k,rate in rates if rate])
            for key,rate in rates:
                if rate:
                    self.next[key] = start+amount/rate
        return not stop.wait(max(0,start-now))
