"""Operational snapshots and bounded live controls."""
import logging
import json
import shutil
import time

from .common import VERSION, require


class JsonLog(logging.Formatter):
    def format(self, record):
        return json.dumps(dict(time=self.formatTime(record),level=record.levelname,
                               event=record.getMessage()),ensure_ascii=True)


class Metrics:
    def __init__(self):
        import threading
        self.lock = threading.Lock()
        self.active = {}
        self.peers = {}
        self.completed = self.failed = self.bytes = 0
        self.start = self.sample = time.monotonic()
        self.last_bytes = 0

    def begin(self, peer, path, size):
        import threading
        with self.lock:
            self.peers[peer] = time.time()
            if len(self.peers)>1024:
                del self.peers[min(self.peers,key=self.peers.get)]
            self.active[threading.get_ident()] = dict(peer=peer,path=path,size=size,bytes=0)

    def advance(self, count):
        import threading
        with self.lock:
            self.bytes += count
            item = self.active.get(threading.get_ident())
            if item:
                item["bytes"] += count

    def end(self, success):
        import threading
        with self.lock:
            self.active.pop(threading.get_ident(),None)
            self.completed += int(success)
            self.failed += int(not success)

    def snapshot(self):
        with self.lock:
            now = time.monotonic()
            interval = max(.001,now-self.sample)
            speed = (self.bytes-self.last_bytes)/interval
            self.sample,self.last_bytes = now,self.bytes
            return dict(version=VERSION,uptime_seconds=now-self.start,active_transfers=list(map(dict,self.active.values())),
                        authenticated_peers=dict(self.peers),completed=self.completed,failed=self.failed,
                        bytes=self.bytes,current_bytes_per_second=speed,average_bytes_per_second=self.bytes/max(.001,now-self.start))


def snapshot(command, c, discovery, senders, receiver):
    peers = discovery.snapshot()
    if command=="peers":
        return {"candidates":peers,"authenticated":c.metrics.snapshot()["authenticated_peers"]}
    if command in ("queue","history","failed"):
        if c.journal:
            statuses = {"queue":("pending","sending","failed"),"history":("done",),"failed":("failed",)}
            return c.journal.rows(statuses[command])
        return {"journal":"disabled","jobs":[{"name":s.c.job,"observed":len(s.previous)} for s in senders]}
    if command=="retry_failed":
        require(c.mode=="server" and c.journal,"Retry requires a live journaled sender")
        c.retry_event.set()
        return {"requested":True}
    if command=="cleanup_staging":
        require(c.mode=="client","Cleanup requires receiver mode")
        return {"removed":receiver.stage.cleanup()}
    require(command in ("status","health"),"Unknown local control")
    result = c.metrics.snapshot()
    root = c.destination if c.mode=="client" else next((s.c.source for s in senders),c.source)
    result.update(mode=c.mode,discovered_peers=len(peers),jobs=[s.c.job for s in senders],
                  observed_files=sum(len(s.previous) for s in senders),queue_limit_per_job=c.max_files,
                  storage_free=shutil.disk_usage(root if root.exists() else root.parent).free,
                  workers_busy=len(result["active_transfers"]),workers_limit=c.max_threads,
                  certificate_expiry=c.cert_expiry)
    return result
