"""Scan sources and distribute stable files to eligible recipients."""

import hashlib
import fnmatch
import os
import random
import socket
import stat
import threading
import time
from pathlib import Path
from contextlib import contextmanager

from .common import ERRORS, LOG, address, require
from .staging import prefix_hash
from .protocol import capabilities, nonce, receive, send, send_block
from .security import authorize
from .storage import checked, digest, directory, safe_parts, signature

class Sender:
    def __init__(self, c, identity, discovery, stop, dry):
        self.c, self.identity, self.discovery = c, identity, discovery
        self.stop, self.dry = stop, dry
        self.previous = {}
        self.history = {}
        self.removals = {}
        self.round = 0
        self.total = 0
        self.lock = threading.Lock()
        self.cache_enabled = False
        self.cache = {}

    def close(self):
        with self.lock:
            for _,sock in self.cache.values():
                sock.close()
            self.cache.clear()

    @contextmanager
    def connection(self,key,endpoint):
        c = self.c
        with self.lock:
            cached = self.cache.pop((key,endpoint),None)
        sock = None
        reusable = []
        try:
            if cached:
                when,sock = cached
                if time.monotonic()-when > .4:
                    sock.close()
                    sock = None
            if sock is None:
                with socket.create_connection(endpoint[:2],c.connection_timeout) as raw:
                    raw.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
                    raw.settimeout(c.handshake_timeout)
                    sock = c.tls.wrap_socket(raw)
            yield sock,reusable
            if reusable:
                with self.lock:
                    if len(self.cache)<c.max_threads:
                        self.cache[key,endpoint] = (time.monotonic(),sock)
                        sock = None
        finally:
            if sock is not None:
                sock.close()

    def recipients(self):
        c = self.c
        peers = {key: (host, port, name) for key, (name, host, port, role, _) in
                 self.discovery.snapshot().items() if role == "client" and
                 ("*" in c.targets or name in c.targets or host in c.targets)}
        missing = c.targets - {"*"} - {v for host, _, name in peers.values() for v in (host, name)}
        for target in missing.copy():
            if address(target):
                peers["ip:" + target] = (target, c.transfer_port, target)
                missing.remove(target)
        return peers, missing

    def inventory(self):
        c = self.c
        directory(c.source, False)
        files = {}
        def walk(root):
            with os.scandir(root) as entries:
                for entry in entries:
                    path = Path(entry.path)
                    if entry.is_dir(follow_symlinks=False):
                        if c.recursive and self.eligible(path,True):
                            yield from walk(path)
                    else:
                        yield path
        seen = set()
        for path in walk(c.source):
            name = path.name
            if name.lower().endswith(".part") or not self.eligible(path, False):
                continue
            rel = path.relative_to(c.source).as_posix() if c.preserve_structure else name
            relative = path.relative_to(c.source).as_posix()
            if not any(fnmatch.fnmatchcase(relative,p) for p in c.includes) or any(
                    fnmatch.fnmatchcase(relative,p) for p in c.excludes):
                continue
            if c.prefix:
                rel = c.prefix + "/" + rel
            safe_parts(rel)
            require(len(files) < c.max_files, "Scan capacity exceeded; partition job or increase max_queued_files")
            require(rel.casefold() not in seen, f"Conflicting source paths for {rel}")
            seen.add(rel.casefold())
            files[rel] = (path, signature(path))
        return files

    @staticmethod
    def eligible(path, folder):
        try:
            mode = checked(path).st_mode
            return stat.S_ISDIR(mode) if folder else stat.S_ISREG(mode)
        except ValueError:
            LOG.warning("Skipping unsafe link: %s", path)
            return False

    def request(self, key, endpoint, req, source, sig):
        c = self.c
        host, port, name = endpoint
        for attempt in range(c.max_retries + 1):
            if self.stop.is_set():
                break
            journal = c.journal if req.get("op") == "put" else None
            measuring = False
            success = False
            authenticated = None
            offset = 0
            if journal:
                journal.record(c.job,req,name,"sending")
            try:
                with self.connection(key,endpoint) as (sock,reusable):
                    names = authorize(sock, c)
                    require(name.lower() in names, "Recipient certificate identity mismatch")
                    if host in c.targets:
                        require(host in names, "IP target missing from certificate SAN")
                    sock.settimeout(c.connection_timeout)
                    authenticated = name.lower()
                    hello = receive(sock)
                    caps = capabilities(hello)
                    peer = nonce(hello, "id")
                    require(key.startswith("ip:") or peer == key, "Unexpected recipient instance")
                    LOG.info("Connected to %s (%s)", name, host)
                    offer = dict(req)
                    require(c.job=="default" or "jobs" in caps, "Receiver cannot enforce job namespace")
                    if c.strategy == "archive":
                        require("jobs" in caps, "Receiver cannot enforce archive policy")
                    if "jobs" in caps:
                        offer.update(job=c.job, version=3)
                        if c.job != "default" or c.strategy=="archive":
                            offer["overwrite"] = c.overwrite and c.strategy!="archive"
                    if req["op"] == "put" and c.resume and "resume" in caps:
                        offer["resume"] = True
                    c.metrics.begin(authenticated,req["path"],req.get("size",0))
                    measuring = True
                    reuse = self.cache_enabled and "reuse" in caps
                    if reuse:
                        offer["reuse"] = True
                    compress = (req["op"]=="put" and c.compression and "zlib" in caps
                                and req["size"] >= c.compress_min and source.suffix.lower() not in
                                (".zip",".gz",".xz",".png",".jpg",".jpeg",".mp4",".pyz",".pdf",".webp"))
                    if compress:
                        offer["encoding"] = "zlib"
                    send(sock, **offer)
                    response = receive(sock)
                    status = response["status"]
                    if status == "prefix":
                        require(offer.get("resume") and type(response.get("offset")) is int and
                                0 <= response["offset"] <= sig[2], "Invalid prefix offer")
                        with source.open("rb") as f:
                            if prefix_hash(f,response["offset"],c.chunk_size).hexdigest() == nonce(response,"sha"):
                                offset = response["offset"]
                        send(sock, offset=offset)
                        status = receive(sock)["status"]
                    if req["op"] == "put":
                        require(status in ("ready", "same", "conflict"), "Invalid offer response")
                    if status == "ready" and req["op"] == "put":
                        self.stream(sock, source, sig, name, offset, compress)
                        status = receive(sock)["status"]
                        require(status == "ok", "Commit not acknowledged")
                    if status == "conflict":
                        LOG.warning("Not overwriting %s on %s", req["path"], name)
                        if journal:
                            journal.record(c.job,req,name,"failed",authenticated,"conflict",offset)
                        return None
                    require(status in (("ok", "same") if req["op"] == "put" else ("ok",)),
                            "Transfer rejected")
                    LOG.info("%s %s on %s: %s", req["op"], req["path"], name, status)
                    if journal:
                        journal.record(c.job,req,name,"done",authenticated,offset=offset)
                    if reuse:
                        reusable.append(True)
                    success = True
                    return hashlib.sha256(sock.getpeercert(binary_form=True)).hexdigest()
            except ERRORS as exc:
                if journal:
                    journal.record(c.job,req,name,"failed",authenticated,str(exc),offset)
                LOG.warning("Failed %s to %s: %s", req["path"], name, exc)
                if attempt < c.max_retries:
                    LOG.info("Retry %d for %s", attempt + 1, name)
                    delay = min(c.retry_cap,c.retry_delay * 2**attempt)
                    self.stop.wait(random.uniform(delay/2,delay))
            finally:
                if measuring:
                    c.metrics.end(success)
        return None

    def stream(self, sock, source, sig, name, offset=0, compress=False):
        c = self.c
        directory(source.parent, False)
        require(signature(source) == sig, "Source changed")
        start = last = time.monotonic()
        sent = 0
        with source.open("rb") as stream:
            stream.seek(offset)
            while sent < sig[2]-offset:
                require(not self.stop.is_set(), "Stopping")
                chunk = min(c.chunk_size, sig[2]-offset-sent)
                if compress:
                    chunk = min(chunk,65536)
                for rate in (c.global_rate,c.peer_rate,c.bandwidth_limit):
                    if rate:
                        chunk = min(chunk,max(1,rate//4))
                block = stream.read(chunk)
                require(block, "Source truncated")
                require(c.pacer.wait(c,name,len(block),self.stop), "Stopping")
                if compress:
                    send_block(sock,block,c.level)
                else:
                    sock.sendall(block)
                sent += len(block)
                c.metrics.advance(len(block))
                now = time.monotonic()
                if now-last >= 5:
                    LOG.info("%s -> %s: %d/%d bytes, %.0f B/s", source, name, sent, sig[2], sent/(now-start))
                    last = now
        require(signature(source) == sig and not self.stop.is_set(), "Source changed or stopping")
        send(sock, status="commit")
        with self.lock:
            self.total += sent
            LOG.info("Sent %d bytes at %.0f B/s; total bytes sent %d", sent,
                     sent/max(time.monotonic()-start, .000001), self.total)

    def dispatch(self, pool, targets, req, source=None, sig=None):
        result = {}
        items = iter(targets.items())
        while not self.stop.is_set():
            batch = []
            for _ in range(self.c.max_threads):
                item = next(items, None)
                if item is None:
                    break
                key, endpoint = item
                batch.append((key, pool.submit(self.request, key[0], endpoint, req, source, sig)))
            if not batch:
                break
            for key, future in batch:
                if identity := future.result():
                    result[key] = identity
        return result

    def cycle(self, pool):
        steps = self.steps(pool)
        while True:
            try:
                next(steps)
            except StopIteration as result:
                return result.value

    def steps(self, pool):
        c = self.c
        files = self.inventory()
        previous, self.previous = self.previous, files
        candidates, missing = self.recipients()
        # Never reuse an acknowledgement for an instance advertised under another name or IP address.
        peers = {(key, endpoint[0], endpoint[2]): endpoint for key, endpoint in candidates.items()}
        ok = True
        for rel in self.history.keys() - files.keys():
            state = self.history.pop(rel)
            if c.sync_deletions:
                self.removals[rel] = state["copies"]
        for rel, copies in list(self.removals.items()):
            if rel in files:
                del self.removals[rel]
                continue
            for key, sha in list(copies.items()):
                if key in peers and not self.dry:
                    if self.dispatch(pool, {key: peers[key]}, dict(op="delete", path=rel, sha=sha)):
                        del copies[key]
            if not copies:
                del self.removals[rel]
            else:
                ok = False
        for rel, (path, sig) in files.items():
            yield
            if self.stop.is_set():
                return False
            if previous.get(rel) != (path, sig):
                ok = False
                continue
            state = self.history.setdefault(rel, dict(sig=None, copies={}, intended=set()))
            if state["sig"] != sig:
                sha = digest(path, c.chunk_size)
                if signature(path) != sig:
                    ok = False
                    continue
                state.update(sig=sig, sha=sha, intended=set())
            sha = state["sha"]
            previous_targets = c.journal.assignments(c.job,rel,sha) if c.journal else []
            broadcast = c.strategy in ("broadcast","archive")
            if broadcast and c.require_all:
                state["intended"].update(peers)
                missing_history = set(previous_targets)-{ep[2] for ep in peers.values()}
            else:
                state["intended"] = set(peers)
                missing_history = set()
            if len(state["intended"]) > 4096:
                raise ValueError("Too many historical recipients; review job before cleanup")
            needed = {k: v for k, v in peers.items() if state["copies"].get(k) != sha}
            if self.dry:
                LOG.info("Would distribute %s to %s", rel, list(needed.values()))
                continue
            req = dict(op="put", path=rel, sha=sha, size=sig[2], mtime=sig[3])
            if broadcast:
                if c.journal and (needed or missing):
                    c.journal.plan(c.job,req,{ep[2] for ep in needed.values()} | missing)
                batches = [needed]
                goal = len(state["intended"])
            else:
                goal = c.factor if c.strategy=="replicate" else 1
                def rank(key):
                    ep = peers[key]
                    indices = [c.order.index(v) for v in (ep[0],ep[2]) if v in c.order]
                    return (min(indices,default=len(c.order)),ep[2],ep[0])
                ordered = sorted(needed,key=rank)
                if c.strategy=="round_robin" and ordered:
                    if "turn" not in state:
                        state["turn"] = self.round
                        self.round += 1
                    pivot = state["turn"] % len(ordered)
                    ordered = ordered[pivot:]+ordered[:pivot]
                if previous_targets:
                    ordered.sort(key=lambda k: peers[k][2] not in previous_targets)
                    if c.strategy=="round_robin":
                        ordered = [k for k in ordered if peers[k][2] in previous_targets]
                if c.journal:
                    receipts = c.journal.receipts(c.job,rel,sha)
                    # Revalidate prior successful assignments before choosing replacements.
                    if receipts - {ep[2] for ep in peers.values()}:
                        ordered = [k for k in ordered if peers[k][2] in receipts]
                    ordered.sort(key=lambda k: peers[k][2] not in receipts)
                batches = [{key:peers[key]} for key in ordered]
            confirmed = state.setdefault("authenticated",{})
            for batch in batches:
                if not broadcast and len({ident for k,ident in confirmed.items() if state["copies"].get(k)==sha}) >= goal:
                    break
                for key,ident in self.dispatch(pool,batch,req,path,sig).items():
                    state["copies"][key] = sha
                    confirmed[key] = ident
            if broadcast:
                complete = bool(peers) and not missing_history and (not missing or not c.require_all) and all(
                    state["copies"].get(k)==sha for k in state["intended"])
            else:
                complete = len({ident for k,ident in confirmed.items() if state["copies"].get(k)==sha}) >= goal
            if not complete:
                ok = False
            elif c.delete_after_transfer and digest(path, c.chunk_size) == sha and signature(path) == sig:
                if c.journal:
                    c.journal.eligible(c.job,rel,sha)
                path.unlink()
                del self.history[rel]  # Local cleanup is not a remote deletion.
                LOG.info("Deleted acknowledged source %s", path)
        return ok
