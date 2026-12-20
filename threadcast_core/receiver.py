"""Receive, verify and atomically publish files from admitted peers."""

import hashlib
import re
import os
import tempfile
import threading
from contextlib import closing
from pathlib import Path

from .common import ERRORS, LOG, require
from .security import authorize
from .staging import STAGE, Staging, prefix_hash
from .protocol import nonce, receive, send, read_block
from .storage import directory, safe_parts, signature, storage_writer, stored_digest, stored_size

class Receiver:
    def __init__(self, c, identity, stop):
        self.c, self.identity, self.stop = c, identity, stop
        self.locks = [threading.Lock() for _ in range(64)]
        self.done = threading.Event()
        self.stage = Staging(c)
        self.total = 0
        self.counter = threading.Lock()

    def handle(self, sock, host):
        with closing(sock):
            reused = False
            while not self.stop.is_set():
                if not self.handle_one(sock,host,reused):
                    break
                reused = True

    def handle_one(self,sock,host,reused):
        measuring = success = False
        try:
            sock.settimeout(1 if reused else self.c.connection_timeout)
            caps = ["resume","jobs","benchmark"]
            if self.c.reuse:
                caps.append("reuse")
            if self.c.compression:
                caps.append("zlib")
            send(sock,id=self.identity,version=3,caps=caps)
            LOG.info("Connected authenticated sender %s", host)
            req = receive(sock)
            sock.settimeout(self.c.connection_timeout)
            if req.get("op")=="benchmark":
                require(req=={"op":"benchmark","size":262144,"version":3},"Invalid benchmark")
                send(sock,status="ready")
                from .protocol import exact
                exact(sock,262144)
                send(sock,status="ok")
                return False
            fields = {"op","sha","path","version","job","reuse","overwrite"}
            if req.get("op")=="put":
                fields.update(("resume","encoding","size","mtime"))
            require(req.keys() <= fields and all(type(req.get(k,False)) is bool for k in ("resume","reuse")),
                    "Invalid request schema")
            require(req.get("encoding","raw")=="raw" or (req["encoding"]=="zlib" and self.c.compression),
                    "Unsupported content encoding")
            parts = safe_parts(req["path"])
            require(parts[0].casefold() != STAGE, "Reserved path")
            path = self.c.destination.joinpath(*parts)
            require(req.get("version", 2) in (2, 3), "Unsupported request version")
            require(isinstance(req.get("job","default"), str) and
                    re.fullmatch(r"[A-Za-z0-9_-]{1,64}", req.get("job","default")), "Invalid job")
            job = req.get("job","default")
            policy = self.c.receivers.get(job)
            owners = [key for key,(prefix,_) in self.c.receivers.items()
                      if req["path"].casefold()==prefix.casefold() or
                      req["path"].casefold().startswith(prefix.casefold()+"/")]
            require((job=="default" and not owners) or (owners==[job] and policy), "Job namespace denied")
            if policy:
                require("*" in policy[1] or not authorize(sock,self.c).isdisjoint(policy[1]), "Job sender denied")
            require(type(req.get("overwrite",True)) is bool, "Invalid overwrite policy")
            self.c.metrics.begin(",".join(sorted(authorize(sock,self.c))),req["path"],req.get("size",0))
            measuring = True
            with self.locks[hash(str(path).casefold()) % len(self.locks)]:
                completed = self.store(sock, req, path)
            if completed is not False:
                success = True
                self.done.set()
            return self.c.reuse and req.get("reuse") is True
        except ERRORS as exc:
            if reused and not measuring and isinstance(exc,(TimeoutError,ConnectionError)):
                return False
            LOG.warning("Failed transfer from %s: %s", host, exc)
            try:
                send(sock, status="failed",code="transfer_rejected")
            except OSError:
                pass
        finally:
            if measuring:
                self.c.metrics.end(success)
            LOG.debug("Disconnected %s", host)

    def store(self, sock, req, path):
        c = self.c
        sha = nonce(req, "sha")
        op = req["op"]
        require(op in ("put", "delete"), "Unknown operation")
        if op == "delete":
            require(c.sync_deletions, "Remote deletions disabled")
            try:
                directory(path.parent, False)
                signature(path)
                require(stored_digest(c, path, req["path"]) == sha, "Refusing to delete changed file")
                path.unlink()
            except FileNotFoundError:
                pass
            send(sock, status="ok")
            return
        size, stamp = req["size"], req["mtime"]
        require(type(size) is int and 0 <= size < 2**63 and type(stamp) is int and abs(stamp) < 2**63,
                "Invalid file metadata")
        require(not c.maximum_file_size or size <= c.maximum_file_size, "File exceeds maximum_file_size")
        directory(path.parent, True)
        try:
            existing = signature(path)
        except FileNotFoundError:
            existing = None
        if existing:
            if existing[2] == stored_size(c, size) and stored_digest(c, path, req["path"]) == sha:
                send(sock, status="same")
                return
            if not (c.overwrite and req.get("overwrite",True)):
                send(sock, status="conflict")
                return False
        resume = req.get("resume") is True and c.resume and not c.encrypt_at_rest
        partial = None
        if resume:
            require(req.get("version") == 3, "Resume requires v3")
            identity = hashlib.sha256(sock.getpeercert(binary_form=True)).hexdigest()
            partial = self.stage.partial(identity, req)
        with self.stage.reserve(partial, stored_size(c, size)):
            self.receive_file(sock, req, path, partial)

    def receive_file(self, sock, req, path, partial):
        c = self.c
        sha, size, stamp = req["sha"], req["size"], req["mtime"]
        temp = partial
        keep = False
        try:
            if partial:
                fd = os.open(partial, os.O_RDWR | os.O_CREAT | getattr(os,"O_NOFOLLOW",0)
                             | getattr(os,"O_BINARY",0), 0o600)
                output = os.fdopen(fd, "r+b")
            else:
                output = tempfile.NamedTemporaryFile(dir=path.parent, suffix=".part", delete=False)
                temp = Path(output.name)
            with output as out:
                offset = out.seek(0, os.SEEK_END)
                h = hashlib.sha256()
                if partial:
                    if offset > size:
                        out.truncate(0)
                        offset = 0
                    h = prefix_hash(out, offset, c.chunk_size)
                    send(sock, status="prefix", offset=offset, sha=h.hexdigest())
                    choice = receive(sock)
                    require(choice.keys() == {"offset"} and type(choice["offset"]) is int
                            and choice["offset"] in (0,offset), "Invalid resume offset")
                    if not choice["offset"]:
                        offset = 0
                        out.seek(0)
                        out.truncate()
                        h = hashlib.sha256()
                    elif offset:
                        LOG.info("Resuming %s at %d", path, offset)
                with storage_writer(c, out, req["path"], size) as write:
                    send(sock, status="ready")
                    remaining = size-offset
                    while remaining:
                        require(not self.stop.is_set(), "Stopping")
                        block = (read_block(sock,remaining) if req.get("encoding")=="zlib"
                                 else sock.recv(min(remaining,c.chunk_size)))
                        if not block:
                            raise ConnectionError("Incomplete file")
                        write(block)
                        h.update(block)
                        c.metrics.advance(len(block))
                        remaining -= len(block)
                    require(h.hexdigest() == sha, "Checksum verification failed")
            require(receive(sock).get("status") == "commit", "Source did not confirm stability")
            if c.verify_checksum:
                require(stored_digest(c, temp, req["path"]) == sha, "On-disk checksum verification failed")
            directory(path.parent, False)
            require(signature(temp)[2] == stored_size(c, size), "Staging file changed")
            os.utime(temp, ns=(stamp, stamp))
            if c.overwrite and req.get("overwrite",True):
                os.replace(temp, path)
            else:
                os.link(temp, path)
            with self.counter:
                self.total += size
                LOG.info("Received %s (%d bytes); total bytes received %d", path, size, self.total)
            send(sock, status="ok")
        except (ConnectionError, TimeoutError):
            keep = partial is not None
            raise
        finally:
            if temp and not keep:
                temp.unlink(missing_ok=True)
