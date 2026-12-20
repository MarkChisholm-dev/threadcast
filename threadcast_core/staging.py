"""Private content-addressed staging, storage reservations, expiry and process ownership."""
import hashlib
import os
import shutil
import stat
import threading
import time
from contextlib import contextmanager

from .common import require
from .protocol import encode
from .storage import checked, directory, signature

STAGE = ".threadcast-stage"


def prefix_hash(stream, size, chunk):
    stream.seek(0)
    h = hashlib.sha256()
    while size:
        block = stream.read(min(chunk, size))
        require(block, "Incomplete staging prefix")
        h.update(block)
        size -= len(block)
    return h


class Staging:
    def __init__(self, c):
        self.c = c
        self.lock = threading.Lock()
        self.reserved = 0
        self.active = set()

    @property
    def root(self):
        return self.c.destination / STAGE

    def partial(self, identity, req):
        directory(self.root, True)
        binding = [identity, req["job"], req["path"], req["size"], req["sha"]]
        return self.root / (hashlib.sha256(encode(binding)).hexdigest()+".part")

    def cleanup(self):
        count = 0
        with self.lock:
            if not self.root.exists():
                return count
            directory(self.root, False)
            for path in self.root.glob("*.part"):
                if path not in self.active and signature(path)[3]/1e9 < time.time()-self.c.expiry_hours*3600:
                    path.unlink()
                    count += 1
        return count

    @contextmanager
    def reserve(self, path, size):
        c = self.c
        with self.lock:
            require(path is None or path not in self.active, "Staging file busy")
            existing = signature(path)[2] if path and path.exists() else 0
            amount = max(0,size-existing)
            free = shutil.disk_usage(c.destination).free
            require(free-self.reserved-amount >= c.minimum_free_space, "Insufficient free storage")
            if c.maximum_storage:
                used = 0
                def fail(exc):
                    raise exc
                for root, dirs, names in os.walk(c.destination, onerror=fail):
                    for name in names:
                        info = os.lstat(os.path.join(root,name))
                        if stat.S_ISREG(info.st_mode):
                            used += info.st_size
                require(used+self.reserved+amount <= c.maximum_storage, "Storage quota exceeded")
            self.reserved += amount
            if path:
                self.active.add(path)
        try:
            yield
        finally:
            with self.lock:
                self.reserved -= amount
                self.active.discard(path)


@contextmanager
def exclusive(path):
    """Advisory process lock; the OS releases ownership even on abrupt termination."""
    directory(path.parent, True)
    if path.exists():
        signature(path)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)
