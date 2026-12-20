"""Optional transactional delivery ledger. Never treats historical ACKs as deletion authority."""
import os
import sqlite3
import threading
import time
from contextlib import contextmanager


class Journal:
    def __init__(self, path, days):
        self.lock = threading.Lock()
        fd = os.open(path,os.O_CREAT|os.O_RDWR|getattr(os,"O_NOFOLLOW",0),0o600)
        os.close(fd)
        self.db = sqlite3.connect(path, timeout=3, check_same_thread=False)
        try:
            with self.transaction() as db:
                db.execute("PRAGMA journal_mode=WAL")
                db.execute("""CREATE TABLE IF NOT EXISTS deliveries (
                    job TEXT, path TEXT, sha TEXT, target TEXT, size INTEGER, peer TEXT,
                    status TEXT, attempts INTEGER DEFAULT 0, reason TEXT DEFAULT '',
                    offset INTEGER DEFAULT 0, completed REAL, eligible INTEGER DEFAULT 0,
                    updated REAL, PRIMARY KEY(job,path,sha,target))""")
                db.execute("CREATE TABLE IF NOT EXISTS receipts(job TEXT,path TEXT,sha TEXT,target TEXT,updated REAL,PRIMARY KEY(job,path,sha,target))")
                db.execute("DELETE FROM receipts WHERE updated<?",(time.time()-days*86400,))
                db.execute("CREATE INDEX IF NOT EXISTS delivery_status ON deliveries(status,updated)")
                db.execute("UPDATE deliveries SET status='pending' WHERE status='sending'")
                db.execute("DELETE FROM deliveries WHERE status='done' AND updated<?", (time.time()-days*86400,))
        except Exception:
            self.db.close()
            raise
        self.days = days
        self.next_prune = time.monotonic() + 3600

    @contextmanager
    def transaction(self):
        with self.lock, self.db:
            yield self.db

    def record(self, job, req, target, status, peer=None, reason="", offset=0):
        now = time.time()
        with self.transaction() as db:
            db.execute("""INSERT INTO deliveries(job,path,sha,target,size,status,peer,reason,offset,updated,attempts,completed)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(job,path,sha,target) DO UPDATE SET
                status=excluded.status, peer=coalesce(excluded.peer,peer), reason=excluded.reason,
                offset=excluded.offset, updated=excluded.updated, attempts=attempts+excluded.attempts,
                completed=excluded.completed, eligible=0""",
                       (job,req["path"],req["sha"],target,req.get("size",0),status,peer,reason[:256],
                        offset,now,int(status=="sending"),now if status=="done" else None))
            if status=="done":
                db.execute("INSERT OR REPLACE INTO receipts VALUES(?,?,?,?,?)",(job,req["path"],req["sha"],target,now))
            if time.monotonic() >= self.next_prune:
                db.execute("DELETE FROM receipts WHERE updated<?",(now-self.days*86400,))
                db.execute("DELETE FROM deliveries WHERE status='done' AND updated<?", (now-self.days*86400,))
                self.next_prune = time.monotonic()+3600

    def plan(self,job,req,targets):
        with self.transaction() as db:
            db.executemany("""INSERT OR IGNORE INTO deliveries(job,path,sha,target,size,status,updated)
                VALUES(?,?,?,?,?,'pending',?)""",[(job,req["path"],req["sha"],t,req["size"],time.time()) for t in targets])

    def receipts(self,job,path,sha):
        with self.transaction() as db:
            return {r[0] for r in db.execute("SELECT target FROM receipts WHERE job=? AND path=? AND sha=?",(job,path,sha))}

    def assignments(self, job, path, sha):
        with self.transaction() as db:
            return [row[0] for row in db.execute(
                "SELECT target FROM deliveries WHERE job=? AND path=? AND sha=? ORDER BY updated",
                (job,path,sha))]

    def eligible(self, job, path, sha):
        with self.transaction() as db:
            db.execute("UPDATE deliveries SET eligible=1 WHERE job=? AND path=? AND sha=? AND status='done'",
                       (job,path,sha))

    def rows(self, statuses=()):
        query = "SELECT job,path,target,peer,status,attempts,reason,offset,size,completed,eligible FROM deliveries"
        if statuses:
            query += " WHERE status IN (" + ",".join("?" for _ in statuses) + ")"
        with self.transaction() as db:
            cursor = db.execute(query+" ORDER BY updated DESC LIMIT 1000", statuses)
            names = [col[0] for col in cursor.description]
            return [dict(zip(names,row)) for row in cursor]

    def close(self):
        with self.lock:
            self.db.close()
