"""Own network listeners, bounded workers and shutdown."""

import os
import secrets
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import control
from .operations import snapshot
from .common import ERRORS, LOG, require
from .discovery import Discovery
from .journal import Journal
from .staging import exclusive
from contextlib import ExitStack
from .receiver import Receiver
from .security import authorize, credentials, reload_loop
from .sender import Sender
from .storage import directory, setup_storage

def run_jobs(senders,pool):
    """One file per turn, weighted but never exclusive priority."""
    pending = [(s,s.steps(pool)) for s in senders]
    results = {}
    while pending:
        again = []
        for sender,steps in pending:
            try:
                for _ in range(min(sender.c.priority,10)):
                    next(steps)
                again.append((sender,steps))
            except StopIteration as end:
                results[sender.c.job] = bool(end.value)
            except ERRORS as exc:
                LOG.error("Job %s failed: %s",sender.c.job,exc)
                results[sender.c.job] = False
        pending = again
    return results


def serve(c, args, stop):
    with ExitStack() as stack:
        return run(c,args,stop,stack)


def run(c,args,stop,stack):
    c.tls,c.cert_expiry,c.secret,c.previous_secret = credentials(c,c.auto_discover or args.discover)
    root = (c.destination if c.mode == "client" else c.source).resolve()
    jobs = [j for j in (c.jobs or [c]) if j.enabled and (not getattr(args,"job",None) or j.job==args.job)]
    require(not getattr(args,"job",None) or jobs,"Unknown or disabled job")
    roots = [j.source.resolve() for j in jobs] if c.mode=="server" else [root]
    for protected in (c.private_key, c.ca_certificate, c.certificate, c.discovery_secret_file,
                      c.ca_certificate.with_suffix(".key"), c.previous_secret_path or c.discovery_secret_file,
                      c.crl_file or c.ca_certificate, args.config):
        require(not any(protected.resolve().is_relative_to(r) for r in roots), "Credentials and configuration must be outside data directories")
    if c.journal_enabled:
        require(not any(c.journal_path.resolve().is_relative_to(r) for r in roots), "Journal must be outside data directories")
        if c.mode == "server" and not (args.discover or args.dry_run):
            c.journal = Journal(c.journal_path,c.retention)
            stack.callback(c.journal.close)
    if c.mode == "client" and c.encrypt_at_rest:
        setup_storage(c)
    identity = secrets.token_hex(32)
    discovery = Discovery(c, identity, stop)
    receiver = Receiver(c, identity, stop)
    senders = []
    for job in sorted(jobs,key=lambda j:-j.priority):
        job.tls,job.journal = c.tls,c.journal
        sender = Sender(job,identity,discovery,stop,args.dry_run)
        sender.cache_enabled = job.reuse
        stack.callback(sender.close)
        senders.append(sender)
    connections = set()
    per_peer = {}
    peer_lock = threading.Lock()
    listen = udp = thread = None
    pool = ThreadPoolExecutor(max_workers=c.max_threads)
    slots = threading.BoundedSemaphore(c.max_threads)
    handshake_count = min(4, c.max_threads)
    handshake_pool = ThreadPoolExecutor(max_workers=handshake_count)
    handshake_slots = threading.BoundedSemaphore(handshake_count)

    def admit(raw, host):
        secure = None
        try:
            raw.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
            raw.settimeout(c.handshake_timeout)
            secure = c.tls.wrap_socket(raw, server_side=True)
            owned = secure
            names = tuple(sorted(authorize(secure, c)))
            with peer_lock:
                require(per_peer.get(names,0) < c.max_peer,"Peer connection limit")
                connections.add(owned)
                per_peer[names] = per_peer.get(names,0)+1
            def release(_=None):
                with peer_lock:
                    connections.discard(owned)
                    per_peer[names] -= 1
                    if not per_peer[names]:
                        del per_peer[names]
            if not stop.is_set() and slots.acquire(False):
                task = pool.submit(receiver.handle, secure, host)
                secure = None  # Transfer worker owns the authenticated socket.
                task.add_done_callback(release)
                task.add_done_callback(lambda _: slots.release())
            else:
                release()
        except ERRORS as exc:
            LOG.warning("Rejected TLS connection from %s: %s", host, exc)
        finally:
            if secure is not None:
                secure.close()
            raw.close()
            handshake_slots.release()
    if c.reload:
        refresher = threading.Thread(target=reload_loop,args=(c,senders,stop),name="credentials")
        refresher.start()
        stack.callback(refresher.join)
        stack.callback(stop.set)
    if c.ipc and not (args.once or args.dry_run or args.discover or args.benchmark):
        mailbox = c.control_root or control.location(args.config,c.mode)
        require(not any(mailbox.resolve().is_relative_to(r) for r in roots),"Control directory inside data tree")
        control.protect(mailbox)
        stack.enter_context(exclusive(mailbox/"owner.lock"))
        controller = threading.Thread(target=control.serve,args=(mailbox,stop,
            lambda cmd:snapshot(cmd,c,discovery,senders,receiver)),name="local-control")
        controller.start()
        stack.callback(controller.join)
        stack.callback(stop.set)
    try:
        accepting = c.mode == "client" and not (args.discover or args.dry_run)
        if accepting:
            directory(c.destination, True)
            stack.enter_context(exclusive(receiver.stage.root / "owner.lock"))
            receiver.stage.cleanup()
            listen = socket.socket()
            if os.name == "nt":
                listen.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            else:
                listen.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listen.bind((c.bind_address, c.transfer_port))
            listen.listen(c.backlog)
            listen.settimeout(.25)
        if c.auto_discover or args.discover:
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            udp.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            udp.bind(("", c.discovery_port))
            udp.settimeout(min(.25, c.discovery_interval))
            for interface in c.interfaces:
                output = stack.enter_context(socket.socket(socket.AF_INET,socket.SOCK_DGRAM))
                output.setsockopt(socket.SOL_SOCKET,socket.SO_BROADCAST,1)
                output.bind((interface,0))
                discovery.outputs.append(output)
            discovery.available = c.mode == "server" or accepting
            thread = threading.Thread(target=discovery.run, args=(udp,), name="discovery")
            thread.start()
        if args.benchmark:
            from .protocol import capabilities,receive,send
            target = args.benchmark
            if udp:
                stop.wait(c.discovery_interval+.5)
            sender = next(iter(senders),None)
            require(sender,"No enabled job")
            peers,_ = sender.recipients()
            match = [(key,ep) for key,ep in peers.items() if target in (ep[0],ep[2])]
            require(len(match)==1,"Benchmark requires one configured available recipient")
            key,ep = match[0]
            with sender.connection(key,ep) as (sock,_):
                require(ep[2].lower() in authorize(sock,c),"Benchmark certificate mismatch")
                if ep[0] in sender.c.targets:
                    require(ep[0] in authorize(sock,c),"Benchmark IP mismatch")
                hello = receive(sock)
                require((key.startswith("ip:") or hello["id"]==key) and "benchmark" in capabilities(hello),
                        "Peer does not support benchmark")
                send(sock,op="benchmark",version=3,size=262144)
                require(receive(sock).get("status")=="ready","Benchmark rejected")
                start = time.monotonic()
                sock.sendall(bytes(262144))
                require(receive(sock).get("status")=="ok","Benchmark failed")
                print("Benchmark bytes/second:",round(262144/(time.monotonic()-start)))
            return 0
        if args.discover:
            stop.wait(c.discovery_interval + .5)
            for key, (name, host, port, role, _) in sorted(discovery.snapshot().items()):
                print(f"{role}\t{name}\t{host}:{port}\t{key}")
            return 0
        if c.mode == "client":
            if args.dry_run:
                LOG.info("Would receive into %s on TCP %d", c.destination, c.transfer_port)
                return 0
            prune_at = time.monotonic()+300
            while not stop.is_set() and not (args.once and receiver.done.is_set()):
                try:
                    if time.monotonic() >= prune_at:
                        receiver.stage.cleanup()
                        prune_at = time.monotonic()+300
                    sock, (host, _) = listen.accept()
                except socket.timeout:
                    continue
                if handshake_slots.acquire(False):
                    handshake_pool.submit(admit, sock, host)
                else:
                    sock.close()
            return 0
        if not (args.once or args.dry_run or c.auto_transfer):
            stop.wait()
            return 0
        for sender in senders:
            if not args.dry_run:
                directory(sender.c.source, True)
            sender.previous = sender.inventory()
        if args.once or args.dry_run:
            stop.wait(max(c.scan_interval, c.discovery_interval + .5 if udp else 0))
            results = run_jobs(senders,pool).values()
            return 0 if all(results) else 1
        last_day = {}
        due = time.monotonic()+c.scan_interval
        while not stop.is_set():
            if not c.retry_event.wait(min(.25,max(0,due-time.monotonic()))) and time.monotonic()<due:
                continue
            forced = c.retry_event.is_set()
            c.retry_event.clear()
            due = time.monotonic()+c.scan_interval
            now = time.localtime()
            scheduled = [s for s in senders if forced or s.c.schedule=="immediate" or
                         (time.strftime("%H:%M",now)>=s.c.schedule and last_day.get(s.c.job)!=now.tm_yday)]
            for job,complete in run_jobs(scheduled,pool).items():
                if complete:
                    last_day[job] = now.tm_yday
        return 0
    finally:
        stop.set()
        if listen:
            listen.close()
        if thread:
            thread.join()
        if udp:
            udp.close()
        handshake_pool.shutdown(wait=True)
        with peer_lock:
            for conn in connections:
                try:
                    conn.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        pool.shutdown(wait=True)
