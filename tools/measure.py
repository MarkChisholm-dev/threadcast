"""Local Linux development benchmark. Uses temporary PKI and disposable files only."""
import os
import platform
import socket
import subprocess
import sys
import time
import tracemalloc
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
from test_security import PKITest
import threadcast as tc


def run():
    PKITest.setUpClass()
    c = PKITest.peer("server01")
    c.tls = tc.tls_context(c, False)
    c.max_retries = 0
    c.source = PKITest.root / "out"
    c.source.mkdir()
    sender = tc.Sender(c, "1"*64, tc.Discovery(c, "1"*64, Event()), Event(), False)
    procs, endpoints = [], []
    try:
        for name in ("studio", "archive"):
            peer = PKITest.peer(name)
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                port = s.getsockname()[1]
            ini = PKITest.root / (name + ".ini")
            ini.write_text(PKITest.ini.read_text().replace("name = ThreadCast", "name = " + name)
                           .replace("./certs/peer.crt", str(peer.certificate)).replace("./certs/peer.key", str(peer.private_key))
                           .replace("transfer_port = 5051", f"transfer_port = {port}").replace("./incoming", name)
                           .replace("auto_discover = true", "auto_discover = false"))
            p = subprocess.Popen([sys.executable, str(ROOT/"threadcast.py"), "--client", "--config", str(ini)],
                                 stderr=subprocess.DEVNULL)
            procs.append(p)
            endpoints.append(("127.0.0.1", port, name))
            start = time.perf_counter()
            while not (PKITest.root/name).exists():
                if p.poll() is not None or time.perf_counter()-start > 10:
                    raise RuntimeError("receiver startup failed")
                time.sleep(.005)
            print("startup_ms", round(1000*(time.perf_counter()-start), 2))
        proc = Path("/proc") / str(p.pid)
        def ticks():
            return sum(map(int, (proc/"stat").read_text().split()[13:15]))
        t = ticks()
        time.sleep(1)
        print("idle_cpu_percent_1s", (ticks()-t)*100/os.sysconf("SC_CLK_TCK"))
        print(next(line for line in (proc/"status").read_text().splitlines() if line.startswith("VmRSS")))
        for size, count, fanout in [(4096, 12, 1), (16<<20, 1, 1), (16<<20, 1, 2)]:
            src = c.source/"data"
            src.write_bytes(os.urandom(size))
            sig = tc.signature(src)
            sha = tc.digest(src, c.chunk_size)
            start = time.perf_counter()
            with ThreadPoolExecutor(max_workers=2) as pool:
                for i in range(count):
                    req = dict(op="put", path=f"bench-{size}-{i}-{fanout}", size=size, sha=sha, mtime=sig[3])
                    futures = [pool.submit(sender.request, "ip:local", ep, req, src, sig) for ep in endpoints[:fanout]]
                    if not all(f.result() for f in futures):
                        raise RuntimeError("Transfer failed")
            print(size, count, fanout, "MiB/s", round(size*count*fanout/(time.perf_counter()-start)/2**20, 2))
        start = time.perf_counter()
        for _ in range(10):
            with socket.create_connection(endpoints[0][:2]) as raw, c.tls.wrap_socket(raw) as sock:
                tc.receive(sock)
        print("handshake_plus_greeting_ms", round((time.perf_counter()-start)*100,2))
        start = time.perf_counter()
        zlib.compress(src.read_bytes(), 3)
        print("zlib_random_16MiB_ms", round((time.perf_counter()-start)*1000,2))
        for i in range(1000):
            (c.source/str(i)).touch()
        tracemalloc.start()
        inventory = sender.inventory()
        print("inventory_entries_peak_KiB", len(inventory), tracemalloc.get_traced_memory()[1]//1024)
        tracemalloc.stop()
        print(platform.platform(), sys.version.split()[0])
        print(next(x for x in Path("/proc/cpuinfo").read_text().splitlines() if x.startswith("model name")))
    finally:
        for p in procs:
            p.terminate()
            p.wait(10)
        PKITest.doClassCleanups()


if __name__ == "__main__":
    run()
