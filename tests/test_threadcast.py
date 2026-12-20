import hashlib
import subprocess
import sys
import time
from pathlib import Path
import socket
import struct
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor

import threadcast as tc
from test_security import PKITest
from tools.build_zipapp import build


class ThreadCastTests(PKITest):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.c = self.peer("server01")
        self.c.tls = tc.tls_context(self.c, False)
        self.listener = tc.tls_context(self.peer("studio"), True)
        self.c.source = root / "out"
        self.c.source.mkdir()
        self.c.destination = root / "in"
        self.c.max_retries = 0
        self.c.chunk_size = 47
        self.stop = threading.Event()
        self.discovery = tc.Discovery(self.c, "1"*64, self.stop)
        self.sender = tc.Sender(self.c, "1"*64, self.discovery, self.stop, False)
        self.pool = ThreadPoolExecutor(max_workers=4)
        self.addCleanup(self.pool.shutdown)
        self.receiver = tc.Receiver(self.c, "2"*64, self.stop)

    def connect(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        endpoint = listener.getsockname()
        def accept():
            with listener:
                listener.settimeout(3)
                sock, _ = listener.accept()
                try:
                    with self.listener.wrap_socket(sock, server_side=True) as secure:
                        tc.authorize(secure, self.c)
                        self.receiver.handle(secure, endpoint[0])
                except (ValueError, OSError):
                    sock.close()
        self.worker = self.pool.submit(accept)
        self.discovery.peers[self.receiver.identity] = ("studio", *endpoint, "client", 0)
        return endpoint

    def transfer(self):
        self.connect()
        result = self.sender.cycle(self.pool)
        self.worker.result(timeout=5)
        return result

    def test_distribution_and_conditional_deletion(self):
        self.c.sync_deletions = True
        source = self.c.source / "sub" / "x"
        source.parent.mkdir()
        data = bytes(range(251))*7
        source.write_bytes(data)
        self.assertFalse(self.sender.cycle(self.pool))
        self.assertTrue(self.transfer())
        dest = self.c.destination / "sub" / "x"
        self.assertEqual(dest.read_bytes(), data)
        self.assertTrue(self.sender.cycle(self.pool))
        self.assertEqual(self.sender.total, len(data))
        source.write_bytes(b"new")
        self.assertFalse(self.sender.cycle(self.pool))
        self.assertFalse(self.transfer())  # overwrite is opt-in
        self.assertEqual(dest.read_bytes(), data)
        self.c.overwrite = True
        self.assertTrue(self.transfer())
        self.assertEqual(dest.read_bytes(), b"new")
        source.unlink()
        self.assertTrue(self.transfer())
        self.assertFalse(dest.exists())

    def test_source_retained_until_all_acknowledge(self):
        self.c.delete_after_transfer = True
        self.c.targets = {"studio", "missing"}
        source = self.c.source / "empty"
        source.touch()
        self.sender.cycle(self.pool)
        self.assertFalse(self.transfer())
        self.assertTrue(source.exists())
        self.c.targets.remove("missing")
        self.assertTrue(self.sender.cycle(self.pool))
        self.assertFalse(source.exists())
        self.assertTrue((self.c.destination / "empty").is_file())

    def test_corrupt_interrupted_and_traversal(self):
        for path, data in (("../outside", b""), ("bad", b"xyz"), ("partial", b"a")):
            with socket.create_connection(self.connect(), 2) as raw, self.c.tls.wrap_socket(raw) as sock:
                self.assertEqual(tc.receive(sock)["id"], self.receiver.identity)
                tc.send(sock, op="put", path=path, size=3, mtime=0, sha=hashlib.sha256(b"abc").hexdigest())
                status = tc.receive(sock)["status"]
                if data:
                    self.assertEqual(status, "ready")
                    sock.sendall(data)
                    if len(data) == 3:
                        self.assertEqual(tc.receive(sock)["status"], "failed")
                else:
                    self.assertEqual(status, "failed")
            self.worker.result(timeout=4)
        self.assertEqual(list(self.c.destination.iterdir()), [])
        self.assertFalse((self.c.destination.parent / "outside").exists())

    def test_plaintext_and_unauthorized(self):
        with socket.create_connection(self.connect(), 2) as raw:
            raw.sendall(b"not a TLS connection")
            try:
                self.assertEqual(raw.recv(1), b"")
            except ConnectionResetError:
                pass
        self.worker.result(timeout=4)
        self.c.allowed_peers = {"server01"}
        host, port = self.connect()
        result = self.sender.request(self.receiver.identity, (host, port, "studio"),
                                     {"path": "private"}, None, None)
        self.assertIsNone(result)
        self.worker.result(timeout=4)
        self.assertFalse(self.c.destination.exists())

    def test_cli_broadcast_to_two_clients(self):
        root = Path(self.tmp.name)
        script = Path(tc.__file__)
        template = script.with_suffix(".ini").read_text().replace("./certs/ca.crt", str(self.base.ca_certificate))
        template = template.replace("./certs/discovery.key", str(self.base.discovery_secret_file))
        def credentials(text, name):
            peer = self.peer(name)
            return text.replace("./certs/peer.crt", str(peer.certificate)).replace(
                "./certs/peer.key", str(peer.private_key)).replace("name = ThreadCast", "name = " + name)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.bind(("", 0))
            template = template.replace("discovery_port = 5050", f"discovery_port = {udp.getsockname()[1]}")
        template = template.replace("discovery_interval = 5", "discovery_interval = 0.2")
        template = template.replace("scan_interval = 5", "scan_interval = 0.2")
        template = template.replace("max_retries = 3", "max_retries = 0")
        clients = []
        for name in ("studio", "archive"):
            with socket.socket() as tcp:
                tcp.bind(("", 0))
                settings = template.replace("transfer_port = 5051", f"transfer_port = {tcp.getsockname()[1]}")
            ini = root / (name + ".ini")
            ini.write_text(credentials(settings.replace("./incoming", name), name))
            process = subprocess.Popen([sys.executable, str(script), "--config", str(ini), "--client", "--once"],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            clients.append(process)
            self.addCleanup(process.wait, 5)
            self.addCleanup(process.kill)
        deadline = time.monotonic() + 5
        while not all((root / name).is_dir() for name in ("studio", "archive")) and time.monotonic() < deadline:
            time.sleep(.02)
        bundle = root / "threadcast.pyz"
        build(bundle)
        ini = root / "threadcast.ini"
        ini.write_text(credentials(template.replace("targets = *", "targets = studio,archive"), "server01"))
        source = root / "outgoing"
        source.mkdir()
        (source / "payload").write_bytes(b"broadcast integration")
        result = subprocess.run([sys.executable, "-I", str(bundle), "--server", "--once"],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        for name, client in zip(("studio", "archive"), clients):
            self.assertEqual(client.wait(4), 0)
            self.assertEqual((root / name / "payload").read_bytes(), b"broadcast integration")

    def test_optional_encrypted_storage(self):
        import importlib.util
        import os
        from unittest.mock import patch
        if importlib.util.find_spec("cryptography") is None:
            self.skipTest("optional cryptography package not installed")
        with patch.dict(os.environ, {self.c.storage_env: os.urandom(32).hex()}):
            self.c.encrypt_at_rest = True
            tc.setup_storage(self.c)
        source = self.c.source / "private"
        source.write_bytes(b"distinct test payload" * 20)
        self.sender.cycle(self.pool)
        self.assertTrue(self.transfer())
        received = self.c.destination / source.name
        blob = received.read_bytes()
        self.assertNotIn(b"distinct test payload", blob)
        self.assertEqual(tc.stored_digest(self.c, received, source.name), tc.digest(source, 47))
        received.write_bytes(blob[:-1] + bytes([blob[-1] ^ 1]))
        with self.assertRaisesRegex(ValueError, "authentication failed"):
            tc.stored_digest(self.c, received, source.name)

    def test_frame_limit(self):
        a, b = socket.socketpair()
        with a, b:
            a.sendall(struct.pack("!I", tc.LIMIT+1))
            with self.assertRaises(ValueError):
                tc.receive(b)

    def test_portable_path_rules(self):
        for name in ("../x", "/root", "C:x", "a\\b", "ok/CON.txt", "x.part", "a//b", "a/.", "x:stream"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                tc.safe_parts(name)
        self.assertEqual(tc.safe_parts("photos/été.jpg"), ["photos", "été.jpg"])

    def test_symlink_parent(self):
        self.c.destination.mkdir()
        outside = self.c.source
        try:
            (self.c.destination / "link").symlink_to(outside, target_is_directory=True)
        except OSError:
            self.skipTest("symlinks unavailable")
        with self.assertRaises(ValueError):
            tc.directory(self.c.destination / "link" / "sub", True)
        self.assertFalse((outside / "sub").exists())

    def test_advert_and_targets(self):
        class Sink:
            def sendto(_, data, endpoint):
                self.packet = data
        self.c.mode = "client"
        ad = tc.Discovery(self.c, "2"*64, self.stop)
        ad.announce(Sink())
        self.assertTrue(self.discovery.observe(self.packet, "127.0.0.1"))
        self.c.targets = {"server01", "192.0.2.1", "absent"}
        peers, missing = self.sender.recipients()
        self.assertEqual(set(peers), {"2"*64, "ip:192.0.2.1"})
        self.assertEqual(missing, {"absent"})
        packet = tc.decode(self.packet)
        packet["body"]["name"] = "changed"
        with self.assertRaises(ValueError):
            self.discovery.observe(tc.encode(packet), "127.0.0.1")
        ad.announce(Sink(), False)
        self.discovery.observe(self.packet, "127.0.0.1")
        self.assertFalse(self.discovery.snapshot())


if __name__ == "__main__":
    unittest.main()
