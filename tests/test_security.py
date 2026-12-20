"""TLS provisioning and policy tests; credentials are generated only in tempdirs."""
import contextlib
import copy
import io
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

import threadcast as tc
from threadcast_core import security


class PKITest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("openssl"):
            raise unittest.SkipTest("OpenSSL CLI required to generate test certificates")
        cls.pki = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.pki.cleanup)
        cls.root = Path(cls.pki.name)
        cls.ini = cls.root / "threadcast.ini"
        cls.ini.write_text(Path(tc.__file__).with_suffix(".ini").read_text())
        cls.base = tc.config(cls.ini)
        with contextlib.redirect_stdout(io.StringIO()):
            tc.provision(cls.base, "init_ca")
            tc.provision(cls.base, "generate_discovery_key")
            for name in ("studio", "archive", "server01"):
                peer = cls.peer(name)
                tc.provision(peer, "generate_cert", name)

    @classmethod
    def peer(cls, name):
        c = copy.copy(cls.base)
        c.name = name
        c.certificate = cls.root / (name + ".crt")
        c.private_key = cls.root / (name + ".key")
        c.secret = c.discovery_secret_file.read_bytes()
        return c


class SecurityTests(PKITest):
    def test_cert_validation(self):
        c = self.peer("studio")
        self.assertIn("studio", tc.identities(tc.local_certificate(c)))
        c.name = "archive"
        with self.assertRaisesRegex(ValueError, "SAN"):
            tc.local_certificate(c)
        c.private_key = self.peer("archive").private_key
        with self.assertRaises(ssl.SSLError):
            tc.tls_context(c, False)

    def test_expired_and_untrusted(self):
        c = self.peer("studio")
        with tempfile.TemporaryDirectory() as tmp:
            expired = Path(tmp) / "expired.crt"
            directory = Path(tmp)
            (directory / "index").touch()
            (directory / "serial").write_text("51\n")
            conf = directory / "ca.cnf"
            conf.write_text(f"[ca]\ndefault_ca=local\n[local]\ndatabase={directory.as_posix()}/index\n"
                            f"serial={directory.as_posix()}/serial\nnew_certs_dir={directory.as_posix()}\n"
                            f"certificate={c.ca_certificate.as_posix()}\nprivate_key={c.ca_certificate.with_suffix('.key').as_posix()}\n"
                            "default_md=sha256\npolicy=policy\n[policy]\ncommonName=supplied\n")
            csr = directory / "expired.csr"
            subprocess.run(["openssl", "req", "-new", "-key", c.private_key, "-subj", "/CN=studio",
                            "-out", csr], check=True, capture_output=True)
            subprocess.run(["openssl", "ca", "-batch", "-config", conf, "-in", csr, "-out", expired,
                            "-startdate", "200101000000Z", "-enddate", "210101000000Z"],
                           check=True, capture_output=True)
            c.certificate = expired
            with self.assertRaisesRegex(ssl.SSLCertVerificationError, "expired"):
                tc.local_certificate(c)
            c = self.peer("studio")
            subprocess.run(["openssl", "ca", "-batch", "-config", conf, "-revoke", c.certificate],
                           check=True, capture_output=True)
            c.crl_file = directory / "issuer.crl"
            subprocess.run(["openssl", "ca", "-gencrl", "-crldays", "1", "-config", conf, "-out", c.crl_file],
                           check=True, capture_output=True)
            with self.assertRaisesRegex(ssl.SSLCertVerificationError, "revoked"):
                tc.local_certificate(c)
            c.crl_file = None
            rogue = copy.copy(c)
            rogue.ca_certificate = Path(tmp) / "other.crt"
            with contextlib.redirect_stdout(io.StringIO()):
                tc.provision(rogue, "init_ca")
            # The listener trusts only the other CA; its own leaf is trusted by the initiator.
            listener = tc.tls_context(rogue, True)
            initiator = tc.tls_context(c, False)
            with patch.object(security, "tls_context", side_effect=[initiator, listener]):
                with self.assertRaises(ssl.SSLCertVerificationError):
                    tc.local_certificate(c)

    def test_discovery_window_and_replay(self):
        from unittest.mock import Mock
        c = self.peer("studio")
        d = tc.Discovery(c, "1"*64, threading.Event())
        ad = tc.Discovery(c, "2"*64, threading.Event())
        sink = Mock()
        ad.announce(sink)
        data = sink.sendto.call_args.args[0]
        self.assertTrue(d.observe(data, "127.0.0.1"))
        with self.assertRaisesRegex(ValueError, "Replayed"):
            d.observe(data, "127.0.0.1")
        with patch("time.time", return_value=0), self.assertRaisesRegex(ValueError, "Invalid"):
            d.observe(data, "127.0.0.1")
        c.secret = os.urandom(32)
        with self.assertRaisesRegex(ValueError, "Unsigned"):
            d.observe(data, "127.0.0.1")
