"""Offline certificate and discovery key provisioning."""

import json
import os
import secrets
import subprocess
import tempfile
from pathlib import Path

from .common import address, require, valid_dns
from .security import local_certificate
from .storage import directory

def write_new(path, data):
    directory(path.parent, True)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(data)


def provision(c, action, name=None):
    if action in ("verify_cert", "certificate_info"):
        cert = local_certificate(c)
        print(json.dumps(cert, indent=2) if action == "certificate_info" else "Certificate verified: " + c.name)
        return
    if action == "generate_discovery_key":
        write_new(c.discovery_secret_file, secrets.token_bytes(32))
        print("Generated", c.discovery_secret_file)
        return
    ca_key = c.ca_certificate.with_suffix(".key")
    if action == "init_ca":
        key_dest, cert_dest = ca_key, c.ca_certificate
    else:
        require(valid_dns(name) or address(name), "Use a DNS name or IPv4 address for the certificate")
        key_dest, cert_dest = c.private_key, c.certificate
        require(not {key_dest, cert_dest}.intersection((ca_key, c.ca_certificate)), "Overlapping CA and peer paths")
    require(key_dest != cert_dest and not key_dest.exists() and not cert_dest.exists(),
            "Certificate or key output already exists; choose new paths")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        key, cert = work / "new.key", work / "new.crt"
        def openssl(*args):
            result = subprocess.run(["openssl", *map(str, args)], stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            require(result.returncode == 0, "OpenSSL provisioning failed; check inputs, permissions and password environment")
        password = os.environ.get(c.password_env)
        passin = ["-passin", "env:" + c.password_env] if password else ["-passin", "pass:"]
        enc = ["-aes-256-cbc", "-pass", "env:" + c.password_env] if password else []
        openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", *enc, "-out", key)
        if action == "init_ca":
            openssl("req", "-new", "-x509", "-days", "3650", "-sha256", "-key", key, *passin,
                    "-subj", "/CN=ThreadCast CA", "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                    "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", cert)
        else:
            csr, ext = work / "peer.csr", work / "extensions"
            san = ("IP:" if address(name) else "DNS:") + name
            ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                           "extendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=" + san + "\n")
            openssl("req", "-new", "-key", key, *passin, "-subj", "/CN=ThreadCast peer", "-out", csr)
            openssl("x509", "-req", "-in", csr, "-CA", c.ca_certificate, "-CAkey", ca_key, *passin,
                    "-set_serial", str(secrets.randbits(158)+1), "-days", "365", "-sha256",
                    "-extfile", ext, "-out", cert)
        write_new(key_dest, key.read_bytes())
        try:
            write_new(cert_dest, cert.read_bytes())
        except Exception:
            key_dest.unlink()
            raise
    print("Generated", cert_dest, "and", key_dest)
