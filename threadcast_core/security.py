"""Mutual TLS contexts, certificate identity checks and local verification."""

import ipaddress
import os
import ssl

from .common import require, valid_dns

def tls_context(c, listener):
    protocol = ssl.PROTOCOL_TLS_SERVER if listener else ssl.PROTOCOL_TLS_CLIENT
    ctx = ssl.SSLContext(protocol)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    if not listener:
        ctx.check_hostname = False  # authorize() and the target check use exact SANs, never CN.
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=str(c.ca_certificate))
    if c.crl_file:
        ctx.load_verify_locations(cafile=str(c.crl_file))
        ctx.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    ctx.load_cert_chain(c.certificate, c.private_key, password=lambda: os.environ.get(c.password_env, ""))
    return ctx


def identities(cert):
    names = set()
    for kind, value in cert.get("subjectAltName", ()):
        if kind == "DNS" and valid_dns(value):
            names.add(value.lower())
        elif kind == "IP Address":
            names.add(str(ipaddress.ip_address(value)))
    require(names, "Certificate lacks a concrete DNS or IP subjectAltName")
    return names


def authorize(sock, c):
    names = identities(sock.getpeercert())
    require("*" in c.allowed_peers or not names.isdisjoint(c.allowed_peers), "Peer certificate not allowed")
    return names


def local_certificate(c, contexts=None):
    """Check both EKUs, key possession and trust using an in-memory mutual handshake."""
    inputs = [ssl.MemoryBIO(), ssl.MemoryBIO()]
    outputs = [ssl.MemoryBIO(), ssl.MemoryBIO()]
    contexts = contexts or [tls_context(c,False),tls_context(c,True)]
    peers = [contexts[i].wrap_bio(inputs[i], outputs[i], server_side=bool(i))
             for i in range(2)]
    done = set()
    while len(done) < 2:
        for i, peer in enumerate(peers):
            if i not in done:
                try:
                    peer.do_handshake()
                    done.add(i)
                except ssl.SSLWantReadError:
                    pass
            if outputs[i].pending:
                inputs[1-i].write(outputs[i].read())
    cert = peers[0].getpeercert()
    require(c.name.lower() in identities(cert), "Configured name does not match local certificate SAN")
    return cert


def discovery_key(path):
    with path.open("rb") as f:
        key = f.read(33)
    require(len(key)==32,"Discovery key must contain exactly 32 raw bytes")
    return key


def credentials(c, discovery):
    import time
    from .common import LOG
    contexts = [tls_context(c,False),tls_context(c,True)]
    cert = local_certificate(c,contexts)
    expires = ssl.cert_time_to_seconds(cert["notAfter"])
    if expires-time.time() <= 86400*c.warn_days:
        LOG.warning("Local certificate expires %s",cert["notAfter"])
    current = discovery_key(c.discovery_secret_file) if discovery else None
    previous = None
    if discovery and c.rotation and time.time()<c.previous_until:
        require(c.previous_until-time.time() <= 7*86400,"Discovery key rotation window exceeds seven days")
        previous = discovery_key(c.previous_secret_path)
    return contexts[int(c.mode=="client")],cert["notAfter"],current,previous


def reload_loop(c, senders, stop):
    from .common import LOG
    files = [c.private_key,c.certificate,c.ca_certificate,c.crl_file]
    if c.auto_discover:
        files.extend((c.discovery_secret_file,c.previous_secret_path))
    last = None
    while not stop.wait(2):
        try:
            mark = [(p.stat().st_mtime_ns,p.stat().st_size,p.stat().st_ino) for p in files if p]
            if mark==last:
                continue
            replacement = credentials(c,c.auto_discover)
            c.tls,c.cert_expiry,c.secret,c.previous_secret = replacement
            for sender in senders:
                sender.c.tls = c.tls
                sender.close()
            last = mark
            LOG.info("Replacement credentials validated and activated")
        except (OSError,ValueError) as exc:
            LOG.warning("Credential reload rejected; retaining last valid credentials: %s",exc)
