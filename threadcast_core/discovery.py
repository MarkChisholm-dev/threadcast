"""Authenticated LAN advertisements and the candidate peer registry."""

import hmac
import secrets
import socket
import threading
import time
from collections import deque

from .common import ERRORS, LOG, address, require, valid_dns
from .protocol import decode, encode, mac, nonce

class Discovery:
    def __init__(self, c, identity, stop):
        self.c, self.identity, self.stop = c, identity, stop
        self.lock = threading.Lock()
        self.peers = {}
        self.nonces = set()
        self.expiries = deque()
        self.outputs = []

    def snapshot(self):
        with self.lock:
            return self.peers.copy()

    def announce(self, sock, available=True):
        body = dict(version=2, nonce=secrets.token_hex(32), mode=self.c.mode, name=self.c.name, hostname=socket.gethostname(),
                    id=self.identity, port=self.c.transfer_port, available=available, stamp=int(time.time()))
        packet = encode(dict(body=body,proof=mac(self.c.secret,"discovery",body)))
        addresses = list(self.c.unicast) if self.c.discovery_mode!="broadcast" else []
        if self.c.discovery_mode!="unicast":
            addresses.append("255.255.255.255")
        for output in self.outputs or [sock]:
            for host in dict.fromkeys(addresses):
                output.sendto(packet,(host,self.c.discovery_port))

    def observe(self, data, host):
        require(len(data) <= 2048, "Oversized advertisement")
        packet = decode(data)
        require(packet.keys() == {"body", "proof"}, "Invalid advertisement envelope")
        body = packet["body"]
        require(isinstance(body, dict) and body.keys() == {
            "version", "nonce", "mode", "name", "hostname", "id", "port", "available", "stamp"
        }, "Invalid advertisement fields")
        proof = nonce(packet,"proof")
        signed = hmac.compare_digest(mac(self.c.secret,"discovery",body),proof)
        if not signed and self.c.previous_secret and time.time() < self.c.previous_until:
            signed = hmac.compare_digest(mac(self.c.previous_secret,"discovery",body),proof)
        require(signed,"Unsigned advertisement")
        peer = nonce(body, "id")
        token = nonce(body, "nonce")
        require(type(body["version"]) is int and body["version"] == 2 and type(body["stamp"]) is int and
                abs(time.time()-body["stamp"]) <= self.c.tolerance and
                body["mode"] in ("server", "client") and type(body["available"]) is bool and
                type(body["port"]) is int and 1 <= body["port"] <= 65535 and
                isinstance(body["name"], str) and 0 < len(body["name"]) <= 128 and (valid_dns(body["name"]) or address(body["name"]))
                and isinstance(body["hostname"], str) and 0 < len(body["hostname"]) <= 255
                and body["hostname"].isprintable(), "Invalid advertisement")
        if peer == self.identity:
            return False
        with self.lock:
            now = time.monotonic()
            while self.expiries and self.expiries[0][0] < now:
                self.nonces.remove(self.expiries.popleft()[1])
            require(token not in self.nonces, "Replayed advertisement")
            require(len(self.nonces) < 8192, "Discovery replay cache full")
            self.nonces.add(token)
            self.expiries.append((now + 2*self.c.tolerance + 1, token))
            fresh = peer not in self.peers
            if body["available"]:
                require(not fresh or len(self.peers)<1024,"Peer registry full")
                self.peers[peer] = (body["name"], host, body["port"], body["mode"], time.monotonic())
                if fresh:
                    LOG.info("Discovered %s %s at %s:%s", body["mode"], body["name"], host, body["port"])
                return fresh
            if self.peers.pop(peer, None):
                LOG.info("Disconnected %s", body["name"])
        return False

    def run(self, sock):
        next_ad = window = count = 0
        while not self.stop.is_set():
            now = time.monotonic()
            try:
                if now >= next_ad:
                    next_ad = now + self.c.discovery_interval
                    self.announce(sock, self.available)
                with self.lock:
                    for key, peer in list(self.peers.items()):
                        if now-peer[-1] > self.c.peer_expiry*self.c.discovery_interval+1:
                            LOG.info("Expired %s", peer[0])
                            del self.peers[key]
                data, (host, _) = sock.recvfrom(2049)
                if now-window >= 1:
                    window,count = now,0
                count += 1
                if count>512:
                    self.stop.wait(.01)
                    continue
                if self.observe(data, host):
                    self.announce(sock, self.available)
            except socket.timeout:
                pass
            except ERRORS as exc:
                LOG.debug("Discovery: %s", exc)
                if isinstance(exc, OSError):
                    self.stop.wait(.2)
        try:
            self.announce(sock, False)
        except OSError:
            pass
