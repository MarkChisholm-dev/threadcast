"""Bounded JSON frames and discovery message encoding."""

import hmac
import json
import struct

from .common import HEX, require

LIMIT = 8192


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def decode(data):
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "Duplicate message field")
        return result
    obj = json.loads(data.decode("utf-8"), object_pairs_hook=unique)
    require(isinstance(obj, dict), "Expected an object")
    return obj


def exact(sock, size):
    data = bytearray()
    while len(data) < size:
        block = sock.recv(size - len(data))
        if not block:
            raise ConnectionError("Peer disconnected")
        data.extend(block)
    return data


def send(sock, **obj):
    data = encode(obj)
    require(len(data) <= LIMIT, "Message too large")
    sock.sendall(struct.pack("!I", len(data)) + data)


def receive(sock):
    size, = struct.unpack("!I", exact(sock, 4))
    require(0 < size <= LIMIT, "Invalid frame size")
    return decode(exact(sock, size))


def mac(secret, *fields):
    return hmac.digest(secret, encode(fields), "sha256").hex()


def nonce(obj, key):
    value = obj[key]
    require(isinstance(value, str) and HEX.fullmatch(value), f"Invalid {key}")
    return value


def capabilities(hello):
    version = hello.get("version", 2)
    require(type(version) is int and version in (2, 3), "Unsupported transfer version")
    caps = hello.get("caps", [])
    require(isinstance(caps, list) and all(isinstance(x, str) for x in caps), "Invalid capabilities")
    return set(caps) if version == 3 else set()


def send_block(sock, data, level):
    import zlib
    compressed = zlib.compress(data,level)
    packed = len(compressed) < len(data)
    payload = compressed if packed else data
    sock.sendall(struct.pack("!II",len(data),len(payload) | (int(packed)<<31))+payload)


def read_block(sock, remaining):
    import zlib
    raw, wire = struct.unpack("!II",exact(sock,8))
    packed = bool(wire >> 31)
    size = wire & 0x7fffffff
    require(0 < size <= raw <= min(65536,remaining),"Invalid compressed record size")
    payload = exact(sock,size)
    if not packed:
        require(raw==size,"Invalid literal length")
        return payload
    decoder = zlib.decompressobj()
    try:
        data = decoder.decompress(payload,raw+1)
    except zlib.error as exc:
        raise ValueError("Invalid compressed record") from exc
    require(len(data)==raw and decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail,
            "Invalid decompressed size")
    return data
