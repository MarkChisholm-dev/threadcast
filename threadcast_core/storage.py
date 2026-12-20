"""Filesystem safety, hashing and optional authenticated storage."""

import hashlib
import os
import re
import secrets
import stat
from contextlib import contextmanager

from .common import HEX, require

def safe_parts(name):
    require(isinstance(name, str) and len(name.encode()) <= 4096, "Invalid path")
    parts = name.split("/")
    for part in parts:
        require(part and not part.endswith((" ", ".")) and part.isprintable()
                and not any(ch in part for ch in '<>:"\\|?*')
                and not re.fullmatch(r"(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9¹²³])",
                                     part.split(".")[0].rstrip().upper()), "Unsafe path component")
    require(not parts[-1].lower().endswith(".part"), "Reserved temporary extension")
    return parts


def checked(path):
    info = path.lstat()
    require(not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 1024,
            f"Link or reparse point: {path}")
    return info


def directory(path, create):
    for node in (*reversed(path.parents), path):
        if create:
            node.mkdir(exist_ok=True)
        require(stat.S_ISDIR(checked(node).st_mode), f"Not a directory: {node}")


def signature(path):
    s = checked(path)
    require(stat.S_ISREG(s.st_mode), f"Not a regular file: {path}")
    return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns


def setup_storage(c):
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.exceptions import InvalidTag
    except ImportError as exc:
        raise ValueError("encrypt_at_rest requires the optional cryptography package") from exc
    raw = os.environ.get(c.storage_env, "")
    require(bool(HEX.fullmatch(raw.lower())), "Storage key environment must contain 64 hex digits")
    c.storage_cipher = lambda iv, tag=None: Cipher(algorithms.AES(bytes.fromhex(raw)), modes.GCM(iv, tag))
    c.invalid_tag = InvalidTag


def stored_digest(c, path, name, output=None):
    if not c.encrypt_at_rest:
        return digest(path, c.chunk_size)
    with path.open("rb") as f:
        require(f.read(4) == b"TCG1", "Not a ThreadCast encrypted file")
        iv = f.read(12)
        remaining = f.seek(0, os.SEEK_END) - 32
        require(remaining >= 0, "Truncated encrypted file")
        f.seek(-16, os.SEEK_END)
        dec = c.storage_cipher(iv, f.read(16)).decryptor()
        dec.authenticate_additional_data(name.encode())
        f.seek(16)
        h = hashlib.sha256()
        while remaining:
            block = f.read(min(c.chunk_size, remaining))
            require(block, "Truncated ciphertext")
            remaining -= len(block)
            plaintext = dec.update(block)
            h.update(plaintext)
            if output is not None:
                output.write(plaintext)
        try:
            h.update(dec.finalize())
        except c.invalid_tag as exc:
            raise ValueError("Stored file authentication failed") from exc
        return h.hexdigest()


def digest(path, chunk):
    h = hashlib.sha256()
    with path.open("rb") as f:
        while block := f.read(chunk):
            h.update(block)
    return h.hexdigest()


def stored_size(c, size):
    return size + (32 if c.encrypt_at_rest else 0)


@contextmanager
def storage_writer(c, out, name, size):
    """Yield a plaintext chunk sink; finalize its disk encoding only on success."""
    if not c.encrypt_at_rest:
        yield out.write
        return

    require(size <= 2**36 - 32, "File exceeds single AES-GCM record limit")
    iv = secrets.token_bytes(12)
    enc = c.storage_cipher(iv).encryptor()
    enc.authenticate_additional_data(name.encode())
    out.write(b"TCG1" + iv)

    def write(block):
        out.write(enc.update(block))

    yield write
    out.write(enc.finalize() + enc.tag)

def recover(c, path, name=None, output=None, overwrite=False):
    import tempfile
    from pathlib import Path
    path = path.absolute()
    directory(path.parent,False)
    signature(path)
    if name is None:
        require(path.is_relative_to(c.destination),"Supply --relative-path for files outside the destination")
        name = path.relative_to(c.destination).as_posix()
    safe_parts(name)
    c.encrypt_at_rest = True
    setup_storage(c)
    if output is None:
        return stored_digest(c,path,name)
    output = output.absolute()
    require(output.resolve()!=path.resolve(),"Recovery must preserve encrypted original")
    directory(output.parent,False)
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=output.parent,suffix=".part",delete=False) as out:
            temp = Path(out.name)
            checksum = stored_digest(c,path,name,out)
        if overwrite:
            os.replace(temp,output)
        else:
            os.link(temp,output)
        return checksum
    finally:
        if temp:
            temp.unlink(missing_ok=True)
