"""Owner-local JSON mailbox IPC. No listening port, pickle, shell or remote paths."""
import hashlib
import json
import os
import re
import secrets
import time
from pathlib import Path

from .common import require
from .storage import checked, directory, signature


def location(config_path, role):
    base = Path(os.environ.get("LOCALAPPDATA", Path.home())) if os.name=="nt" else Path.home()/".local"/"state"
    name = hashlib.sha256(os.fsencode(config_path.resolve())).hexdigest()[:24]+"-"+role
    return base/"threadcast"/name


def protect(root):
    root.mkdir(parents=True,exist_ok=True,mode=0o700)
    directory(root,False)
    if os.name != "nt":
        st = checked(root)
        require(st.st_uid==os.getuid() and not st.st_mode & 0o077, "IPC directory must be owner-only")


def write(path, data):
    temp = path.with_name(path.name+"-"+secrets.token_hex(8)+".tmp")
    fd = os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    try:
        with os.fdopen(fd,"w",encoding="utf8") as f:
            json.dump(data,f,allow_nan=False)
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


def read(path, limit):
    require(signature(path)[2] <= limit,"IPC message too large")
    with path.open("rb") as f:
        data = f.read(limit+1)
    require(len(data)<=limit,"IPC message too large")
    return json.loads(data)


def call(root, command):
    protect(root)
    token = secrets.token_hex(16)
    req, reply = root/(token+".req"), root/(token+".out")
    write(req,{"command":command,"expires":time.time()+5})
    try:
        end = time.monotonic()+5
        while time.monotonic()<end:
            if reply.exists():
                response = read(reply,4<<20)
                require("error" not in response,response.get("error","IPC failed"))
                return response["result"]
            time.sleep(.05)
        raise ValueError("No live service response for this configuration and role")
    finally:
        req.unlink(missing_ok=True)
        reply.unlink(missing_ok=True)


def serve(root, stop, handler):
    while not stop.wait(.2):
        for path in root.iterdir():
            try:
                if re.fullmatch(r"[0-9a-f]{32}\.req",path.name):
                    msg = read(path,1024)
                    if time.time() <= msg["expires"] <= time.time()+6:
                        try:
                            response = {"result":handler(msg["command"])}
                        except (ValueError,OSError,KeyError) as exc:
                            response = {"error":str(exc)}
                        write(path.with_suffix(".out"),response)
                    path.unlink(missing_ok=True)
                elif path.suffix in (".tmp",".out") and time.time()-path.stat().st_mtime>60:
                    path.unlink(missing_ok=True)
            except (ValueError,KeyError,OSError,TypeError):
                continue
