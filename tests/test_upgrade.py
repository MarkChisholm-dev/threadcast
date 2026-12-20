"""Restart, policy, storage and operations tests using ephemeral local state."""
import copy
import configparser
import hashlib
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zlib
from pathlib import Path
from unittest.mock import Mock, patch

import threadcast as tc
from test_security import PKITest
from threadcast_core import control, discovery, jobs, protocol, security, staging
from threadcast_core.config import byte_count
from threadcast_core.journal import Journal
from threadcast_core.storage import recover, storage_writer


class UpgradeTests(PKITest):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.c = self.peer("studio")
        self.c.destination = self.work/"in"
        self.c.source = self.work/"out"
        self.c.source.mkdir()
        self.c.destination.mkdir()
        self.c.chunk_size = 65536
        self.c.max_retries = 0
        self.client = security.tls_context(self.peer("server01"),False)

    def receiver_config(self, extra=""):
        with socket.socket() as s:
            s.bind(("127.0.0.1",0))
            self.port = s.getsockname()[1]
        ini = self.work/"receiver.ini"
        text = self.ini.read_text().replace("name = ThreadCast","name = studio").replace(
            "mode = server","mode = client").replace("auto_discover = true","auto_discover = false")
        text = text.replace("./certs/ca.crt",str(self.c.ca_certificate)).replace(
            "./certs/peer.crt",str(self.c.certificate)).replace("./certs/peer.key",str(self.c.private_key))
        text = text.replace("transfer_port = 5051",f"transfer_port = {self.port}")
        text = text.replace("./incoming",str(self.c.destination))
        settings = configparser.ConfigParser(interpolation=None)
        settings.read_string(text+extra)
        settings["general"]["control_directory"] = "ipc"
        with ini.open("w") as stream:
            settings.write(stream)
        return ini

    def start(self, ini):
        p = subprocess.Popen([sys.executable,tc.__file__,"--config",str(ini)],
                             stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        self.addCleanup(p.wait,5)
        self.addCleanup(p.kill)
        end = time.monotonic()+4
        while time.monotonic()<end:
            if p.poll() is not None:
                self.fail("receiver exited before opening listener")
            try:
                with self.connect():
                    return p
            except OSError:
                time.sleep(.02)
        self.fail("receiver did not start")

    def connect(self):
        raw = socket.create_connection(("127.0.0.1",self.port),2)
        sock = self.client.wrap_socket(raw)
        self.assertEqual(tc.receive(sock)["version"],3)
        return sock

    def test_process_kill_resume_and_live_control(self):
        ini = self.receiver_config()
        p = self.start(ini)
        status = control.call(self.work/"ipc"/"client","status")
        self.assertEqual(status["mode"],"client")
        data = os.urandom(2<<20)
        req = dict(op="put",job="default",version=3,resume=True,path="file",
                   sha=hashlib.sha256(data).hexdigest(),mtime=1,size=len(data))
        with self.connect() as sock:
            tc.send(sock,**req)
            self.assertEqual(tc.receive(sock)["offset"],0)
            tc.send(sock,offset=0)
            self.assertEqual(tc.receive(sock)["status"],"ready")
            sock.sendall(data[:1<<20])
            end = time.monotonic()+3
            while time.monotonic()<end:
                parts = list((self.c.destination/staging.STAGE).glob("*.part"))
                if parts and parts[0].stat().st_size>=65536:
                    break
                time.sleep(.005)
            p.kill()
            p.wait(4)
        self.assertFalse((self.c.destination/"file").exists())
        p = self.start(ini)
        # Another content version gets an independent (empty) staging area.
        with self.connect() as sock:
            tc.send(sock,**dict(req,sha="0"*64))
            self.assertEqual(tc.receive(sock)["offset"],0)
        with self.connect() as sock:
            tc.send(sock,**req)
            prefix = tc.receive(sock)
            n = prefix["offset"]
            self.assertGreater(n,0)
            self.assertEqual(prefix["sha"],hashlib.sha256(data[:n]).hexdigest())
            tc.send(sock,offset=n)
            self.assertEqual(tc.receive(sock)["status"],"ready")
            sock.sendall(data[n:])
            tc.send(sock,status="commit")
            self.assertEqual(tc.receive(sock)["status"],"ok")
        self.assertEqual((self.c.destination/"file").read_bytes(),data)
        with self.connect() as idle:
            p.terminate()
            exit_code = p.wait(3)
            if os.name != 'nt':
                self.assertEqual(exit_code,0)

    def test_job_acl_and_legacy_namespace(self):
        self.start(self.receiver_config("\n[receive:docs]\ndestination=docs\nsenders=archive\n"))
        for job,path in (("docs","docs/x"),("default","docs/x"),("docs","other/x")):
            with self.connect() as sock:
                tc.send(sock,op="put",job=job,path=path,version=3,size=0,mtime=0,sha=hashlib.sha256().hexdigest())
                self.assertEqual(tc.receive(sock)["status"],"failed")
        self.assertFalse((self.c.destination/"docs").exists())

    def test_journal_restart_and_corruption(self):
        path = self.work/"ledger"
        req = dict(path="new",sha="0"*64,size=123)
        j = Journal(path,1)
        j.record("docs",req,"studio","sending")
        j.close()
        j = Journal(path,1)
        self.assertEqual(j.rows()[0]["status"],"pending")
        j.record("docs",req,"studio","done","studio",offset=50)
        self.assertEqual(j.rows()[0]["offset"],50)
        self.assertFalse(j.rows()[0]["eligible"])
        self.assertEqual(j.receipts("docs","new","0"*64),{"studio"})
        j.close()
        path.write_bytes(b"not a database")
        import sqlite3
        with self.assertRaises(sqlite3.DatabaseError):
            Journal(path,1)
        self.assertEqual(path.read_bytes(),b"not a database")

    def test_storage_reservations_expiry_and_units(self):
        c = self.c
        c.maximum_storage = 100
        c.minimum_free_space = 4
        self.assertEqual(byte_count("10MiB/s"),10<<20)
        self.assertEqual(byte_count("1.5GB"),1500000000)
        store = staging.Staging(c)
        with patch.object(staging.shutil,"disk_usage",return_value=Mock(free=110)):
            with store.reserve(None,60):
                with self.assertRaisesRegex(ValueError,"quota"):
                    with store.reserve(None,42):
                        self.fail()
            with self.assertRaisesRegex(ValueError,"free"):
                with store.reserve(None,107):
                    self.fail()
        store.root.mkdir()
        part = store.root/"old.part"
        part.touch()
        os.utime(part,(1,1))
        with store.reserve(part,2):
            self.assertEqual(store.cleanup(),0)
        self.assertEqual(store.cleanup(),1)

    def test_negotiated_records(self):
        import io
        class Wire(io.BytesIO):
            sendall = io.BytesIO.write
            recv = io.BytesIO.read
        for block in (os.urandom(512),b"A"*65536):
            wire = Wire()
            protocol.send_block(wire,block,3)
            self.assertLessEqual(wire.tell(),len(block)+8)
            wire.seek(0)
            self.assertEqual(protocol.read_block(wire,len(block)),block)
        packed = zlib.compress(b"A"*500)
        wire = Wire(struct.pack("!II",50,len(packed)|(1<<31))+packed)
        with self.assertRaisesRegex(ValueError,"decompressed size"):
            protocol.read_block(wire,50)

    def test_group_jobs_and_queue_bound(self):
        ini = self.work/"jobs.ini"
        ini.write_text(self.ini.read_text()+"\n[group:g]\nmembers=studio,archive\n"
                       "[job:docs]\ntargets=group:g\nsource=out\ninclude=*.txt\n"
                       "[job:images]\nsource=out\ninclude=*.jpg\n")
        c = tc.config(ini)
        j = c.jobs[0]
        self.assertEqual(j.order,["studio","archive"])
        for name in ("a.txt","b.txt","cat.jpg"):
            (j.source/name).touch()
        sender = tc.Sender(j,"1"*64,None,threading.Event(),False)
        self.assertEqual(set(sender.inventory()),{"docs/a.txt","docs/b.txt"})
        j.max_files = 1
        with self.assertRaisesRegex(ValueError,"capacity"):
            sender.inventory()

    def test_distribution_strategies(self):
        for strategy,count in (("broadcast",3),("archive",3),("replicate",2),("round_robin",1),
                               ("first_available",1),("failover",1)):
            with self.subTest(strategy=strategy):
                c = copy.copy(self.c)
                c.strategy = strategy
                c.order = ["studio","archive","third"]
                source = c.source/"file"
                source.write_bytes(b"sample")
                peers = {n:(f"127.0.0.{i}",1000,n) for i,n in enumerate(c.order,1)}
                sender = tc.Sender(c,"1"*64,None,threading.Event(),False)
                sender.previous = sender.inventory()
                sender.recipients = Mock(return_value=(peers,set()))
                sent = []
                def dispatch(pool,batch,*args):
                    sent.extend(ep[2] for ep in batch.values())
                    return {k:v[2] for k,v in batch.items()}
                sender.dispatch = dispatch
                self.assertTrue(sender.cycle(None))
                self.assertEqual(len(sent),count)
                self.assertTrue(sender.cycle(None))
                self.assertEqual(len(sent),count)

    def test_source_changed_before_commit(self):
        c = self.c
        source = c.source/"file"
        source.write_bytes(b"hello")
        sock = Mock()
        sock.sendall.side_effect = lambda data:source.write_bytes(b"modified")
        sender = tc.Sender(c,"1"*64,None,threading.Event(),False)
        with self.assertRaisesRegex(ValueError,"Source changed"):
            sender.stream(sock,source,tc.signature(source),"studio")

    def test_recovery_wrong_key_and_no_overwrite(self):
        try:
            import cryptography
        except ImportError:
            self.skipTest("optional cryptography not installed")
        c = self.c
        c.encrypt_at_rest = True
        path,output = c.destination/"encrypted",self.work/"recovered"
        data = b"authenticated recovery"
        with patch.dict(os.environ,{c.storage_env:os.urandom(32).hex()}):
            tc.setup_storage(c)
            with path.open("wb") as f, storage_writer(c,f,"encrypted",len(data)) as write:
                write(data)
            recover(c,path,output=output)
            self.assertEqual(output.read_bytes(),data)
            with self.assertRaises(FileExistsError):
                recover(c,path,output=output)
        with patch.dict(os.environ,{c.storage_env:os.urandom(32).hex()}), self.assertRaisesRegex(ValueError,"authentication"):
            recover(c,path,output=output,overwrite=True)
        self.assertEqual(output.read_bytes(),data)
        self.assertFalse(list(self.work.glob("*.part")))

    def test_previous_key_expiry(self):
        c = self.c
        ad = discovery.Discovery(c,"1"*64,threading.Event())
        sink = Mock()
        ad.announce(sink)
        packet = sink.sendto.call_args.args[0]
        c.previous_secret,c.secret = c.secret,os.urandom(32)
        c.previous_until = time.time()+1
        obj = discovery.Discovery(c,"2"*64,threading.Event())
        self.assertTrue(obj.observe(packet,"127.0.0.1"))
        c.previous_until = time.time()-1
        with self.assertRaisesRegex(ValueError,"Unsigned"):
            obj.observe(packet,"127.0.0.1")

    def test_aggregate_pacing(self):
        c = self.c
        c.global_rate = 1000
        stop = Mock()
        stop.wait.return_value = False
        with patch.object(jobs.time,"monotonic",return_value=1.0):
            c.pacer.wait(c,"studio",500,stop)
            c.pacer.wait(c,"archive",500,stop)
        self.assertEqual(stop.wait.call_args.args,(.5,))
