"""Smoke-test dist/threadcast.pyz with temporary PKI and loopback-only transfers."""
import configparser
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import zipfile

root = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory(prefix='threadcast-smoke-') as tmp:
    work = Path(tmp)
    unrelated = work/'unrelated-working-directory'
    unrelated.mkdir()
    app = work/'threadcast.pyz'
    shutil.copy2(root/'dist/threadcast.pyz',app)
    shutil.copy2(root/'dist/threadcast.ini',work/'threadcast.ini')
    def run(*args, expected=0):
        result = subprocess.run([sys.executable,str(app),*map(str,args)],cwd=unrelated,capture_output=True,text=True,timeout=20)
        assert result.returncode == expected, (args,result.returncode,result.stdout,result.stderr)
        return result.stdout
    assert run('--version').strip() == 'ThreadCast 2.0.0-rc.1'
    assert 'usage:' in run('--help')
    assert json.loads(run('--validate-config','--json')) == {'valid':True}
    # All code and the licence are current; credentials/configuration are not embedded.
    with zipfile.ZipFile(app) as archive:
        expected = {p.relative_to(root).as_posix() for p in (root/'threadcast_core').glob('*.py')} | {'__main__.py', 'LICENSE'}
        assert set(archive.namelist()) == expected
        assert archive.read('LICENSE') == (root/'LICENSE').read_bytes()
        for path in (root/'threadcast_core').glob('*.py'):
            assert archive.read(path.relative_to(root).as_posix()) == path.read_bytes()
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0))
        port = sock.getsockname()[1]
    def make_config(name,mode):
        c = configparser.ConfigParser(interpolation=None)
        c.read(work/'threadcast.ini')
        c['general'].update(name=name,mode=mode,control_directory='ipc')
        c['network'].update(bind_address='127.0.0.1',transfer_port=str(port))
        c['distribution'].update(auto_discover='false',targets='127.0.0.1',scan_interval='0.05')
        c['security'].update(certificate=f'certs/{mode}.crt',private_key=f'certs/{mode}.key',allowed_peers='server01' if mode=='client' else '127.0.0.1')
        c['compression']['enabled']='true'
        c['journal']['enabled']='true' if mode=='server' else 'false'
        if mode=='server':
            c['group:local']={'members':'127.0.0.1'}
            c['job:docs']={'source':'outgoing','destination':'docs','targets':'group:local','include':'*.txt','exclude':'skip*'}
        else:
            c['receive:docs']={'destination':'docs','senders':'server01'}
        path=work/(mode+'.ini')
        with path.open('w') as f:
            c.write(f)
        return path
    server=make_config('server01','server')
    client=make_config('127.0.0.1','client')
    for path in (server,client):
        assert json.loads(run('--config',path,'--validate-config'))['valid']
    run('--config',server,'--init-ca')
    run('--config',server,'--generate-cert','server01')
    run('--config',client,'--generate-cert','127.0.0.1')
    run('--config',server,'--verify-cert')
    run('--config',client,'--verify-cert')
    source=work/'outgoing'
    source.mkdir()
    files={'tiny.txt':b'hello from zipapp\n','large.txt':b'ThreadCast compression smoke\n'*16384,'empty.txt':b''}
    for name,data in files.items():
        (source/name).write_bytes(data)
    (source/'skip.txt').write_text('excluded')
    (source/'ignore.bin').write_bytes(b'excluded')
    with (work/'receiver.log').open('w+') as logs:
        receiver=subprocess.Popen([sys.executable,str(app),'--config',str(client)],cwd=unrelated,stdout=logs,stderr=logs)
        try:
            for attempt in range(100):
                if receiver.poll() is not None:
                    logs.seek(0)
                    raise AssertionError(logs.read())
                if (work/'ipc/client/owner.lock').exists() and (work/'incoming/.threadcast-stage/owner.lock').exists():
                    break
                time.sleep(.02)
            status=json.loads(run('--config',client,'--status','--json'))
            assert status['mode']=='client'
            checker = [sys.executable, str(root/'tools/check_health.py'), '--app', str(app), '--config', str(client)]
            for options, expected_code in (([], 0), (['--minimum-free-bytes', str(2**63)], 1),
                                           (['--certificate-warning-days', '36500'], 1),
                                           (['--check-failed'], 2)):
                check = subprocess.run(checker+options, cwd=unrelated, capture_output=True, text=True, timeout=15)
                assert check.returncode == expected_code, (check.stdout, check.stderr)
                assert json.loads(check.stdout)['ok'] == (expected_code == 0)
            run('--config',server,'--server','--once','--job','docs')
            for name,data in files.items():
                assert (work/'incoming/docs'/name).read_bytes()==data
            assert sorted(p.name for p in (work/'incoming/docs').iterdir())==sorted(files)
            # A repeat scan accepts identical destination content without conflict.
            run('--config',server,'--server','--once','--job','docs')
            assert 'Benchmark bytes/second:' in run('--config',server,'--benchmark','127.0.0.1')
            health=json.loads(run('--config',client,'--health','--json'))
            assert health['completed']>=6,health
            assert json.loads(run('--config',client,'--cleanup-staging'))['removed']==0
            with sqlite3.connect(work/'threadcast.db') as db:
                rows=db.execute('SELECT job,status FROM deliveries').fetchall()
                assert len(rows)==3 and all(r==('docs','done') for r in rows),rows
        finally:
            receiver.terminate()
            try:
                exit_code = receiver.wait(timeout=5)
                if os.name != 'nt':
                    assert exit_code == 0
            finally:
                if receiver.poll() is None:
                    receiver.kill()
                    receiver.wait()
    # Malformed configuration fails without a traceback.
    bad=work/'invalid.ini'
    bad.write_text(server.read_text().replace('max_threads = 8','max_threads = 0'))
    run('--config',bad,'--validate-config',expected=2)
    print('PASS: isolated zipapp version/help/default-INI validation; exact source/archive contents; temporary PKI; named/group job TLS transfer (empty, small, compressed files); filters; repeat delivery; live status/health/cleanup; monitoring success/disk/certificate/error exit codes; journal; benchmark; process shutdown (graceful on POSIX); invalid configuration.')
print('SHA256',hashlib.sha256((root/'dist/threadcast.pyz').read_bytes()).hexdigest())
