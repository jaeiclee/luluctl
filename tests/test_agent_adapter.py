"""Exercise the installed startup protocol without any network or OS writer."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

from test_cli import CLI

CLIENT=r'''
import http.client as http
import hashlib, io, os, socket, ssl, stat
from unittest.mock import Mock, patch
from types import SimpleNamespace

assert http.HTTPSConnection.request.__name__=="send"
class FakeTCP:
    def setsockopt(self,*args): pass
    def sendall(self,data): sent.append(data)
    def makefile(self,*args,**kwargs):
        return io.BytesIO(b"HTTP/1.1 "+status+b" Ok\r\nContent-Length: 0\r\n\r\n")
    def close(self): pass

info=SimpleNamespace(st_uid=os.getuid(),st_mode=stat.S_IFSOCK|0o600)
def run(steps,method="GET",url="/read",headers=None,decision=b"R",code=b"200"):
    global sent,status
    sent=[]
    status=code
    channel=Mock()
    channel.recv.side_effect=[b"1",decision]
    with patch("os.lstat",return_value=info),patch("socket.socket",return_value=channel), \
         patch("socket.create_connection",side_effect=steps) as attempt, \
         patch("ssl.SSLContext.wrap_socket",lambda self,sock,**kw:sock):
        conn=http.HTTPSConnection("news.example.org")
        try:
            conn.request(method,url,headers=headers or {})
            conn.getresponse().close()
        except OSError:
            pass
        conn.close()
    return attempt.call_count,[c.args[0] for c in channel.sendall.call_args_list],len(sent)

n,packets,writes=run([ConnectionRefusedError(),FakeTCP()])
assert n==2 and writes==1 and packets[1:]==[b"F",b"Y"]
assert len(packets[0])==64 and packets[0].startswith(b"G") and b"news" not in packets[0]
assert packets[0][33:34]==b"T" and b"/read" not in packets[0]
assert packets[0][40:]==hashlib.sha256(b"news.example.org\n/read").hexdigest()[:24].encode()
for kw in (dict(method="POST"),dict(url="/read?q=1"),dict(headers={"Authorization":"Bearer fixture"}),
           dict(headers={"Host":"other.example.org"}),dict(headers={"Cookie":"a=b"}),dict(url="/metrics")):
    assert run([ConnectionRefusedError()],**kw)==(1,[],0)
assert run([ConnectionRefusedError()],decision=b"")[0]==1
assert run([ssl.SSLError()])[1]==packets[:1]
assert run([FakeTCP()],code=b"403")== (1,packets[:1],1)
assert run([ConnectionRefusedError(),ConnectionRefusedError()])==(2,packets[:2],0)
'''


class Adapter(unittest.TestCase):
    @unittest.skipUnless(sys.platform=="darwin" and os.geteuid() and
                         os.path.realpath(sys.executable).startswith("/opt/homebrew/Cellar/python@"),
                         "Apple Silicon Homebrew Python startup")
    def test_zip_startup_request_and_retry_boundaries(self):
        with tempfile.TemporaryDirectory() as folder:
            archive=Path(folder)/"agent-python.zip"
            with zipfile.ZipFile(archive,"w") as z:
                z.write(Path(CLI).parent/"macos/agent/sitecustomize.py","sitecustomize.py")
            env=dict(os.environ,PYTHONPATH=str(archive),LULUCTL_AGENT_SHELL="fixture",HOME=folder)
            env.pop("CODEX_THREAD_ID",None)
            subprocess.run([sys.executable,"-B","-c",CLIENT],env=env,cwd=folder,check=True,timeout=8)
