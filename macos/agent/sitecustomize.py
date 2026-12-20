"""One opt-in zsh session. Preserve the interpreter's regular startup module."""
import os
import sys


def _chain():
    import importlib
    here=os.path.dirname(__file__)
    sys.path[:]=[s for s in sys.path if os.path.realpath(s)!=os.path.realpath(here)]
    mine=sys.modules.pop("sitecustomize")
    try:
        importlib.import_module("sitecustomize")
    except ModuleNotFoundError as exc:
        if exc.name!="sitecustomize":
            raise
        sys.modules["sitecustomize"]=mine


def _enable():
    if (sys.platform!="darwin" or os.geteuid()==0 or not os.environ.get("LULUCTL_AGENT_SHELL")
            or not os.path.realpath(sys.executable).startswith("/opt/homebrew/Cellar/python@")):
        return
    import hashlib
    import http.client as http
    import re
    import socket
    import ssl
    import stat

    endpoint=os.path.expanduser("~/Library/Application Support/luluctl/tasks.sock")
    request=http.HTTPSConnection.request
    connect=http.HTTPSConnection.connect
    response=http.HTTPSConnection.getresponse

    def begin(c,method,url,body,headers):
        # No URLs, arguments, headers, responses or project paths in IPC.
        if (method!="GET" or body is not None or c.port!=443 or c.sock is not None
                or c._tunnel_host or type(c) is not http.HTTPSConnection or not isinstance(url,str)
                or any(k.lower()=="host" and v not in (c.host,c.host+":443") for k,v in headers.items())
                or not re.fullmatch(r"/[A-Za-z0-9./_-]{0,180}",url)
                or re.search(r"(?i)token|secret|auth|password|webhook|login|metrics|analytics|tracking|credential|diagnostic|telemetry|beacon|[a-f0-9]{24}",url)
                or not re.fullmatch(r"[a-z0-9.-]+[.][a-z]{2,63}",c.host)
                or any(k.lower() not in ("accept","accept-encoding","accept-language","connection","host","user-agent")
                       for k in headers) or not c._context.check_hostname or c._context.verify_mode!=ssl.CERT_REQUIRED):
            return None
        info=os.lstat(endpoint)
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077:
            return None
        channel=socket.socket(socket.AF_UNIX)
        try:
            channel.settimeout(1.5)
            channel.connect(endpoint)
            # Correlate the executing module's call with a literal input. Skip
            # stdlib urllib frames. No argument strings or source leave here.
            line=0
            frame=sys._getframe(2)
            for _ in range(24):
                if frame is None:
                    break
                if frame.f_globals is vars(sys.modules["__main__"]):
                    if frame.f_code.co_name=="<module>":
                        line=frame.f_lineno
                    break
                frame=frame.f_back
            del frame
            host=hashlib.sha256(c.host.encode("ascii")).hexdigest()[:32]
            target=hashlib.sha256((c.host+"\n"+url).encode("ascii")).hexdigest()[:24]
            packet=f"G{host}T{line:06x}{target}".encode("ascii")
            if len(packet)!=64:
                channel.close()
                return None
            thread=os.environ.get("CODEX_THREAD_ID","")
            if re.fullmatch(r"[a-f0-9-]{36}",thread):
                packet=b"U"+packet[1:]+hashlib.sha256(thread.encode("ascii")).hexdigest()[:32].encode("ascii")
            channel.sendall(packet)
            if channel.recv(1)==b"1":
                return channel
        except OSError:
            pass
        channel.close()
        return None

    def send(c,method,url,body=None,headers={},*,encode_chunked=False):
        try:
            c._luluctl_channel=begin(c,method,url,body,headers)
        except (OSError,ValueError,TypeError,AttributeError):
            c._luluctl_channel=None
        c._luluctl_resumed=False
        try:
            return request(c,method,url,body,headers,encode_chunked=encode_chunked)
        finally:
            if c._luluctl_channel and not c._luluctl_resumed:
                c._luluctl_channel.close()
                c._luluctl_channel=None

    def open_socket(c):
        try:
            return connect(c)
        except ssl.SSLError:
            raise
        except OSError:
            channel=getattr(c,"_luluctl_channel",None)
            allowed=False
            if channel and not c._luluctl_resumed and c.sock is None:
                try:
                    channel.settimeout(56)
                    channel.sendall(b"F")
                    allowed=channel.recv(1)==b"R"
                except OSError:
                    pass
            if not allowed:
                raise
        # No HTTP bytes have been sent. Never replay a request.
        try:
            result=connect(c)
            c._luluctl_resumed=True
            return result
        except BaseException:
            channel.close()
            raise

    def result(c):
        channel=getattr(c,"_luluctl_channel",None)
        try:
            reply=response(c)
            if channel and c._luluctl_resumed and 200<=reply.status<300:
                try:
                    channel.sendall(b"Y")
                except OSError:
                    pass
            return reply
        finally:
            if channel:
                channel.close()
                c._luluctl_channel=None

    http.HTTPSConnection.request=send
    http.HTTPSConnection.connect=open_socket
    http.HTTPSConnection.getresponse=result


_chain()
try:
    _enable()
except (ImportError,AttributeError,OSError):
    pass
