"""Optional standard-library client for enrolled public GETs on macOS."""
import hashlib
import socket
import sys
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit


def connect(request):
    if sys.platform!="darwin" or request.get_method()!="GET" or request.data is not None:
        return None
    if any(k.lower() not in ("accept","user-agent","accept-language") for k,_ in request.header_items()):
        return None
    url=request.full_url
    u=urlsplit(url)
    if not (u.scheme=="https" and u.hostname and u.hostname==u.netloc and not u.query and not u.fragment):
        return None
    path=Path.home()/"Library/Application Support/luluctl/tasks.sock"
    if not path.is_socket():
        return None
    conn=socket.socket(socket.AF_UNIX)
    try:
        conn.settimeout(2)
        conn.connect(str(path))
        conn.sendall(hashlib.sha256(url.encode()).hexdigest().encode("ascii"))
        if conn.recv(1)==b"1":
            return conn
    except OSError:
        pass
    conn.close()
    return None


def resume(conn):
    try:
        conn.settimeout(56)
        conn.sendall(b"F")
        return conn.recv(1)==b"R"
    except OSError:
        return False


def open_get(opener,request,timeout):
    """Never reissue a completed HTTP request or retry an HTTP refusal."""
    try:
        conn=connect(request)
    except (OSError,ValueError):
        conn=None
    if conn is None:
        return opener.open(request,timeout=timeout)
    with conn:
        try:
            return opener.open(request,timeout=timeout)
        except HTTPError:
            raise
        except URLError as exc:
            if not isinstance(exc.reason,OSError) or not resume(conn):
                raise
        response=opener.open(request,timeout=timeout)
        try:
            if 200<=getattr(response,"status",0)<300 and response.url==request.full_url:
                conn.sendall(b"Y")
        except OSError:
            pass
        return response
