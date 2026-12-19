"""Diagnostic only. In the model subprocess, query macOS about the same server.
No app data or credentials are sent. This process exits after one probe.
"""
import ctypes as c
import ipaddress
import sys
import time


def inspect(host,port,*,wait=False):
    if sys.platform!="darwin" or not ipaddress.IPv4Address(host).is_private:
        return "unknown"
    nw=c.CDLL("/System/Library/Frameworks/Network.framework/Network")
    dispatch=c.CDLL("/usr/lib/system/libdispatch.dylib")
    ptr=c.c_void_p
    def bind(lib,symbol,result,*args):
        f=getattr(lib,symbol)
        f.restype=result
        f.argtypes=args
        return f
    endpoint=bind(nw,"nw_endpoint_create_host",ptr,c.c_char_p,c.c_char_p)(host.encode(),str(port).encode())
    parameters=bind(nw,"nw_parameters_create_secure_tcp",ptr,ptr,ptr)(
        ptr.in_dll(nw,"_nw_parameters_configure_protocol_disable"),
        ptr.in_dll(nw,"_nw_parameters_configure_protocol_default_configuration"))
    queue=bind(dispatch,"dispatch_queue_create",ptr,c.c_char_p,ptr)(b"luluctl.model.probe",None)
    if not endpoint or not parameters or not queue:
        return "unknown"
    conn=bind(nw,"nw_connection_create",ptr,ptr,ptr)(endpoint,parameters)
    if not conn:
        return "unknown"
    bind(nw,"nw_connection_set_queue",None,ptr,ptr)(conn,queue)
    bind(nw,"nw_connection_start",None,ptr)(conn)
    try:
        # A short-lived helper can disappear before macOS presents consent.
        # Only the explicit setup command waits. Never reconnect or send data.
        deadline=time.monotonic()+(40 if wait else 0)
        while True:
            time.sleep(.6)
            path=bind(nw,"nw_connection_copy_current_path",ptr,ptr)(conn)
            if not path:
                outcome="unknown"
            else:
                try:
                    status=bind(nw,"nw_path_get_status",c.c_int,ptr)(path)
                    if status==1:
                        return "route_available"
                    reason=bind(nw,"nw_path_get_unsatisfied_reason",c.c_int,ptr)(path)
                    outcome={1:"cellular_denied",2:"wifi_denied",3:"local_network_denied",4:"vpn_inactive"}.get(
                        reason,"route_unsatisfied")
                finally:
                    bind(nw,"nw_release",None,ptr)(path)
            if time.monotonic()>=deadline or outcome in ("cellular_denied","wifi_denied","vpn_inactive"):
                return outcome
    finally:
        bind(nw,"nw_connection_cancel",None,ptr)(conn)
