"""Optional owner DM. Never open an inbound network listener."""
import json
import logging
import os
import sys
import time

import buttons
from common import emit, Problem
import spool
import triage

_connected=None


def available(cfg):
    return cfg.get("slack_mode")=="relay" or (cfg==_connected and _connected is not None)


def handle(cfg,body):
    if (not isinstance(body,dict) or body.get("type")!="block_actions"
            or len(body.get("actions",[]))!=1 or not cfg.get("owner_details") or cfg!=triage.settings()):
        raise Problem("invalid_action")
    action=body["actions"][0]
    item=dict(dm=body["channel"]["id"],user=body["user"]["id"],ts=body["message"]["ts"],
              key=action["value"],action=action["action_id"])
    if item["dm"]!=cfg["dm"] or item["action"] not in buttons.OPTIONS:
        raise Problem("invalid_action")
    api,owner=buttons.client(cfg["dm"])
    with spool.connect(triage.STATE,"desktop") as db:
        buttons.respond(db,cfg,item,api,owner)


def relay(cfg):
    if cfg.get("slack_mode")!="relay" or not cfg.get("owner_details"):
        raise Problem("relay_disabled")
    try:
        data=sys.stdin.buffer.read(65537)
        if len(data)>65536:
            raise ValueError
        handle(cfg,json.loads(data))
    except Exception:
        raise Problem("action_unconfirmed") from None
    emit(kind="slack_action",handled=True)


def connect(cfg):
    from slack_sdk.socket_mode import SocketModeClient
    from slack_sdk.socket_mode.response import SocketModeResponse
    log=logging.getLogger("luluctl.socket")
    log.disabled=True
    api,_=buttons.client(cfg["dm"])
    client=SocketModeClient(app_token=os.environ["LULUCTL_SLACK_APP_TOKEN"],web_client=api,
                            logger=log,auto_reconnect_enabled=False)
    def receive(socket,req):
        try:
            socket.send_socket_mode_response(SocketModeResponse(envelope_id=req.envelope_id))
            if req.type=="interactive":
                handle(cfg,req.payload)
        except Exception:
            emit(error=True,issue="slack_action_unconfirmed")
    client.socket_mode_request_listeners.append(receive)
    try:
        client.connect()
        return client
    except Exception:
        client.close()
        raise


def worker():
    global _connected
    client=None
    attempted=None
    failures=0
    due=0
    while True:
        try:
            cfg=triage.settings()
            if cfg!=attempted:
                attempted,failures,due=cfg,0,0
            if client and (cfg!=_connected or not client.is_connected()):
                _connected=None
                old,client=client,None
                old.close()
            if (not client and cfg.get("owner_details") and cfg["slack_mode"]=="socket"
                    and failures<3 and time.monotonic()>=due):
                failures+=1
                due=time.monotonic()+30
                client=connect(cfg)
                if client.is_connected():
                    _connected=cfg
        except Exception:
            _connected=None
            emit(error=True,issue="slack_route_unavailable")
        time.sleep(2)
