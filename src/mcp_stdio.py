"""Local, fixed-purpose MCP tools. No general command runner or approval token."""
import json
from pathlib import Path
import re
import subprocess
import sys

VERSIONS=("2025-11-25","2025-06-18","2025-03-26","2024-11-05")
LIMIT=65536
ID={"type":"string","pattern":"^[a-f0-9]{8,32}$"}
TOOLS={
    "luluctl_status":("Check the local monitor and delivery status.",{}),
    "luluctl_reviews":("List recent incidents with hashed app identities.",{}),
    "luluctl_review":("Read one incident by ID. The owner can opt into local details at server startup.",{"id":ID}),
    "luluctl_propose":("Check an exact rule change and return the local command for owner review. "
                       "Does not approve, write or restart.",{"id":ID,"action":{"type":"string","enum":["allow","restore"]}}),
}


def catalog():
    return [{"name":name,"description":desc,
             "inputSchema":{"type":"object","properties":props,"required":list(props),"additionalProperties":False},
             "annotations":{"readOnlyHint":True,"openWorldHint":False}}
            for name,(desc,props) in TOOLS.items()]


def call(params,details=False):
    name=params.get("name")
    args=params.get("arguments",{})
    if (name not in TOOLS or not isinstance(args,dict) or set(args)!=set(TOOLS[name][1]) or
            ("id" in args and not re.fullmatch(ID["pattern"],args["id"])) or
            args.get("action","allow") not in ("allow","restore")):
        raise ValueError
    command={"luluctl_status":["events","status"],"luluctl_reviews":["review","list"],
             "luluctl_review":["review","show",args.get("id")],
             "luluctl_propose":["review","decide",args.get("id"),args.get("action")]}[name]
    if details and name=="luluctl_review":
        command.append("--names")
    try:
        result=subprocess.run([sys.executable,"-I",str(Path(sys.argv[0]).absolute()),*command],
                              stdin=subprocess.DEVNULL,capture_output=True,timeout=25)
        lines=result.stdout if result.returncode in (0,1) else result.stderr
        rows=[json.loads(line) for line in lines.splitlines()]
        if not rows and result.returncode:
            raise ValueError
        if name=="luluctl_propose" and result.returncode==0:
            rows=[{"owner_review":"luluctl "+" ".join(command),"expires":rows[0]["expires"],
                   "firewall_changed":False}]
        text=json.dumps(rows,ensure_ascii=False)
        failed=bool(result.returncode)
    except (OSError,ValueError,KeyError,IndexError,subprocess.TimeoutExpired):
        text,failed="local_command_unavailable",True
    return {"content":[{"type":"text","text":text}],"isError":failed}


def serve(details=False):
    stream=sys.stdin.buffer
    phase="start"
    while True:
        line=stream.readline(LIMIT+1)
        if not line:
            return
        reply={"jsonrpc":"2.0","id":None}
        try:
            if len(line)>LIMIT:
                while line and not line.endswith(b"\n"):
                    line=stream.readline(LIMIT+1)
                raise ValueError
            req=json.loads(line)
            if not isinstance(req,dict) or req.get("jsonrpc")!="2.0" or not isinstance(req.get("method"),str):
                raise ValueError
            method=req["method"]
            if "id" not in req:
                if method=="notifications/initialized" and phase=="waiting":
                    phase="ready"
                continue
            if type(req["id"]) not in (str,int):
                raise ValueError
            reply["id"]=req["id"]
            params=req.get("params",{})
            if not isinstance(params,dict):
                raise ValueError
            if method=="initialize" and phase=="start":
                version=params["protocolVersion"]
                reply["result"]={"protocolVersion":version if version in VERSIONS else VERSIONS[0],
                                 "capabilities":{"tools":{"listChanged":False}},
                                 "serverInfo":{"name":"luluctl","version":"0.16.0"}}
                phase="waiting"
            elif method=="ping":
                reply["result"]={}
            elif phase=="ready" and method=="tools/list":
                reply["result"]={"tools":catalog()}
            elif phase=="ready" and method=="tools/call":
                reply["result"]=call(params,details)
            else:
                reply["error"]={"code":-32601,"message":"Method unavailable"}
        except (json.JSONDecodeError,UnicodeError,RecursionError):
            reply["error"]={"code":-32700,"message":"Parse error"}
        except (ValueError,KeyError,TypeError):
            reply["error"]={"code":-32602,"message":"Invalid request or parameters"}
        print(json.dumps(reply,separators=(",",":")),flush=True)
