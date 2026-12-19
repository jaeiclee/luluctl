"""Last resort for coarse decision facts only. No event, path or URL inputs."""
import http.client
import json
import os
import re
import preferences
from pathlib import Path
import stat
import sys
import time

from common import Problem, digest
from eligibility import require

MODEL="openai/gpt-5.4-nano"
NAME="openai-byok"


def marker():
    import triage
    return triage.STATE/"openai-byok"


def valid(name):
    return isinstance(name,str) and re.fullmatch(r"openai/gpt-[a-z0-9.-]{1,60}",name)


def selected():
    try:
        value=marker().read_text().split()
        return value[1] if len(value)==2 and valid(value[1]) else MODEL
    except (OSError,UnicodeError):
        return MODEL


def pin():
    try:
        p=marker()
        s=p.lstat()
        if (stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==os.getuid()
                and not s.st_mode & 0o077 and s.st_size<=128):
            parts=p.read_text().split()
            if (len(parts)==1 or (len(parts)==2 and valid(parts[1]))) and re.fullmatch("[0-9a-f]{32}",parts[0]):
                return parts[0]
    except (OSError,UnicodeError):
        pass
    return ""


def infer(key,signal,repeated,category,signature,*,model=MODEL):
    require(valid(model),"invalid_model_config")
    import decision,discovery
    require(signal in decision.SIGNALS and type(repeated) is bool and
            category in (*discovery.KINDS,"application","other") and
            signature in discovery.SIGNATURES,"invalid_model_facts")
    require(bool(key),"model_credentials_unavailable")
    question=decision.SERVICE_QUESTION if signal.startswith("service_") else decision.QUESTION
    facts=f"Class: {category}. Signature: {signature}. "+decision.SIGNALS[signal]
    facts+=(" Repeated." if repeated else " Single.")
    schema=dict(type="object",additionalProperties=False,required=["choice"],
                properties=dict(choice=dict(type="string",enum=decision.choices(signal))))
    body=dict(model=model,stream=False,max_tokens=160,reasoning=dict(effort="none"),
              provider=dict(only=["openai"],allow_fallbacks=False,data_collection="deny"),
              messages=[dict(role="user",content=facts+" "+question)],
              response_format=dict(type="json_schema",json_schema=dict(name="classification",strict=True,schema=schema)))
    c=http.client.HTTPSConnection("openrouter.ai",timeout=4)
    try:
        c.request("POST","/api/v1/chat/completions",json.dumps(body),
                  {"Content-Type":"application/json","Authorization":"Bearer "+key})
        response=c.getresponse()
        require(response.status==200,"byok_http_"+str(response.status))
        data=json.loads(response.read(65536))
    finally:
        c.close()
    require(data.get("provider")=="OpenAI" and data.get("model")==model and
            data.get("usage",{}).get("is_byok") is True,"byok_unconfirmed")
    answer,=data["choices"]
    result=json.loads(answer["message"]["content"])
    require(answer["finish_reason"]=="stop" and set(result)=={"choice"} and
            result["choice"] in decision.choices(signal),"invalid_model_reply")
    return result["choice"]


def helper(fields):
    """Runs in the existing isolated Hermes interpreter."""
    from hermes_cli.env_loader import load_hermes_dotenv
    from agent.secret_scope import get_secret
    load_hermes_dotenv()
    key=get_secret("OPENROUTER_API_KEY","")
    require(key,"model_credentials_unavailable")
    testing=len(fields)==2 and fields[0]=="byok-test"
    model=fields[1] if testing else selected()
    require(valid(model),"invalid_model_config")
    expected=digest(NAME+model+key)
    if testing:
        # Only a synthetic request can enroll an owner-confirmed workspace.
        infer(key,"service_registry",False,"developer","verified",model=model)
        print("verified",expected)
        return 0
    require(pin()==expected,"byok_unconfirmed")
    try:
        answer=infer(key,*fields[1:],model=model)
    except Problem as exc:
        if str(exc)=="byok_unconfirmed":
            marker().unlink(missing_ok=True)
        raise
    print("choice",answer)
    return 0


def call(fields):
    import triage
    python=Path.home()/".hermes/hermes-agent/venv/bin/python"
    return triage.run([python,"-I","-B",Path(sys.argv[0]).absolute(),"_model"],
                      json.dumps(fields),6)


def configure(enable,model=MODEL):
    import recovery,monitor,re
    from common import emit
    recovery.installed()
    require(valid(model),"invalid_model_config")
    if enable:
        response=call(["byok-test",model])
        require(re.fullmatch("verified [0-9a-f]{32,64}",response),"byok_unconfirmed")
        monitor.atomic(marker(),response.split()[1]+" "+model)
    else:
        marker().unlink(missing_ok=True)
    emit(kind="byok_settings",active=bool(pin()),provider="openai",model=model)


def fallback(cfg,signal,repeated,category,signature,model,vote,trace):
    import decision,triage
    issues=trace.get("issues","")
    if (vote!="failed" or model!="unavailable" or not cfg.get("apple")
            or cfg.get("policy",preferences.DEFAULTS)["fallback"]!="enrolled" or cfg["decision"].get("model")!="auto"
            or not issues.endswith(",local/unavailable")
            or issues.split(",")[0].split("/")[-1] not in decision.TRANSPORT_FAILURES
            or not pin() or cfg!=triage.settings()):
        return model,vote
    start=time.monotonic()
    answer=call(["byok",signal,repeated,category,signature])
    trace["elapsed_ms"]+=round((time.monotonic()-start)*1000)
    if answer in ("choice "+x for x in decision.choices(signal)) and pin():
        return NAME,answer.split()[1]
    trace["issues"]+=",byok/unconfirmed"
    return model,vote
