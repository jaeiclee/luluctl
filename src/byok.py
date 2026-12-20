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
LUNA="openai/gpt-6-luna-decisions-20261006"
MIN_CONFIDENCE=0.85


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


def choice(key,model,facts,question,options):
    import math
    labels={"expected":"necessary and normal","review":"uncertain, optional, suspicious or unrelated",
            "notify":"a function may break","record":"confirmed optional telemetry only",
            "observe":"unidentified service"}
    payload=dict(model=model,state=facts,provider=dict(only=["openai"],allow_fallbacks=False,data_collection="deny"),
                 questions=dict(route=dict(type="choice",instructions=question,
                     criteria={name:labels[name] for name in options})))
    c=http.client.HTTPSConnection("openrouter.ai",timeout=4)
    try:
        c.request("POST","/api/v1/decisions",json.dumps(payload),
                  {"Content-Type":"application/json","Authorization":"Bearer "+key})
        response=c.getresponse()
        require(response.status==200,"byok_http_"+str(response.status))
        data=json.loads(response.read(65536))
    finally:
        c.close()
    require(data.get("provider")=="OpenAI" and data.get("model")==model and
            data.get("usage",{}).get("is_byok") is True,"byok_unconfirmed")
    answers=data.get("answers",{})
    require(set(answers)=={"route"},"invalid_model_reply")
    result=answers["route"]
    name=result.get("choice")
    probs=result.get("probabilities")
    require(result.get("type")=="choice" and name in options and isinstance(probs,dict)
            and set(probs)==set(options) and all(type(v) in (int,float) and math.isfinite(v) and 0<=v<=1
                for v in probs.values()) and abs(sum(probs.values())-1)<0.001
            and probs[name]==max(probs.values()),"invalid_model_reply")
    return name if probs[name]>=MIN_CONFIDENCE else None


def infer(key,signal,repeated,category,signature,*,model=MODEL,reason=False):
    require(valid(model),"invalid_model_config")
    import decision,discovery
    require(signal in decision.SIGNALS and type(repeated) is bool and
            category in (*discovery.KINDS,"application","other") and
            signature in discovery.SIGNATURES,"invalid_model_facts")
    require(bool(key),"model_credentials_unavailable")
    question=decision.question_for(signal)
    facts=f"Class: {category}. Signature: {signature}. "+decision.SIGNALS[signal]
    facts+=(" Repeated." if repeated else " Single.")
    if model==LUNA:
        result=choice(key,model,facts,question,decision.choices(signal))
        if result is not None:
            return result
        # Exactly one reasoning pass, only for a valid low-confidence answer.
        return infer(key,signal,repeated,category,signature,model=MODEL,reason=True)
    require("decisions" not in model,"invalid_model_config")
    schema=dict(type="object",additionalProperties=False,required=["choice"],
                properties=dict(choice=dict(type="string",enum=decision.choices(signal))))
    body=dict(model=model,stream=False,max_tokens=512 if reason else 160,reasoning=dict(effort="low" if reason else "none"),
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
    """Runs in the isolated CLI interpreter."""
    get_secret=os.environ.get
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
    python=sys.executable
    return triage.run([python,"-I","-B",Path(sys.argv[0]).absolute(),"_model"],
                      json.dumps(fields),10 if LUNA in fields or selected()==LUNA else 6)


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
