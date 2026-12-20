"""Infer what an agent does with a response. Never import or execute project code."""
import ast
import hashlib
import re
from urllib.parse import urlsplit

from eligibility import require, TRACKING

# All outbound model facts are selected from these closed vocabularies.
USES = {
    "extract": ("구조화 데이터 추출", "extracting structured fields from the response"),
    "check": ("응답 내용 검증", "checking the response content against a condition"),
    "measure": ("응답 데이터 집계", "measuring or aggregating the response body"),
    "read": ("자료 읽기", "reading the returned content for output"),
    "partition": ("구분자별 항목 집계", "counting delimited items in the response"),
}
SOURCES = {
    "structured": "a structured data endpoint",
    "file": "a file resource",
    "page": "a web resource",
}


QUESTION = ("Does this exact HTTPS request provide a necessary, normal input to the observed agent task? "
            "Choose expected for a clear functional dependency. Choose review for unrelated, optional, "
            "suspicious or ambiguous traffic, or when the shared scope is unjustified. "
            "Judge the task relationship, without assuming the server is trustworthy.")


def compact(signal):
    # The local Swift classifier accepts fewer than 300 characters.
    _,_,use,source,*goal=signal.split("_")
    if goal:
        import instructions
        return ("Signed agent task matches the user's request to "+instructions.GOALS[goal[0]]+". "
                +USES[use][1].capitalize()+" from "+SOURCES[source]+". "
                "Exact HTTPS GET. No query or body. Shared interpreter grant.")
    return ("Signed agent task is "+USES[use][1]+" from "+SOURCES[source]+". "
            "Exact GET feeds result. HTTPS 443. No query, auth or body reported. "
            "Unknown operator. Shared interpreter grant. Is it necessary?")


def signals():
    base={"service_input_"+use+"_"+source:
            "A signed coding agent is "+description+" from "+kind+". "
            "The exact destination is a literal input of the running job. "
            "Local data-flow analysis links this GET to the job's output or assertion. "
            "The target and request match the signed agent's verified runtime and same-process firewall deny on HTTPS 443. "
            "There is no match to the local tracking, private destination or shared-host exclusions. "
            "No query, credentials or body in the request evidence. "
            "Site ownership is not established by this evidence. A grant covers all scripts on this interpreter for that host and port. "
            "Assess whether this input is necessary and normal for the observed operation."
            for use,(_,description) in USES.items() for source,kind in SOURCES.items()}
    import instructions
    enriched={key+"_"+goal:"The active user instruction was compared locally with the live request. "
              "The requested goal is to "+meaning+". "+facts
              for key,facts in base.items() for goal,meaning in instructions.GOALS.items()}
    return {**base,**enriched}


def source_kind(path):
    if re.search(r"(?i)\.(json|xml|csv|tsv|rss|atom)$|^/(api|v[0-9]+)/",path):
        return "structured"
    if "." in path.split("/")[-1] and not path.lower().endswith((".htm",".html")):
        return "file"
    return "page"


def valid(host,path):
    import service_policy
    return (isinstance(host,str) and isinstance(path,str) and service_policy.host_ok(host)
            and re.fullmatch(r"/[A-Za-z0-9./_-]{0,180}",path)
            and not path.startswith("//") and ".." not in path and not TRACKING.search(path.replace("/","."))
            and not re.search(r"(?i)token|secret|auth|password|webhook|login|credential|[a-z0-9_-]{28}",path)
            and service_policy.exact_url("https://"+host+path,host))


def fingerprint(host,path):
    return hashlib.sha256((host+"\n"+path).encode("ascii")).hexdigest()[:24]


def analyze(code,host,site):
    """Trace one actual GET through straight-line code and bounded literal loops.

    site is (line, request digest) from the live interpreter. Without a socket,
    require exactly one direct request in the entire program. An ignored read,
    a different return value, or unresolved control flow supplies no evidence.
    """
    tree=ast.parse(code.decode("utf-8-sig") if isinstance(code,bytes) else code)
    require(sum(1 for _ in ast.walk(tree))<=4096,"large_job")
    forbidden=(ast.NamedExpr,ast.Lambda,ast.ListComp,ast.DictComp,ast.SetComp,ast.GeneratorExp,
               ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef,ast.If,ast.IfExp,ast.While,
               ast.Break,ast.Continue,ast.Raise,ast.Delete,ast.Match,ast.BoolOp)
    for node in ast.walk(tree):
        require(not isinstance(node,forbidden),"ambiguous_control_flow")
        if isinstance(node,ast.Call):
            func=ast.unparse(node.func)
            require(func.split(".")[-1] not in ("exec","eval","exit","quit","_exit","__import__",
                    "system","Popen","post","put","patch","send","sendall","write","write_bytes",
                    "write_text","setattr","getattr","globals","locals","compile","run","connect"),
                    "unverified_side_effect")
            if not site:
                require(func.split(".")[-1] in ("urlopen","get","print","read","decode","lower","strip",
                        "len","json","loads","load","startswith","endswith","split","splitlines"),
                        "ambiguous_client")
    imports={}
    # For clients without the live adapter, do not infer the active request
    # from one of several calls or from an unobserved handler.
    if not site:
        require(not any(isinstance(n,(ast.Try,ast.For)) for n in ast.walk(tree)),"requires_live_site")
        network=[n for n in ast.walk(tree) if isinstance(n,ast.Call)
                 and ast.unparse(n.func).split(".")[-1] in ("get","urlopen")]
        require(len(network)==1,"ambiguous_client")
    hits=[]
    calls=0
    steps=0

    def literal(node,env):
        if isinstance(node,ast.Name):
            return env.get(node.id)
        if isinstance(node,ast.Constant):
            return node.value
        if isinstance(node,(ast.List,ast.Tuple)):
            return tuple(literal(n,env) for n in node.elts)
        return None

    def request(node,target,path):
        nonlocal calls
        calls+=1
        require(valid(target,path),"unsafe_input")
        if target!=host or (site and site!=(node.lineno,fingerprint(target,path))):
            return None
        hits.append([source_kind(path),None])
        return len(hits)-1

    def effect(expr,values):
        # Only propagate through known, unconditional consumers. A status code
        # or a mention of a response in a dormant branch is not a body read.
        if isinstance(expr,ast.Name):
            return values.get(expr.id)
        if isinstance(expr,ast.Subscript):
            value=effect(expr.value,values)
            if value and value[1] in USES:
                return value
        if isinstance(expr,(ast.Compare,ast.BinOp,ast.JoinedStr,ast.FormattedValue)):
            if isinstance(expr,ast.Compare) and len(expr.ops)!=1:
                return None
            for child in ast.iter_child_nodes(expr):
                value=effect(child,values)
                if value and value[1] in USES:
                    return (value[0],"check") if isinstance(expr,ast.Compare) else value
        if isinstance(expr,ast.Call):
            if isinstance(expr.func,ast.Attribute):
                parent=effect(expr.func.value,values)
                name=expr.func.attr
                if parent:
                    key,kind=parent
                    if kind=="response" and name in ("read","readline","json"):
                        return key,"extract" if name=="json" else "read"
                    if kind in USES and name in ("split","splitlines") and (not expr.args or isinstance(expr.args[0],ast.Constant)):
                        return key,"parts"
                    if kind in USES and name in ("decode","lower","strip","get","upper"):
                        return parent
                    if kind in USES and name in ("startswith","endswith","find","count"):
                        return key,"check"
            fn=ast.unparse(expr.func)
            if expr.args:
                inp=effect(expr.args[0],values)
                if inp and inp[1] in (*USES,"response","parts"):
                    if imports.get(fn,fn) in ("json.loads","json.load","csv.reader","csv.DictReader","xml.etree.ElementTree.fromstring"):
                        return inp[0],"extract"
                    if inp[1] in (*USES,"parts") and fn in ("len","sum","min","max"):
                        return inp[0],"partition" if fn=="len" and inp[1]=="parts" else "measure"
        return None

    def block(stmts,env,values,connections,loops=0):
        nonlocal steps
        for st in stmts:
            steps+=1
            require(steps<=2048,"complex_job")
            if isinstance(st,(ast.Import,ast.ImportFrom)):
                require(not loops and not getattr(st,"level",0),"ambiguous_import")
                for alias in st.names:
                    require(alias.name!="*" and alias.asname!="print","shadowed_import")
                    module=(st.module+"." if isinstance(st,ast.ImportFrom) else "")+alias.name
                    name=alias.asname or alias.name.split(".")[0]
                    require(name not in values and name not in connections,"shadowed_input")
                    imports[name]=module if alias.asname or isinstance(st,ast.ImportFrom) else name
                continue
            if isinstance(st,ast.For):
                rows=literal(st.iter,env)
                require(not loops and not st.orelse and isinstance(rows,tuple) and 0<len(rows)<=32,"dynamic_iteration")
                for row in rows:
                    targets=[st.target] if isinstance(st.target,ast.Name) else st.target.elts
                    fields=(row,) if isinstance(st.target,ast.Name) else row
                    require(isinstance(fields,tuple) and len(fields)==len(targets),"ambiguous_row")
                    local=env.copy()
                    for field,target in zip(fields,targets):
                        require(isinstance(target,ast.Name) and target.id not in imports,"invalid_field")
                        local[target.id]=field
                    block(st.body,local,{}, {},1)
                # A loop can rebind names from the outer scope.
                env.clear()
                connections.clear()
                values.clear()
                continue
            if isinstance(st,ast.Try):
                require(not st.orelse and not any(isinstance(n,(ast.Assign,ast.Import,ast.ImportFrom))
                        for branch in st.handlers for n in ast.walk(branch)),"ambiguous_try")
                block(st.body,env,values,connections,loops)
                env.clear()
                connections.clear()
                values.clear()
                continue
            name=None
            if isinstance(st,ast.With):
                require(len(st.items)==1 and isinstance(st.items[0].optional_vars,ast.Name),"ambiguous_with")
                name=st.items[0].optional_vars.id
                expr=st.items[0].context_expr
            elif isinstance(st,ast.Assign):
                require(len(st.targets)==1 and isinstance(st.targets[0],ast.Name),"ambiguous_assignment")
                name=st.targets[0].id
                expr=st.value
            elif isinstance(st,ast.Expr):
                expr=st.value
            elif isinstance(st,ast.Assert):
                expr=st.test
            else:
                raise ValueError("unsupported_control_flow")
            require(name not in imports and name!="print","shadowed_binding")
            value=effect(expr,values)
            const=literal(expr,env)
            conn=None
            if isinstance(expr,ast.Call):
                fn=ast.unparse(expr.func)
                base,sep,tail=fn.partition(".")
                func=imports.get(base,"")+sep+tail
                args=expr.args
                if func=="http.client.HTTPSConnection":
                    require(len(args)==1 and all(k.arg=="timeout" for k in expr.keywords),"nonstandard_client")
                    conn=(literal(args[0],env),None)
                elif func in ("urllib.request.urlopen","requests.get"):
                    require(len(args)==1 and all(k.arg=="timeout" and isinstance(k.value,ast.Constant)
                            and type(k.value.value) in (float,int) for k in expr.keywords),"nonstandard_get")
                    url=literal(args[0],env)
                    require(isinstance(url,str) and url.isascii(),"dynamic_url")
                    u=urlsplit(url)
                    require(url=="https://"+u.netloc+u.path,"ambiguous_url")
                    key=request(expr,u.netloc,u.path or "/")
                    value=(key,"response") if key is not None else None
                elif base in connections and tail=="request":
                    require(site and len(args)==2 and literal(args[0],env)=="GET"
                            and all(k.arg=="headers" for k in expr.keywords),"nonstandard_request")
                    target,_=connections[base]
                    connections[base]=(target,request(expr,target,literal(args[1],env)))
                elif base in connections and tail=="getresponse":
                    key=connections[base][1]
                    value=(key,"response") if key is not None else None
                elif fn=="print" and isinstance(st,ast.Expr) and all(k.arg in ("flush","sep","end") for k in expr.keywords):
                    for arg in args:
                        used=effect(arg,values)
                        if used and used[1] in USES:
                            hits[used[0]][1]=used[1]
            if isinstance(st,ast.Assert) and value and value[1] in USES:
                hits[value[0]][1]="check"
            if name:
                env[name]=const
                values[name]=value
                connections.pop(name,None)
                if conn:
                    connections[name]=conn
            if isinstance(st,ast.With):
                block(st.body,env,values,connections,loops)
    block(tree.body,{}, {}, {})
    require(len(hits)==1 and hits[0][1] and (site or calls==1),"unproven_result")
    source,use=hits[0]
    return "service_input_"+use+"_"+source,USES[use][0]
