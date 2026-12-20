"""Offline Homebrew/core bottle verification. Never run the candidate program."""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import plistlib
import re
import stat
import subprocess
import tarfile
import tempfile
import time

from common import Problem
from eligibility import require

PREFIX=Path("/opt/homebrew")
CELLAR=PREFIX/"Cellar"
CACHE=Path.home()/"Library/Caches/Homebrew"
LIB=PREFIX/"Library/Homebrew"
PIN="ef2d2c9e0219d485df9f07fff7b037feadc36c93085be9ffefb1390f31a3de1d"
TAG="arm64_golden_gate"
ENV={"PATH":"/usr/bin:/bin","LC_ALL":"C"}
MAX=512*1024**2


def regular(p,limit=MAX):
    st=p.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_size<=limit and not st.st_mode & 0o022
            and p.resolve(strict=True)==p,"unsafe_file")
    with p.open("rb") as f:
        raw=f.read(st.st_size+1)
        require(len(raw)==st.st_size and p.stat().st_ino==st.st_ino,"file_changed")
    return raw


def command(args,stdin=b""):
    result=subprocess.run(args,input=stdin,env=ENV,cwd="/",capture_output=True,timeout=15)
    require(result.returncode==0,"verification_failed")
    return result.stdout


def catalog():
    path=CACHE/"api/internal"/f"packages.{TAG}.jws.json"
    data=json.loads(regular(path,64*1024**2))
    key=regular(LIB/"api/homebrew-1.pem",8192)
    require(hashlib.sha256(key).hexdigest()==PIN,"untrusted_key")
    sigs=[s for s in data["signatures"] if s["header"]["kid"]=="homebrew-1"]
    require(len(sigs)==1,"catalog_signature")
    sig=sigs[0]
    header=sig["protected"]
    require(json.loads(base64.urlsafe_b64decode(header+"==="))==
            {"alg":"PS512","b64":False,"crit":["b64"]},"catalog_algorithm")
    with tempfile.TemporaryDirectory() as d:
        k,s=Path(d)/"key",Path(d)/"sig"
        k.write_bytes(key)
        s.write_bytes(base64.urlsafe_b64decode(sig["signature"]+"==="))
        verified=command(["/usr/bin/openssl","dgst","-sha512","-verify",k,"-signature",s,
                          "-sigopt","rsa_padding_mode:pss","-sigopt","rsa_pss_saltlen:64",
                          "-sigopt","rsa_mgf1_md:sha512"],(header+"."+data["payload"]).encode())
        require(verified.strip()==b"Verified OK","catalog_signature")
    signed=json.loads(data["payload"])
    meta=signed["metadata"]
    require(meta["bottle_tag"]==TAG and -300<=time.time()-meta["generated_at"]<7*86400,"catalog_stale")
    return signed["formulae"]


def version(value):
    require(re.fullmatch(r"[0-9]+(?:[.][0-9]+){1,4}(?:_[0-9]+)?",value),"unsupported_version")
    stable,_,revision=value.partition("_")
    return tuple(map(int,stable.split("."))),int(revision or 0)


def current(name):
    require(re.fullmatch(r"[a-z0-9][a-z0-9+@._-]{0,62}",name),"invalid_formula")
    opt=PREFIX/"opt"/name
    require(opt.is_symlink(),"missing_opt")
    keg=opt.resolve(strict=True)
    require(keg.parent==CELLAR/name and keg.is_dir(),"invalid_opt")
    version(keg.name)
    return keg


def receipt(keg):
    j=json.loads(regular(keg/"INSTALL_RECEIPT.json",4*1024**2))
    require(j["source"]["tap"]=="homebrew/core" and j["source"]["spec"]=="stable"
            and j["arch"]=="arm64" and j["poured_from_bottle"] is True and j["built_as_bottle"] is True
            and j["source"]["versions"]["stable"]==keg.name.split("_")[0]
            and type(j["time"]) is int and 0<j["time"]<=time.time()+60,"unsupported_receipt")
    return j["time"]


# Use Homebrew's Mach-O library on an authenticated *temporary* copy only.
# Reproduce standard Apple Silicon relocation and compare the complete bytes.
RELOCATE="""require 'macho'
f=ARGV.fetch(0)
bin=MachO.open(f)
fix=->(s){s.gsub('@@HOMEBREW_PREFIX@@','/opt/homebrew').gsub('@@HOMEBREW_CELLAR@@','/opt/homebrew/Cellar')}
bin.linked_dylibs.each{|s| bin.change_install_name(s,fix[s]) if s!=fix[s]}
bin.rpaths.each{|s| bin.change_rpath(s,fix[s]) if s!=fix[s]}
bin.write!
MachO.codesign! f
"""


def relocate(raw,name):
    require(b"@@HOMEBREW_" in raw and re.fullmatch(r"[a-zA-Z0-9_.+-]+",name),"binary_mismatch")
    vendor=LIB/"vendor"
    libs=list(vendor.glob("bundle/ruby/*/gems/ruby-macho-*/lib"))
    ruby=(vendor/"portable-ruby/current/bin/ruby").resolve(strict=True)
    require(len(libs)==1 and libs[0].resolve()==libs[0] and ruby.is_relative_to(vendor/"portable-ruby"),
            "unsupported_relocation")
    with tempfile.TemporaryDirectory() as d:
        p=Path(d)/name
        p.write_bytes(raw)
        command([ruby,"--disable-gems","-I",libs[0],"-e",RELOCATE,"--",p])
        return p.read_bytes()


def binary(path):
    if path.suffix==".app":
        info=path/"Contents/Info.plist"
        name=plistlib.loads(regular(info,2*1024**2))["CFBundleExecutable"]
        require(re.fullmatch(r"[a-zA-Z0-9_.+-]+",name) and name not in (".",".."),"unsafe_bundle")
        return path/"Contents/MacOS"/name
    return path


def verify(keg,paths,metadata,*,resources=()):
    name=keg.parent.name
    expected=metadata["stable_version"]
    if metadata.get("revision"):
        expected+="_"+str(metadata["revision"])
    require(keg.name==expected and current(name)==keg,"not_current_release")
    checksum=metadata["bottle_checksum"]
    require(re.fullmatch("[a-f0-9]{64}",checksum),"missing_checksum")
    files=list((CACHE/"downloads").glob(f"*--{name}--{expected}.{TAG}.bottle*.tar.gz"))
    require(1<=len(files)<=4,"missing_bottle")
    for f in files:
        blob=regular(f)
        if hashlib.sha256(blob).hexdigest()==checksum:
            break
    else:
        raise Problem("bottle_checksum")
    wanted={}
    for p in resources:
        require(p.is_relative_to(keg) and p.resolve(strict=True)==p,"invalid_resource")
        wanted[str(p.relative_to(CELLAR))]=(p,False)
    for p in paths:
        require(p.is_relative_to(keg) and p.resolve(strict=True)==p,"invalid_target")
        exe=binary(p)
        require(os.access(exe,os.X_OK),"not_executable")
        wanted[str(exe.relative_to(CELLAR))]=(exe,True)
        if p!=exe:
            info=p/"Contents/Info.plist"
            wanted[str(info.relative_to(CELLAR))]=(info,False)
    results={}
    with tarfile.open(fileobj=io.BytesIO(blob),mode="r|gz") as archive:
        for m in archive:
            if m.name not in wanted:
                continue
            dest,is_exe=wanted.pop(m.name)
            require(m.isfile() and 0<m.size<=MAX,"invalid_member")
            ref=archive.extractfile(m).read()
            actual=regular(dest)
            if ref!=actual and is_exe:
                ref=relocate(ref,dest.name)
            require(ref==actual,"installed_file_mismatch")
            if is_exe:
                # Validate the exact Mach-O separately from the surrounding .app.
                # These permissions are for paths, never signing identities.
                with tempfile.TemporaryDirectory() as d:
                    copy=Path(d)/dest.name
                    copy.write_bytes(ref)
                    command(["/usr/bin/codesign","--verify","--strict",copy])
                    detail=subprocess.run(["/usr/bin/codesign","-dvv",copy],env=ENV,
                                          capture_output=True,timeout=5)
                    require(detail.returncode==0 and b"Signature=adhoc" in detail.stderr.splitlines(),
                            "signing_identity_changed")
            if is_exe or dest in resources:
                results[dest]=hashlib.sha256(ref).hexdigest()
            if not wanted:
                break
    require(not wanted,"missing_member")
    return results
