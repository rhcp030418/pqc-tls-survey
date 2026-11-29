"""Run the six certificate-verified TLS handshakes specified on page 21."""
import argparse
import csv
from datetime import datetime, timezone, timedelta
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import shutil
import socket
import subprocess

from cryptography import x509
from cryptography.hazmat.primitives import hashes

SITES = {"정부24":"www.gov.kr", "대한민국 정책브리핑":"www.korea.kr", "다음":"www.daum.net"}
GROUPS = {"A":"X25519MLKEM768:X25519:P-256:P-384", "B":"X25519MLKEM768"}
KST = timezone(timedelta(hours=9))
def now():
    return datetime.now(KST).isoformat(timespec="milliseconds")
def dump(path,obj):
    path.write_text(json.dumps(obj,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
def field(text, pattern):
    match=re.search(pattern,text,re.M)
    return match.group(1).strip() if match else ""
def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("output",type=Path)
    parser.add_argument("--root",type=Path,required=True)
    opt=parser.parse_args()
    root=opt.root.resolve()
    end=opt.output.resolve()
    end.mkdir(parents=True,exist_ok=False)
    ca="evidence/ca-bundle.pem"
    exe=shutil.which("openssl")
    baseline=json.loads((root/"evidence/program_final/run_metadata.json").read_bytes())
    exe_hash=hashlib.sha256(Path(exe).read_bytes()).hexdigest()
    ca_hash=hashlib.sha256((root/ca).read_bytes()).hexdigest()
    assert exe_hash==baseline["openssl_sha256"] and ca_hash==baseline["ca_sha256"]
    meta={"started_at":now(),"openssl_version":subprocess.check_output([exe,"version"],text=True).strip(),
          "openssl_sha256":exe_hash,"ca_file":ca,"ca_sha256":ca_hash,"timeout_seconds":20,
          "conditions":GROUPS,"pinned_ipv4":{},"connections":[]}
    results=[]
    for name,domain in SITES.items():
        records=socket.getaddrinfo(domain,443,type=socket.SOCK_STREAM,family=socket.AF_INET)
        ip=records[0][4][0]
        assert ipaddress.ip_address(ip).is_global
        meta["pinned_ipv4"][domain]=ip
        for condition,groups in GROUPS.items():
            args=["s_client","-4","-connect",f"{ip}:443","-servername",domain,"-verify_hostname",domain,
                  "-CAfile",ca,"-no-CApath","-no-CAstore","-verify_return_error","-tls1_3","-groups",groups,"-no_ign_eof"]
            start=now()
            try:
                p=subprocess.run([exe,*args],input=b"",stdout=subprocess.PIPE,stderr=subprocess.STDOUT,cwd=root,timeout=20)
                raw=p.stdout;ret=p.returncode
            except subprocess.TimeoutExpired as err:
                raw=err.stdout or b"";ret=None
            stop=now();tls=raw.decode("utf-8","replace")
            checked="Verification: OK" in tls.splitlines() and bool(re.search(r"(?m)^\s*Verify return code: 0 \(ok\)",tls))
            protocol=field(tls,r"^\s*Protocol\s*:\s*(\S+)")
            cipher=field(tls,r"^New,.*?Cipher is (\S+)")
            group=field(tls,r"^Negotiated TLS1\.3 group:\s*(\S+)") or field(tls,r"^(?:Peer|Server) Temp Key:\s*([^,]+)")
            if group=="ECDH":
                group=field(tls,r"^(?:Peer|Server) Temp Key:\s*ECDH,\s*([^,]+)")
            pem=re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",tls,re.S)
            leaf=""
            if pem:
                leaf=x509.load_pem_x509_certificate(pem[0].encode()).fingerprint(hashes.SHA256()).hex()
                (end/f"{domain}.{condition}.leaf.pem").write_bytes((pem[0].replace("\r","")+"\n").encode())
            alert=field(tls,r"SSL alert number (\d+)")
            ok=ret==0 and checked and protocol=="TLSv1.3" and bool(group and leaf and cipher and cipher!="(NONE)")
            status="verified" if ok else "timeout" if ret is None else "handshake_failed" if ret!=0 else "inconclusive"
            # Persist only the public peer/negotiation lines and a bounded diagnostic.
            evidence=[]
            for line in tls.splitlines():
                s=line.strip()
                if re.fullmatch(r"(?:Connecting to [\d.]+|New, [A-Za-z0-9.]+, Cipher is [A-Za-z0-9_()-]+|Protocol\s*:\s*[A-Za-z0-9.]+|Cipher\s*:\s*[A-Za-z0-9_()-]+|(?:Peer|Server) Temp Key: [A-Za-z0-9 ,.+_-]+|Negotiated TLS1\.3 group: [A-Za-z0-9_-]+|Verification: OK|Verify return code: \d+ \([A-Za-z .-]+\)|no peer certificate available|SSL handshake has read \d+ bytes and written \d+ bytes|SSL alert number \d+)",s):
                    evidence.append(s)
                elif "SSL alert number " in s and alert:
                    msg=field(s,r"(?:SSL routines:[^:]*:)([^:]+):")
                    evidence.append(f"{msg or 'TLS alert'} (SSL alert number {alert})")
                elif re.search(r"(?i)unexpected eof while reading|connection reset by peer|connect:errno=\d+|certificate verify failed",s):
                    evidence.append(re.search(r"(?i)unexpected eof while reading|connection reset by peer|connect:errno=\d+|certificate verify failed",s)[0])
            log=f"{domain}.{condition}.txt"
            (end/log).write_text("\n".join(evidence)+"\n",encoding="utf-8")
            row={"site":name,"domain":domain,"condition":condition,"ip":ip,"start_kst":start,"end_kst":stop,
                 "offered_groups":groups,"status":status,"protocol":protocol if ok else "",
                 "cipher":cipher if ok else "","group":group if ok else "","leaf_sha256":leaf,
                 "alert":alert,"exit_code":ret,"log":log}
            meta["connections"].append({"domain":domain,"condition":condition,"argv":["openssl",*args]})
            results.append(row)
            print(domain,condition,status,row["protocol"],row["group"],"alert",alert,flush=True)
            dump(end/"run.json",meta)
            with (end/"results.csv").open("w",encoding="utf-8-sig",newline="") as f:
                writer=csv.DictWriter(f,fieldnames=list(row));writer.writeheader();writer.writerows(results)
    meta["ended_at"]=now();dump(end/"run.json",meta)
if __name__=="__main__":
    main()
