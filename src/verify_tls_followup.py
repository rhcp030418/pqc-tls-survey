"""Cross-check the six November 30 handshakes using saved evidence only."""
import csv
from datetime import datetime
import hashlib
import json
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes


ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "evidence/followup_20261130"


def verify():
    meta = json.loads((EVIDENCE / "run.json").read_text(encoding="utf-8"))
    baseline = json.loads((ROOT / "evidence/program_final/run_metadata.json").read_text(encoding="utf-8"))
    assert meta["openssl_sha256"] == baseline["openssl_sha256"]
    assert meta["ca_sha256"] == baseline["ca_sha256"] == hashlib.sha256((ROOT / meta["ca_file"]).read_bytes()).hexdigest()
    with (EVIDENCE / "results.csv").open(encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    domains = {"www.gov.kr", "www.korea.kr", "www.daum.net"}
    pairs = {(r["domain"], r["condition"]): r for r in rows}
    commands = {(r["domain"], r["condition"]):r["argv"] for r in meta["connections"]}
    expected = {(d,c) for d in domains for c in ("A","B")}
    assert len(rows) == len(meta["connections"]) == 6 and set(pairs) == set(commands) == expected
    for domain in sorted(domains):
        control = pairs[domain, "A"]
        hybrid = pairs[domain, "B"]
        assert control["ip"] == hybrid["ip"] == meta["pinned_ipv4"][domain]
        assert datetime.fromisoformat(control["end_kst"]) <= datetime.fromisoformat(hybrid["start_kst"])
        for record in (control, hybrid):
            c = record["condition"]
            groups = baseline["groups_offered"] if c == "A" else "X25519MLKEM768"
            assert record["offered_groups"] == groups == meta["conditions"][c]
            cmd = commands[domain,c]
            assert cmd == ["openssl","s_client","-4","-connect",record["ip"]+":443","-servername",domain,
                           "-verify_hostname",domain,"-CAfile",meta["ca_file"],"-no-CApath","-no-CAstore",
                           "-verify_return_error","-tls1_3","-groups",groups,"-no_ign_eof"]
            assert record["log"] == f"{domain}.{c}.txt"
        a = (EVIDENCE / control["log"]).read_text().splitlines()
        b = (EVIDENCE / hybrid["log"]).read_text().splitlines()
        assert "Connecting to "+control["ip"] in a and "Connecting to "+control["ip"] in b
        assert control["exit_code"] == "0" and control["status"] == "verified"
        assert "Verification: OK" in a and "Verify return code: 0 (ok)" in a
        assert control["protocol"] == "TLSv1.3" and control["group"] == "X25519"
        assert "New, TLSv1.3, Cipher is "+control["cipher"] in a and "Peer Temp Key: X25519, 253 bits" in a
        cert = x509.load_pem_x509_certificate((EVIDENCE / f"{domain}.A.leaf.pem").read_bytes())
        assert cert.fingerprint(hashes.SHA256()).hex() == control["leaf_sha256"]
        assert hybrid["status"] == "handshake_failed" and hybrid["exit_code"] == "1"
        assert not any(hybrid[k] for k in ("protocol","cipher","group","leaf_sha256"))
        assert "no peer certificate available" in b
        if domain == "www.daum.net":
            assert hybrid["alert"] == "40" and any("SSL alert number 40" in line for line in b)
        else:
            assert not hybrid["alert"] and "unexpected eof while reading" in b
            assert any("has read 0 bytes" in line for line in b)
        print(f"{domain}: A verified X25519, B incomplete ({'alert 40' if hybrid['alert'] else 'EOF'})")
    print("Verified 3 paired comparisons (6 handshakes).")


if __name__ == "__main__":
    verify()
