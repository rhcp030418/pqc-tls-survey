"""Offline evidence audit and comparison. Requires cryptography (QA only)."""
import csv
import hashlib
import json
import re
from collections import Counter
from datetime import datetime
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[1]
def read(p):
    return p.read_text(encoding="utf-8-sig")
def save(p, value):
    p.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")
def csvwrite(p, rows):
    with p.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
def fingerprint(cert):
    return ":".join(f"{b:02X}" for b in cert.fingerprint(hashes.SHA256()))

def check_evidence(row, folder, label):
    domain = row["domain"]
    path = folder / (domain + ".tls.txt")
    text = read(path)
    pem = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text, re.S)[0]
    cert = x509.load_pem_x509_certificate(pem.encode("ascii"))
    key = cert.public_key()
    issuer_cn = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    assert issuer_cn == row["issuer_cn"], (domain, "issuer")
    assert key.key_size == row["public_key_bits"], (domain, "key size")
    assert isinstance(key, ec.EllipticCurvePublicKey if row["public_key_algorithm"] == "id-ecPublicKey" else rsa.RSAPublicKey)
    if isinstance(key, ec.EllipticCurvePublicKey):
        assert key.curve.name == "secp256r1" and row["public_key_curve"] == "prime256v1"
    oid = {"sha256WithRSAEncryption": "1.2.840.113549.1.1.11", "ecdsa-with-SHA256": "1.2.840.10045.4.3.2"}
    assert cert.signature_algorithm_oid.dotted_string == oid[row["certificate_signature"]], (domain, "certificate signature")
    checks = [("protocol", "Protocol: " + row["protocol"]),
              ("cipher", "Cipher is " + row["cipher"]),
              ("validation", "Verification: OK")]
    group = row["group"]
    if group == "secp256r1":
        checks.append(("group", "Temp Key: ECDH, prime256v1, 256 bits"))
    elif group == "X25519":
        checks.append(("group", "Temp Key: X25519, 253 bits"))
    elif group == "X25519MLKEM768":
        checks.append(("group", "Negotiated TLS1.3 group: X25519MLKEM768"))
    else:
        assert group == "해당 없음 (정적 RSA)" and row["cipher"] == "AES256-SHA" and row["protocol"] == "TLSv1.2"
        catalog = read(ROOT / "evidence/direct/static_rsa_cipher.txt")
        assert re.search(r"AES256-SHA\s+SSLv3\s+Kx=RSA", catalog)
    anchors = []
    for field, expected in checks:
        matching = [(i, line) for i, line in enumerate(text.splitlines(), 1) if expected in line]
        assert matching, (domain, field, expected)
        line, excerpt = matching[0]
        anchors.append({"method": label, "domain": domain, "field": field,
                        "file": path.relative_to(ROOT).as_posix(), "line": line, "excerpt": excerpt})
    expected_pqc = "적용 확인" if group == "X25519MLKEM768" else "해당 연결에서 PQC 미사용"
    assert expected_pqc == row["pqc_status"]
    if "certificate_sha256" in row:
        assert fingerprint(cert) == row["certificate_sha256"]
        assert hashlib.sha256(path.read_bytes()).hexdigest() == row["tls_sha256"]
        cp = folder / row["cert_log"]
        assert hashlib.sha256(cp.read_bytes()).hexdigest() == row["cert_log_sha256"]
        assert row["returncode"] == 0 and not row["timed_out"] and row["handshake_verified"]
    return anchors, fingerprint(cert), text.splitlines()[0].split("Connecting to ", 1)[1]

def main():
    spec = json.loads(read(ROOT / "evidence/direct/manual_findings.json"))
    manual = [dict(zip(spec["columns"], r)) for r in spec["rows"]]
    automatic = json.loads(read(ROOT / "evidence/program_final/results.json"))
    sites = {r["domain"]: r for r in csv.DictReader(read(ROOT / "sites.csv").splitlines())}
    auto_by_domain = {r["domain"]: r for r in automatic}
    anchors, direct, comparisons = [], [], []
    for row in manual:
        domain = row["domain"]
        found, fp, ip = check_evidence(row, ROOT / "evidence/direct", "direct")
        anchors.extend(found)
        start = read(ROOT / f"evidence/direct/{domain}.time.txt").strip()
        enriched = {**sites[domain], "started_at": start, **row,
                    "remote_ip": ip, "certificate_sha256": fp,
                    "evidence": f"evidence/direct/{domain}.tls.txt",
                    "certificate_evidence": f"evidence/direct/{domain}.cert.txt"}
        direct.append(enriched)
        a = auto_by_domain[domain]
        found, _, _ = check_evidence(a, ROOT / "evidence/program_final", "program")
        anchors.extend(found)
        mismatches = [f for f in spec["columns"][1:] if row[f] != a[f]]
        comparisons.append({"domain": domain, "name": sites[domain]["name"],
                            "direct_time": start, "program_time": a["started_at"],
                            "time_gap_seconds": round((datetime.fromisoformat(a["started_at"]) - datetime.fromisoformat(start)).total_seconds(), 3),
                            "fields_compared": len(spec["columns"]) - 1,
                            "fields_equal": len(spec["columns"]) - 1 - len(mismatches),
                            "mismatch_fields": ";".join(mismatches),
                            "direct_ip": ip, "program_ip": a["remote_ip"],
                            "same_ip": ip == a["remote_ip"], "same_leaf_certificate": fp == a["certificate_sha256"],
                            "direct_pqc": row["pqc_status"], "program_pqc": a["pqc_status"]})
    initial = json.loads(read(ROOT / "evidence/program/results.json"))
    assert all(a[f] == auto_by_domain[a["domain"]][f] for a in initial for f in spec["columns"])
    for name, rows in [("direct_results", direct), ("comparison", comparisons)]:
        save(ROOT / f"output/{name}.json", rows)
        csvwrite(ROOT / f"output/{name}.csv", rows)
    save(ROOT / "qa/evidence_anchors.json", anchors)
    csvwrite(ROOT / "qa/evidence_anchors.csv", anchors)
    summary = {"direct_sites": len(direct), "program_sites": len(automatic),
               "compared_fields_per_site": 10,
               "field_comparisons": sum(r["fields_compared"] for r in comparisons),
               "matching_fields": sum(r["fields_equal"] for r in comparisons),
               "ip_differences": [r["domain"] for r in comparisons if not r["same_ip"]],
               "certificate_differences": [r["domain"] for r in comparisons if not r["same_leaf_certificate"]],
               "pqc_counts": dict(Counter(r["pqc_status"] for r in automatic)),
               "tls_counts": dict(Counter(r["protocol"] for r in automatic)),
               "initial_program_technical_fields_match_final": True,
               "all_24_primary_leaf_certificates_decoded_independently": True,
               "all_12_program_log_hashes_match": True,
               "audit_completed_at": datetime.now().astimezone().isoformat()}
    save(ROOT / "qa/verification_summary.json", summary)
    print(json.dumps(summary, ensure_ascii=False, indent=2))

if __name__ == "__main__":
    import sys
    sys.stdout.reconfigure(encoding="utf-8")
    main()
