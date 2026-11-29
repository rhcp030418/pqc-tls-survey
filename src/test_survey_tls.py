"""Regression cases use saved actual logs; mutated cases are tests only."""
import unittest
import os
import re
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from survey_tls import parse_observation, catalog_from, read_sites

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "evidence/program_final"

class RegressionTests(unittest.TestCase):
    def load(self, domain):
        tls = (FOLDER / (domain + ".tls.txt")).read_text(encoding="utf-8")
        cert = (FOLDER / (domain + ".cert.txt")).read_text(encoding="utf-8")
        cat = catalog_from((FOLDER / "cipher_catalog.txt").read_text())
        return tls, cert, cat


    def test_shareable_log_matches_private_parse(self):
        from share_tls import shareable_tls
        # Fixture-only values verify that excluded fields never reach the saved log.
        tls, cert, catalog = self.load("www.naver.com")
        fixture = tls + "\n    Master-Key: AA55\n    Resumption PSK: AABB\n    TLS session ticket:\n    0000 - 01 02 03\n"
        share = shareable_tls(fixture.encode()).decode()
        self.assertEqual(len(fixture.splitlines()), len(share.splitlines()))
        for value in ("AA55", "AABB", "01 02 03", "TLS session ticket:"):
            self.assertNotIn(value, share)
        self.assertEqual(parse_observation(fixture, cert, catalog), parse_observation(share, cert, catalog))

    def test_real_hybrid(self):
        r = parse_observation(*self.load("www.naver.com"))
        self.assertEqual(r["pqc_status"], "적용 확인")
        self.assertEqual(r["certificate_pqc"], "관측 리프 인증서 서명에 PQC 미사용")

    def test_cipher_vintage_is_not_protocol(self):
        r = parse_observation(*self.load("www.hometax.go.kr"))
        self.assertEqual(r["protocol"], "TLSv1.2")
        self.assertEqual(r["key_exchange"], "RSA")
        self.assertEqual(r["group"], "해당 없음 (정적 RSA)")

    def test_failed_connection_cannot_confirm_pqc(self):
        self.assertEqual(parse_observation(*self.load("www.naver.com"), returncode=1)["pqc_status"], "확인 불가")

    def test_timeout_cannot_confirm_pqc(self):
        self.assertEqual(parse_observation(*self.load("www.naver.com"), timed_out=True)["pqc_status"], "확인 불가")

    def test_missing_group_cannot_use_tls13_as_proof(self):
        t, c, cat = self.load("www.naver.com")
        t = t.replace("Negotiated TLS1.3 group: X25519MLKEM768", "")
        self.assertEqual(parse_observation(t, c, cat)["pqc_status"], "확인 불가")

    def test_unknown_group_is_not_classified_by_substring(self):
        t, c, cat = self.load("www.naver.com")
        t = t.replace("X25519MLKEM768", "unknownMLKEM999")
        self.assertEqual(parse_observation(t, c, cat)["pqc_status"], "확인 불가")

    def test_unregistered_cipher(self):
        tls, cert, catalog = self.load("www.naver.com")
        tls = tls.replace("TLS_AES_256_GCM_SHA384", "UNKNOWN_TEST_SUITE")
        self.assertEqual(parse_observation(tls, cert, catalog)["pqc_status"], "확인 불가")

    def test_cipher_version_conflict(self):
        tls, cert, catalog = self.load("www.naver.com")
        tls = tls.replace("TLS_AES_256_GCM_SHA384", "AES256-SHA")
        self.assertEqual(parse_observation(tls, cert, catalog)["pqc_status"], "확인 불가")

    def test_session_cipher_fallback_and_conflict(self):
        tls, cert, catalog = self.load("www.naver.com")
        value = "TLS_AES_256_GCM_SHA384"
        fallback = re.sub(r"(?m)^New,.*Cipher is .*?$", "    Cipher : " + value, tls)
        self.assertEqual(parse_observation(fallback, cert, catalog)["pqc_status"], "적용 확인")
        conflict = tls + "\n    Cipher : TLS_AES_128_GCM_SHA256\n"
        self.assertEqual(parse_observation(conflict, cert, catalog)["pqc_status"], "확인 불가")

    def test_fingerprint_format_and_identity(self):
        tls, cert, catalog = self.load("www.naver.com")
        for fingerprint in ("XYZ", ":".join(["00"] * 32)):
            with self.subTest(fingerprint=fingerprint):
                altered = re.sub(r"(?im)^sha256 Fingerprint=.+$", "sha256 Fingerprint=" + fingerprint, cert)
                row = parse_observation(tls, altered, catalog)
                self.assertFalse(row["handshake_verified"])
                self.assertEqual(row["pqc_status"], "확인 불가")
        no_leaf = re.sub(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", "", tls, flags=re.S)
        self.assertEqual(parse_observation(no_leaf, cert, catalog)["pqc_status"], "확인 불가")

    def test_x509_failure_blocks_partial_output(self):
        logs = self.load("www.naver.com")
        for options in ({"cert_returncode": 1}, {"cert_timed_out": True}):
            with self.subTest(options=options):
                self.assertEqual(parse_observation(*logs, **options)["pqc_status"], "확인 불가")

    def test_mixed_case_duplicate_rejected_before_collection(self):
        with TemporaryDirectory() as directory:
            sites = Path(directory) / "sites.csv"
            sites.write_text("domain\nWWW.NAVER.COM\n", encoding="utf-8")
            self.assertEqual(read_sites(sites)[0]["domain"], "www.naver.com")
            with sites.open("a", encoding="utf-8") as f:
                f.write("www.naver.com\n")
            out = Path(directory) / "output"
            proc = subprocess.run([sys.executable, str(ROOT / "src/survey_tls.py"), "--sites",
                                   str(sites), "--out", str(out), "--cafile", "unused"],
                                  capture_output=True, encoding="utf-8", errors="replace",
                                  env={**os.environ, "PYTHONIOENCODING": "utf-8"})
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("중복 도메인", proc.stderr)
            self.assertFalse(out.exists())

if __name__ == "__main__":
    unittest.main(verbosity=2)
