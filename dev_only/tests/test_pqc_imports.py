"""Vulnerability scanner reports and CBOMs uploaded to a PQC session (vapt/pqc_evidence.py).

The samples in fixtures/pqc_imports are made up, laid out as each tool prints:
Tenable Nessus (.nessus v2, plugins 21643, 56984, 10863, 70657, 83875), a Qualys
scan report (QIDs 38116, 86002) and a CycloneDX 1.6 CBOM. No real customer
export was available on 2026-12-21: check one before quoting a tool as supported.
"""
import os

import pytest

from src.backend.inventory.records import judge
from src.backend.vapt.pqc_evidence import to_evidence

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "pqc_imports")


def _verdicts(name):
    data = open(os.path.join(FIX, name), "rb").read()
    text = to_evidence(name, data)
    assert text, f"{name} was not converted"
    return text, {v["name"]: (v["status"], v["severity"]) for v in judge(name, text)}


def test_nessus_keeps_only_crypto_checks_and_what_was_seen():
    text, v = _verdicts("bank-web.nessus")
    assert v["Diffie-Hellman 1024-bit"] == ("VULNERABLE", "CRITICAL")           # 83875 (Logjam)
    assert v["RSA2048"][0] == "VULNERABLE"                                       # 10863 certificate key
    assert v["TLS 1.0"][0] == "WEAK" and v["3DES / Triple DES"][0] == "WEAK"
    assert v["mlkem768x25519-sha256"][0] == "SAFE"                               # 70657 SSH kex
    assert v["Diffie-Hellman group14 (2048-bit MODP, SSH)"][0] == "VULNERABLE"
    # Not the plugin's description ("RC4 and export ciphers are rated as low"), not a certificate's fingerprints.
    assert "RC4" not in text and "Fingerprint" not in text and "MD5" not in v
    assert "Service Detection" not in text                                       # not a crypto check
    assert "name=10.50.1.10" in text and "name=10.50.1.20" in text               # one asset per host


def test_qualys_scan_report_reads_turned_off_versions_as_off():
    text, v = _verdicts("qualys-scan.xml")
    assert v["TLS 1.1"][0] == "WEAK"
    assert "TLS 1.0" not in v and "SSLv3" not in v and "SSL 3.0" not in v       # "PROTOCOL IS DISABLED"
    assert v["ECC P-384 / secp384r1"][0] == "VULNERABLE"                         # 86002 certificate key
    assert "Open TCP Services" not in text and "name=10.60.2.15" in text


def test_cbom_assets_are_judged_here_not_by_the_tool_that_wrote_it():
    text, v = _verdicts("cbom-app.json")
    assert v["RSA2048"][0] == "VULNERABLE" and v["MD5"][0] == "WEAK" and v["3DES / Triple DES"][0] == "WEAK"
    assert v["ML-KEM-768 (Kyber768)"][0] == "SAFE" and v["AES-256-GCM"][0] == "SAFE"
    assert "CBOM certificate CN=api.bank.example.test: key RSA-2048, signed SHA256withRSA 2048" in text, text
    assert "CBOM public-key api-public-key: RSA-2048\n" in text
    assert "src/main/java/com/bank/LegacyChecksum.java" in text                 # where the tool found it
    assert "nistQuantumSecurityLevel" not in text


@pytest.mark.parametrize("name, body", [
    ("other.xml", b"<?xml version='1.0'?><SCAN><HEADER/></SCAN>"),
    ("x.json", b'{"bomFormat": "CycloneDX", "components": [{"type": "library", "name": "openssl"}]}'),
    ("y.csv", b'"Plugin ID","Host","Port","Name","Plugin Output"\n"22964","10.0.0.1","80","Service Detection","web"\n'),
])
def test_reports_without_crypto_checks_are_left_as_they_are(name, body):
    assert to_evidence(name, body) == ""


def test_nessus_and_qualys_csv_exports():
    nessus = (b'"Plugin ID","CVE","CVSS v2.0 Base Score","Risk","Host","Protocol","Port","Name","Synopsis","Description",'
              b'"Solution","See Also","Plugin Output"\n'
              b'"56984","","","None","10.0.0.7","tcp","443","SSL / TLS Versions Supported","","","","",'
              b'"This port supports SSLv3/TLSv1.2."\n')
    _t, v = None, {x["name"]: x["status"] for x in judge("n.csv", to_evidence("n.csv", nessus))}
    assert v.get("SSL 3.0") == "WEAK" or v.get("SSLv3") == "WEAK", v
    qualys = (b'"IP","DNS","Port","Protocol","QID","Title","Type","Severity","Results"\n'
              b'"10.0.0.8","db","443","tcp","38116","SSL Server Information Retrieval","Ig","1",'
              b'"TLSv1 PROTOCOL IS DISABLED\nTLSv1.2 PROTOCOL IS ENABLED\nDES-CBC3-SHA\tRSA\tRSA\tSHA1\t3DES(168)\tMEDIUM"\n')
    text = to_evidence("q.csv", qualys)
    v = {x["name"]: x["status"] for x in judge("q.csv", text)}
    assert v["3DES / Triple DES"] == "WEAK" and "TLS 1.0" not in v and "Qualys" in text


def test_each_host_of_a_report_is_its_own_asset():
    from src.backend.vapt.parsers.pqc_parser import PQCParser
    text = to_evidence("bank-web.nessus", open(os.path.join(FIX, "bank-web.nessus"), "rb").read())
    found, info = PQCParser().parse("bank-web.nessus", text)
    by = {}
    for f in found + info:
        by.setdefault(f.asset_name, set()).add(f.title.split(": ", 1)[-1])
    assert set(by) == {"10.50.1.10", "10.50.1.20"}
    assert any("mlkem768x25519" in t for t in by["10.50.1.20"])                  # the SSH host's, not the web's
    assert not any("mlkem768x25519" in t for t in by["10.50.1.10"])
    assert any("Diffie-Hellman 1024" in t for t in by["10.50.1.10"])
