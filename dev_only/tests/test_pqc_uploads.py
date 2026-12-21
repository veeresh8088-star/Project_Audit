"""Uploads a PQC session reads through vapt/pqc_evidence.py: certificates and keys,
TLS / SSH scanner reports, and cloud key exports. The reports in
fixtures/pqc_uploads were made by the tools themselves against test servers on
2026-12-20 (nginx with X25519MLKEM768, an OpenSSL 1.0 server with SSLv2-era
ciphers, OpenSSH 10.2 and an old OpenSSH): the same server must give the same
findings whichever tool scanned it, and the same as the appliance reading it live.
"""
import datetime
import os

import pytest

from src.backend.inventory.records import judge
from src.backend.vapt.pqc_evidence import to_evidence

HERE = os.path.join(os.path.dirname(__file__), "fixtures", "pqc_uploads")


def _findings(name, data=None):
    data = data if data is not None else open(os.path.join(HERE, name), "rb").read()
    text = to_evidence(name, data)
    assert text, f"{name} was not converted"
    return {v["name"]: (v["status"], v["severity"]) for v in judge(name, text)}


def test_the_same_hybrid_server_reads_the_same_in_testssl_and_sslyze():
    a = _findings("testssl-hybrid.json")
    assert a == _findings("testssl-hybrid.csv") == _findings("sslyze-hybrid.json")
    assert a["X25519MLKEM768"] == ("SAFE", "INFO")
    assert a["Curve25519 / X25519 (classical fallback)"] == ("VULNERABLE", "LOW")
    assert a["RSA2048"][0] == "VULNERABLE" and a["ECDSA P-256"][0] == "VULNERABLE"


def test_the_old_server_reads_the_same_in_every_tool():
    a = _findings("testssl-old.json")
    assert a == _findings("nmap-old.xml")
    for weak in ("SSLv3", "TLS 1.0", "RC4", "DES", "3DES / Triple DES", "NULL cipher suites (no encryption)",
                 "Export-grade cipher suites (40 or 56-bit keys)", "MD5"):
        assert a[weak][0] == "WEAK", weak
    assert a["RSA1024"] == ("VULNERABLE", "CRITICAL") and a["Diffie-Hellman 1024-bit"][0] == "VULNERABLE"


def test_sslv2_is_read_from_testssl():
    a = _findings("testssl-ssl2.json")
    assert a["SSLv2"] == ("WEAK", "CRITICAL") and a["RC4"][0] == "WEAK"


def test_nmap_says_it_cannot_see_post_quantum_groups():
    text = to_evidence("nmap-hybrid.xml", open(os.path.join(HERE, "nmap-hybrid.xml"), "rb").read())
    assert "nmap does not test post-quantum key-exchange groups" in text


def test_ssh_audit_reports():
    new, old = _findings("sshaudit-new.json"), _findings("sshaudit-old.json")
    assert new["mlkem768x25519-sha256"] == ("SAFE", "INFO") and new["Ed25519"][0] == "VULNERABLE"
    assert old["Diffie-Hellman group1 (1024-bit MODP, SSH)"] == ("VULNERABLE", "CRITICAL")
    assert old["3DES / Triple DES"][0] == "WEAK"


@pytest.mark.parametrize("name,expected", [
    ("aws_kms_describe_key.json", {"RSA2048": "VULNERABLE"}),
    ("aws_kms_mldsa.json", {"ML-DSA-65": "SAFE"}),
    ("aws_acm.json", {"ECC P-256 / secp256r1": "VULNERABLE"}),
    ("aws_elb_policies.json", {"TLS 1.0": "WEAK", "3DES / Triple DES": "WEAK"}),
    ("azure_keys.json", {"RSA3072": "VULNERABLE", "ECC P-256 / secp256r1": "VULNERABLE"}),
    ("gcp_kms_keys.json", {"ML-DSA-65": "SAFE", "AES-256-GCM": "SAFE", "ECC P-256 / secp256r1": "VULNERABLE"}),
])
def test_cloud_key_exports(name, expected):
    got = _findings(name)
    for k, status in expected.items():
        assert got[k][0] == status, (k, got)


def _cert_and_key():
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "bank.example")])
    t = datetime.datetime(2026, 1, 1)
    cert = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(key.public_key()).serial_number(1)
            .not_valid_before(t).not_valid_after(t + datetime.timedelta(days=365)).sign(key, hashes.SHA256()))
    ec_key = ec.generate_private_key(ec.SECP384R1())
    return cert, key, ec_key, serialization


def test_certificates_and_keys_are_read_and_a_private_key_is_not_kept():
    cert, key, ec_key, ser = _cert_and_key()
    assert _findings("server.crt", cert.public_bytes(ser.Encoding.PEM))["RSA2048"][0] == "VULNERABLE"
    assert _findings("server.der", cert.public_bytes(ser.Encoding.DER))["RSA2048"][0] == "VULNERABLE"
    pem = key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())
    text = to_evidence("server.key", pem)
    assert "RSA 2048" in text or "RSA2048" in text
    assert "PRIVATE KEY" not in text and pem.decode().splitlines()[1] not in text          # the key itself is not kept
    locked = ec_key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.BestAvailableEncryption(b"pw"))
    assert "not readable" in to_evidence("locked.key", locked)


def test_anything_else_is_read_as_before():
    assert to_evidence("nginx.conf", b"ssl_protocols TLSv1.2;") == ""
    assert to_evidence("notes.json", b'{"a": 1}') == ""
    assert to_evidence("broken.xml", b"<nmaprun><host>") == ""
