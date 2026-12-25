"""Bare key files and certificate requests in a PQC scan (uploads and every collector use
github._key_items). Before 2026-12-22 a post-quantum or X25519 public key file, any key in
DER form and any CSR gave no finding at all: the cryptography library either cannot load
the key (ML-KEM-512, SLH-DSA) or names it by its own class (MLDSA65PublicKey), and the
reader fell through silently. Fixtures: public keys and CSRs made by OpenSSL 3.5.10
(dev_only/tests/fixtures/pqc_keys); no private key is kept in the repository.
"""
import contextlib
import io
import os

import pytest

from src.backend.inventory import records as rec
from src.backend.vapt.parsers.pqc_parser import PQCParser
from src.backend.vapt.pqc_evidence import to_evidence

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "pqc_keys")


def _verdicts(name):
    data = open(os.path.join(FIX, name), "rb").read()
    with contextlib.redirect_stdout(io.StringIO()):
        text = to_evidence(name, data, data.decode("utf-8", errors="ignore"))
        found, info = PQCParser().parse(name, text)
    return {(f.title.split(": ", 1)[-1], (getattr(f, "extra", None) or {}).get("quantum_status")
             or getattr(f, "quantum_status", None)) for f in list(found) + list(info)}


@pytest.mark.parametrize("name, algorithm, status", [
    ("mldsa65.pub", "ML-DSA-65", "SAFE"),          # library loads it as MLDSA65PublicKey
    ("mldsa65_pub.der", "ML-DSA-65", "SAFE"),
    ("mlkem768.pub", "ML-KEM-768", "SAFE"),        # library loads it as MLKEM768PublicKey
    ("mlkem512.pub", "ML-KEM-512", "SAFE"),        # library cannot load it: read by its OID
    ("slhdsa128s.pub", "SLH-DSA", "SAFE"),         # library cannot load it: read by its OID
    ("x25519.pub", "X25519", "VULNERABLE"),
    ("rsa_pub.der", "RSA2048", "VULNERABLE"),      # DER keys were not read at all
    ("ec_pub.der", "P-256", "VULNERABLE"),
    ("mldsa65_req.csr", "ML-DSA-65", "SAFE"),      # CSRs were not read at all
    ("rsa_req.csr", "RSA2048", "VULNERABLE"),
])
def test_a_key_file_gets_its_verdict(name, algorithm, status):
    got = _verdicts(name)
    assert any(algorithm in title and st == status for title, st in got), (name, got)


def test_a_pkcs8_private_key_is_named_by_its_oid_without_reading_the_key():
    # SEQUENCE { INTEGER 0, SEQUENCE { OID 2.16.840.1.101.3.4.4.2 }, OCTET STRING (not a real key) }
    oid = bytes.fromhex("0609608648016503040402")
    alg = b"\x30" + bytes([len(oid)]) + oid
    body = b"\x02\x01\x00" + alg + b"\x04\x04abcd"
    assert rec.key_algorithm_from_der(b"\x30" + bytes([len(body)]) + body) == ("ML-KEM-768", "private")


def test_garbage_is_not_named():
    assert rec.key_algorithm_from_der(b"not a key at all") is None
    assert rec.key_algorithm_from_pem("-----BEGIN PUBLIC KEY-----\n!!!\n-----END PUBLIC KEY-----") is None


# ── Three readers fixed on 2026-12-22 (the samples are made up, in each tool's own layout) ──

def _titles(name):
    return {t for t, _ in _verdicts(name)}


@pytest.mark.parametrize("name", ["mssql_keys.txt", "mssql_keys.csv"])
def test_a_sql_server_key_listing_reads_triple_des_and_not_a_key_name(name):
    # sqlcmd / SSMS output of sys.symmetric_keys: TRIPLE_DES was missed, and the AES-256
    # key NAMED "Legacy-DES-Key" was read as single DES (CRITICAL).
    got = _verdicts(name)
    assert ("3DES / Triple DES", "WEAK") in got, got
    assert not any(t == "DES" for t, _ in got), got
    assert any(t.startswith("AES-256") for t, _ in got) and any("RSA2048" in t for t, _ in got), got


def test_testssl_text_does_not_report_what_it_says_is_not_offered():
    # "SSLv2  not offered (OK)" ... gave nine false WEAK findings.
    got = _titles("testssl_out.txt")
    for absent in ("SSLv2", "SSLv3", "TLS 1.0", "TLS 1.1", "DES", "3DES / Triple DES", "RC4", "MD5",
                   "CBC-mode cipher (non-AEAD)"):
        assert absent not in got, (absent, got)
    assert {"Curve25519 / X25519", "RSA2048", "AES-256-GCM"} <= got, got


def test_testssl_json_reads_the_certificate_key_size():
    assert "RSA2048" in _titles("testssl.json")


@pytest.mark.parametrize("name", ["nmap_ssl.txt", "nmap_ssl.xml"])
def test_nmap_ecdh_x25519_is_x25519(name):
    got = _titles(name)
    assert "Curve25519 / X25519" in got and "RSA2048" in got, got


def test_a_pkcs12_is_opened_by_hand_when_the_library_refuses_it():
    # An ML-DSA .p12 is refused whole by the library; _p12_contents reads it as OpenSSL 3
    # writes it (PBES2, AES-256-CBC). Checked here on an RSA one the test makes itself.
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import pkcs12
    from cryptography.x509.oid import NameOID
    from src.backend.inventory.collectors.github import _p12_contents
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "t")])
    now = datetime.datetime(2026, 12, 22)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=30))
            .sign(key, hashes.SHA256()))
    enc = (serialization.PrivateFormat.PKCS12.encryption_builder().kdf_rounds(2048)
           .key_cert_algorithm(pkcs12.PBES.PBESv2SHA256AndAES256CBC).build(b"pw"))
    data = pkcs12.serialize_key_and_certificates(b"t", key, cert, None, enc)
    certs, keys = _p12_contents(data, b"pw")
    assert keys == ["RSA"]
    assert x509.load_der_x509_certificate(certs[0]).subject == name
