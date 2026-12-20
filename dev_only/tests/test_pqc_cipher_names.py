# -*- coding: utf-8 -*-
"""What the PQC readiness scan reads from cipher-suite names and certificates.

Found checking the PQC scan end to end:
  * an IANA suite name ("TLS_RSA_WITH_AES_128_CBC_SHA") gave no finding at all:
    "_" is a word character, so "\\bRSA\\b" and the rest never matched inside it;
  * the OpenSSL names' CBC mode ("DHE-RSA-AES128-SHA", "AES256-SHA") was not
    flagged. (Their "-SHA" is the suite's HMAC-SHA1 MAC, not the SHA-1 hash:
    the CBC finding says so rather than a SHA-1 finding of its own; and a
    suite with no key-exchange prefix is static RSA key exchange.)
  * a certificate's "RSA Public-Key: (2048 bit)" (OpenSSL 1.1) was "RSA
    (unspecified key size)", and OpenSSL 3's "rsaEncryption" / "Public-Key:
    (4096 bit)" gave nothing;
  * "ML-DSA-65" was two findings: the family rule's and the named parameter set's.
"""
import pytest

from src.backend.vapt.parsers.pqc_parser import PQCParser


def _scan(text):
    res = PQCParser().parse("probe.conf", "TLS certificate encryption configuration\n" + text + "\n")
    a, i = res if isinstance(res, tuple) else (res, [])
    return sorted((f.quantum_status, f.title.split(": ", 1)[-1]) for f in list(a or []) + list(i or []))


def _names(text):
    return {name.split(" (")[0] for _qs, name in _scan(text)}


@pytest.mark.parametrize("line, expected", [
    ("ssl_ciphers TLS_RSA_WITH_AES_128_CBC_SHA;", {"Static RSA key exchange", "AES-128", "CBC-mode cipher"}),
    ("ssl_ciphers TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384;", {"ECDHE", "RSA", "AES-256-GCM", "SHA-384"}),
    ("ssl_ciphers DHE-RSA-AES128-SHA;", {"DHE", "RSA", "AES-128", "CBC-mode cipher"}),
    ("ssl_ciphers AES256-SHA;", {"Static RSA key exchange", "AES-256", "CBC-mode cipher"}),
    ("ssl_ciphers ECDHE-RSA-AES256-SHA384;", {"ECDHE", "RSA", "AES-256", "SHA-384", "CBC-mode cipher"}),
])
def test_cipher_suite_names_are_read_in_full(line, expected):
    assert _names(line) == expected


@pytest.mark.parametrize("line", [
    "ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;",                   # AEAD: no CBC, no SHA-1
    "ssl_ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;",
])
def test_aead_suites_are_not_called_cbc_or_sha1(line):
    assert not {"CBC-mode cipher", "SHA-1"} & _names(line)


@pytest.mark.parametrize("text", [
    "options = SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1",               # TLS 1.0 turned OFF
    "ca_path /etc/ssl/my-sha/ca.pem cipher",                     # "-sha" in a path
])
def test_names_that_are_not_suites_give_nothing_new(text):
    assert _scan(text) == []


def test_a_certificates_key_size_is_read():
    assert _scan("Public Key Algorithm: rsaEncryption\n    RSA Public-Key: (2048 bit)") == [("VULNERABLE", "RSA2048")]
    assert _scan("Public Key Algorithm: rsaEncryption\n                Public-Key: (4096 bit)") == \
        [("VULNERABLE", "RSA4096")]


def test_a_named_pqc_parameter_set_is_one_finding():
    """... and it is about the certificate: the key exchange of the same service is still not shown
    (until 2026-12-20 any post-quantum name closed that gap)."""
    got = _scan("ssl_certificate /etc/ssl/certs/api.crt;    # ML-DSA-65 hybrid certificate")
    assert [g for g in got if g[0] == "SAFE"] == [("SAFE", "ML-DSA-65 (Dilithium3)")]
    assert [g[1] for g in got if g[0] != "SAFE"] == ["Web server TLS - post-quantum key exchange not evidenced"]
    assert len(_scan("ssl_certificate /etc/ssl/certs/api.crt;\nssl_ecdh_curve X25519MLKEM768;")) == 1
