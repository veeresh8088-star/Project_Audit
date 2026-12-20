# -*- coding: utf-8 -*-
"""The names every kind of asset uses for its algorithms, and the verdict each must get.

Until 2026-12-20 the scanner knew the names web servers, databases and code use. A firewall
("set dhgrp 14 5"), a cloud key store ("ECC_NIST_P256"), an SSH server with ML-KEM, or a suite that
encrypts nothing (TLS_RSA_WITH_NULL_SHA) passed without a word. The expected answers below were
written from the standards before the rules were.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
os.environ.setdefault("POSTGRES_PASSWORD", "")

from src.backend.vapt.parsers.pqc_parser import PQCParser

HEAD = "# @asset category=Server; platform=; exposure=unknown; name=lab\n\n\n"


def read(text, head=HEAD):
    actionable, informational = PQCParser().parse("evidence.conf", head + text + "\n")
    return actionable + informational


def verdicts(text, head=HEAD):
    """{algorithm: (status, severity, role)}"""
    return {f.title.split(": ", 1)[-1]: (f.quantum_status, f.severity, f.pqc_role) for f in read(text, head)}


def has(text, name, status, severity, role=None, head=HEAD):
    got = verdicts(text, head)
    assert name in got, f"{name!r} not in {got}"
    assert got[name][:2] == (status, severity), f"{name}: {got[name]}"
    if role:
        assert got[name][2] == role, f"{name}: role {got[name][2]}"


# ── Post-quantum names ────────────────────────────────────────────────────────

@pytest.mark.parametrize("text, name", [
    ("KexAlgorithms mlkem768x25519-sha256,curve25519-sha256", "mlkem768x25519-sha256"),
    ("KexAlgorithms mlkem768nistp256-sha256,ecdh-sha2-nistp256", "mlkem768nistp256-sha256"),
    ("KexAlgorithms mlkem1024nistp384-sha384", "mlkem1024nistp384-sha384"),
    ("KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256", "sntrup761x25519-sha512"),
    ("Key exchange groups: X25519MLKEM768, X25519", "X25519MLKEM768"),
    ("Key exchange groups: SecP384r1MLKEM1024", "SecP384r1MLKEM1024"),
    ("Key exchange groups: MLKEM768, X25519", "ML-KEM-768"),
    ("Key exchange groups: MLKEM1024", "ML-KEM-1024"),
    ("algorithm: ML_KEM_768", "ML-KEM-768"),
    ("proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768", "ML-KEM-768 (IKEv2 additional key exchange)"),
])
def test_post_quantum_key_exchange_gets_its_credit(text, name):
    has(text, name, "SAFE", "INFO", "kex")


@pytest.mark.parametrize("text, name", [
    ("KeySpec: ML_DSA_65", "ML-DSA-65"),
    ("algorithm: PQ_SIGN_ML_DSA_65", "ML-DSA-65"),
    ("signature: mldsa87", "ML-DSA-87"),
    ("algorithm: PQ_SIGN_SLH_DSA_SHA2_128S", "SLH-DSA-SHA2-128s"),
])
def test_post_quantum_signatures_get_their_credit(text, name):
    has(text, name, "SAFE", "INFO", "sig")


def test_the_classical_half_of_an_ikev2_hybrid_is_not_a_finding_of_its_own():
    """In IKEv2 both keys are used together (RFC 9370): X25519 is not "offered as a fallback" there."""
    got = verdicts("proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768")
    assert not [n for n in got if "25519" in n], got
    got = verdicts("proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768,aes256gcm16-prfsha256-ecp256")
    assert got["ECC P-256 / secp256r1 (classical fallback)"][:2] == ("VULNERABLE", "LOW"), got


def test_classical_groups_beside_a_hybrid_are_a_fallback_whatever_their_kind():
    got = verdicts("Key exchange groups: X25519MLKEM768, X25519, X448, ffdhe2048, brainpoolP256r1")
    for name in ("Curve25519 / X25519", "X448", "Diffie-Hellman ffdhe2048 (2048-bit)", "ECC brainpoolP256r1"):
        assert got[f"{name} (classical fallback)"][:2] == ("VULNERABLE", "LOW"), got
    got = verdicts("KexAlgorithms mlkem768x25519-sha256,diffie-hellman-group14-sha256,diffie-hellman-group1-sha1")
    assert got["Diffie-Hellman group14 (2048-bit MODP, SSH) (classical fallback)"][1] == "LOW"
    # 1024 bits is broken today, hybrid or not.
    assert got["Diffie-Hellman group1 (1024-bit MODP, SSH) (classical fallback)"][1] == "CRITICAL"


# ── Classical curves and groups that had no rule ──────────────────────────────

@pytest.mark.parametrize("text, name, severity, role", [
    ("Key exchange groups: X448", "X448", "MEDIUM", "kex"),
    ("Key exchange groups: ffdhe3072", "Diffie-Hellman ffdhe3072 (3072-bit)", "MEDIUM", "kex"),
    ("Key exchange groups: brainpoolP384r1", "ECC brainpoolP384r1", "MEDIUM", "kex"),
    ("HostKeyAlgorithms ssh-ed448", "Ed448", "MEDIUM", "sig"),
    ("Public Key Algorithm: ED448", "Ed448", "MEDIUM", "sig"),
    ("Public Key Algorithm: id-ecPublicKey (ECDSA brainpoolP256r1, 256 bit)", "ECDSA brainpoolP256r1", "MEDIUM", "sig"),
    ("HostKeyAlgorithms ssh-dss", "DSA", "HIGH", "sig"),
    ("Diffie-Hellman 1024-bit", "Diffie-Hellman 1024-bit", "CRITICAL", "kex"),
    ("DHE group size: 2048 bit", "Diffie-Hellman 2048-bit", "MEDIUM", "kex"),
    ("ip ssh dh min size 1024", "Diffie-Hellman 1024-bit", "CRITICAL", "kex"),
    ("KeySpec: SM2", "SM2", "MEDIUM", None),
])
def test_classical_public_key_names(text, name, severity, role):
    has(text, name, "VULNERABLE", severity, role)


# ── VPN groups, by the number each vendor writes ──────────────────────────────

@pytest.mark.parametrize("text, names", [
    ("IKEv2 key exchange: DH group 19 (ECP-256), DH group 14 (MODP-2048), DH group 2 (MODP-1024)",
     {"Diffie-Hellman Group 19 (ECP-256)": "MEDIUM", "Diffie-Hellman Group 14 (2048-bit)": "MEDIUM",
      "Diffie-Hellman Group 2 (1024-bit)": "CRITICAL"}),
    ("DH group 31 (X25519)", {"Diffie-Hellman Group 31 (X25519)": "MEDIUM"}),
    ("DH group 24 (MODP-2048-S256)", {"Diffie-Hellman Group 24 (2048-bit)": "MEDIUM"}),
    # Cisco IOS and ASA
    ("crypto isakmp policy 10\n encryption aes 256\n group 2\n!", {"Diffie-Hellman Group 2 (1024-bit)": "CRITICAL"}),
    ("crypto ikev2 proposal P\n encryption aes-gcm-256\n prf sha384\n group 14 19 20\n!",
     {"Diffie-Hellman Group 14 (2048-bit)": "MEDIUM", "Diffie-Hellman Group 19 (ECP-256)": "MEDIUM",
      "Diffie-Hellman Group 20 (ECP-384)": "MEDIUM"}),
    ("crypto ipsec profile X\n set pfs group5", {"Diffie-Hellman Group 5 (1536-bit)": "CRITICAL"}),
    # FortiGate
    ("config vpn ipsec phase1-interface\n edit \"hq\"\n  set dhgrp 14 5\n next",
     {"Diffie-Hellman Group 14 (2048-bit)": "MEDIUM", "Diffie-Hellman Group 5 (1536-bit)": "CRITICAL"}),
    # PAN-OS, set format and XML; Junos
    ("set network ike crypto-profiles ike-crypto-profiles default dh-group [ group20 group2 ]",
     {"Diffie-Hellman Group 20 (ECP-384)": "MEDIUM", "Diffie-Hellman Group 2 (1024-bit)": "CRITICAL"}),
    ("<dh-group>\n  <member>group14</member>\n  <member>group19</member>\n</dh-group>",
     {"Diffie-Hellman Group 14 (2048-bit)": "MEDIUM", "Diffie-Hellman Group 19 (ECP-256)": "MEDIUM"}),
    ("perfect-forward-secrecy {\n keys group14;\n}", {"Diffie-Hellman Group 14 (2048-bit)": "MEDIUM"}),
    ("dh-group group24;", {"Diffie-Hellman Group 24 (2048-bit)": "MEDIUM"}),
])
def test_vpn_groups(text, names):
    got = {n: v[1] for n, v in verdicts(text).items() if "Diffie-Hellman" in n}
    assert got == names


def test_a_group_number_outside_a_vpn_setting_is_no_finding():
    for text in ("standby group 2\nchannel-group 5 mode active", " group 14\n", "aaa group server tacacs+ 14",
                 "user-group 5\nset groups 14"):
        assert not [n for n in verdicts(text) if "Diffie" in n], text


# ── Cloud key stores' own names ───────────────────────────────────────────────

@pytest.mark.parametrize("text, name, status, severity, role", [
    ('"KeySpec": "ECC_NIST_P256", "KeyUsage": "SIGN_VERIFY"', "ECC P-256 / secp256r1", "VULNERABLE", "MEDIUM", "sig"),
    ('"KeySpec": "ECC_NIST_P384", "KeyUsage": "KEY_AGREEMENT"', "ECC P-384 / secp384r1", "VULNERABLE", "MEDIUM", "kex"),
    ('"KeySpec": "ECC_SECG_P256K1", "KeyUsage": "SIGN_VERIFY"', "ECC secp256k1", "VULNERABLE", "MEDIUM", "sig"),
    ('"KeySpec": "ECC_NIST_EDWARDS25519"', "Ed25519", "VULNERABLE", "MEDIUM", "sig"),
    ('"KeySpec": "SYMMETRIC_DEFAULT"', "AES-256-GCM", "SAFE", "INFO", None),
    ("algorithm: GOOGLE_SYMMETRIC_ENCRYPTION", "AES-256-GCM", "SAFE", "INFO", None),
    ("algorithm: RSA_SIGN_PKCS1_2048_SHA256", "RSA2048", "VULNERABLE", "MEDIUM", "sig"),
    ("algorithm: RSA_SIGN_PSS_4096_SHA512", "RSA4096", "VULNERABLE", "MEDIUM", "sig"),
    ("algorithm: RSA_DECRYPT_OAEP_3072_SHA256", "RSA3072", "VULNERABLE", "MEDIUM", "kex"),
    ("algorithm: EC_SIGN_P256_SHA256", "ECC P-256 / secp256r1", "VULNERABLE", "MEDIUM", "sig"),
    ("algorithm: EC_SIGN_ED25519", "Ed25519", "VULNERABLE", "MEDIUM", "sig"),
    ("algorithm: EC_SIGN_SECP256K1_SHA256", "ECC secp256k1", "VULNERABLE", "MEDIUM", "sig"),
])
def test_cloud_names(text, name, status, severity, role):
    has(text, name, status, severity, role)


# ── Broken today, and passed before ───────────────────────────────────────────

@pytest.mark.parametrize("text, name, severity", [
    ("ssl_ciphers TLS_RSA_WITH_NULL_SHA", "NULL cipher suites (no encryption)", "CRITICAL"),
    ("ssl_ciphers ECDHE-RSA-NULL-SHA", "NULL cipher suites (no encryption)", "CRITICAL"),
    ("ssl_ciphers TLS_RSA_EXPORT_WITH_DES40_CBC_SHA", "Export-grade cipher suites (40 or 56-bit keys)", "CRITICAL"),
    ("ssl_ciphers EXP-RC2-CBC-MD5", "Export-grade cipher suites (40 or 56-bit keys)", "CRITICAL"),
    ("ssl_ciphers TLS_DH_anon_WITH_AES_128_CBC_SHA", "Anonymous cipher suites (no server authentication)", "CRITICAL"),
    ("ssl_ciphers AECDH-AES256-SHA", "Anonymous cipher suites (no server authentication)", "CRITICAL"),
    ("Ciphers arcfour256,aes256-ctr", "RC4", "CRITICAL"),
    ("Ciphers blowfish-cbc", "Blowfish (64-bit block cipher)", "HIGH"),
    ("Ciphers cast128-cbc", "CAST-128 (64-bit block cipher)", "HIGH"),
    ("ssl_ciphers TLS_RSA_WITH_IDEA_CBC_SHA", "IDEA (64-bit block cipher)", "HIGH"),
    ("ssl_ciphers TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5", "RC2 (64-bit block cipher)", "HIGH"),
    ("cipher = aes-256-ecb", "ECB-mode cipher", "MEDIUM"),
    ('Cipher.getInstance("AES/ECB/PKCS5Padding")', "ECB-mode cipher", "MEDIUM"),
    ("mode = ECB", "ECB-mode cipher", "MEDIUM"),
    ("AES.new(key, AES.MODE_ECB)", "ECB-mode cipher", "MEDIUM"),
])
def test_broken_today(text, name, severity):
    has(text, name, "WEAK", severity)


def test_ecb_keeps_the_cipher_s_own_finding():
    got = verdicts("cipher = aes-256-ecb")
    assert got["AES-256"][0] == "SAFE" and got["ECB-mode cipher"][0] == "WEAK"


def test_turned_off_stays_turned_off():
    """nginx's default cipher string turns them off; that is no finding."""
    got = verdicts("ssl_ciphers HIGH:!aNULL:!eNULL:!EXPORT:!NULL-SHA:!EXP-RC4-MD5:!ADH-AES256-SHA:!IDEA:!RC2;")
    assert not got, got


def test_words_that_only_look_like_algorithms():
    for text in ("The ECB raised rates; the idea was cast aside.", "# TODO: rc2 release, null sha",
                 "version: 2.0-rc2", "groupId: 14", "export PATH=/usr/bin"):
        assert not verdicts(text), (text, verdicts(text))


# ── Static RSA in an export suite is key transport, not a certificate ─────────

def test_export_rsa_is_static_rsa():
    got = verdicts("ssl_ciphers TLS_RSA_EXPORT_WITH_RC4_40_MD5")
    assert got["Static RSA key exchange (no forward secrecy)"][0] == "VULNERABLE"
    assert not [n for n in got if n.startswith("RSA")], got


# ── Exposure stated by the inventory ──────────────────────────────────────────

def test_exposure_is_taken_from_the_inventory():
    line = "Key exchange groups: X25519"
    ext = "# @asset category=Web / App; platform=nginx; exposure=external; name=portal\n\n\n"
    inn = "# @asset category=Web / App; platform=nginx; exposure=internal; name=intranet\n\n\n"
    has(line, "Curve25519 / X25519", "VULNERABLE", "HIGH", "kex", head=ext)
    has(line, "Curve25519 / X25519", "VULNERABLE", "MEDIUM", "kex", head=inn)
    f = read(line, head=ext)[0]
    assert f.exposure_context == "EXTERNAL" and "confirm the exposure" not in f.description


# ── A PQC finding carries no CVE (the owner, 2026-12: "kep cvss remove cve") ──

def test_no_cve_in_a_pqc_finding():
    text = ("ssl_protocols SSLv3 TLSv1;\nssl_ciphers DES-CBC3-SHA:RC4-MD5:AES128-SHA;\nCiphers aes128-cbc\n"
            "Signature Algorithm: md5WithRSAEncryption")
    found = read(text)
    assert len(found) >= 5
    for f in found:
        assert not f.cve_list, f.title
        assert "CVE-" not in f.description + (f.remediation or "") + (f.remediation_actionable or ""), f.title


# ── The readiness gap is about key exchange ───────────────────────────────────

def test_a_post_quantum_certificate_does_not_hide_an_unknown_key_exchange():
    head = "# @asset category=Web / App; platform=nginx; exposure=unknown; name=portal\n\n\n"
    got = verdicts("ssl_certificate /etc/ssl/site.pem;\n\n\nPublic Key Algorithm: ML-DSA-65", head)
    assert any("post-quantum key exchange not evidenced" in n for n in got), got
