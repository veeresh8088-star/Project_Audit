# -*- coding: utf-8 -*-
"""Firewalls, routers and load balancers: what their configurations say, read as each vendor writes it.

The sample configurations (fixtures/pqc_devices) are made up in each vendor's syntax; no Cisco, Fortinet, Palo Alto,
Juniper or F5 device was available to test against. The expected findings were worked out from the files by hand:
on 2026-12-20 the scanner read FortiGate's "tlsv1-1" as TLS 1.0, missed "hash sha" and "set addke1 36", and
took "authentication rsa-sig" for a key exchange.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
os.environ.setdefault("POSTGRES_PASSWORD", "")

from src.backend.vapt import pqc_fixes
from src.backend.vapt.parsers.pqc_parser import PQCParser, _tls_state

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "pqc_devices")
AES128 = "AES-128 (quantum-safe but AES-256 preferred)"
SHA256 = "SHA-256 (acceptable minimum)"


def read(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as f:
        text = f.read()
    actionable, informational = PQCParser().parse(name, text)
    return actionable + informational


def judge(text, name="device.cfg"):
    actionable, informational = PQCParser().parse(name, text)
    return {f.title.split(": ", 1)[-1]: f for f in actionable + informational}


# file -> {algorithm: (status, severity, role, control)}
EXPECTED = {
    "cisco_ios.cfg": {
        "IKEv1 (deprecated VPN key exchange protocol)": ("WEAK", "MEDIUM", "protocol", "PQC-4"),   # crypto isakmp policy
        "RSA2048": ("VULNERABLE", "MEDIUM", "sig", "PQC-4"),
        "ssh-rsa (RSA signatures with SHA-1)": ("WEAK", "MEDIUM", "sig", "PQC-3"),
        "Diffie-Hellman group14 (2048-bit MODP, SSH)": ("VULNERABLE", "HIGH", "kex", "PQC-3"),
        "Diffie-Hellman Group 14 (2048-bit)": ("VULNERABLE", "HIGH", "kex", "PQC-4"),
        "Diffie-Hellman Group 5 (1536-bit)": ("VULNERABLE", "CRITICAL", "kex", "PQC-4"),
        "Diffie-Hellman Group 2 (1024-bit)": ("VULNERABLE", "CRITICAL", "kex", "PQC-4"),
        "Diffie-Hellman Group 19 (ECP-256)": ("VULNERABLE", "HIGH", "kex", "PQC-4"),
        "Diffie-Hellman Group 20 (ECP-384)": ("VULNERABLE", "HIGH", "kex", "PQC-4"),
        "Diffie-Hellman 2048-bit": ("VULNERABLE", "HIGH", "kex", "PQC-3"),
        "ECC P-256 / secp256r1": ("VULNERABLE", "HIGH", "kex", "PQC-3"),
        "HMAC-SHA1": ("WEAK", "LOW", "mac", "PQC-3"),
        "HMAC-MD5": ("WEAK", "LOW", "mac", "PQC-4"),
        "3DES / Triple DES": ("WEAK", "HIGH", "cipher", "PQC-4"),
        "TLS 1.0": ("WEAK", "MEDIUM", "protocol", "PQC-2"),
        "CBC-mode cipher (non-AEAD)": ("WEAK", "LOW", "mode", "PQC-4"),
        "AES-256-GCM": ("SAFE", "INFO", "cipher", "PQC-4"), "AES-256": ("SAFE", "INFO", "cipher", "PQC-4"),
        AES128: ("SAFE", "INFO", "cipher", "PQC-4"),
        "SHA-384": ("SAFE", "INFO", "hash", "PQC-4"), SHA256: ("SAFE", "INFO", "hash", "PQC-4"),
    },
    "cisco_asa.cfg": {
        "IKEv1 (deprecated VPN key exchange protocol)": ("WEAK", "MEDIUM", "protocol", "PQC-4"),   # crypto ikev1 policy
        "RSA (key size not shown)": ("VULNERABLE", "MEDIUM", "sig", "PQC-2"),
        "Static RSA key exchange (no forward secrecy)": ("VULNERABLE", "HIGH", "kex", "PQC-2"),
        "Diffie-Hellman group14 (2048-bit MODP, SSH)": ("VULNERABLE", "HIGH", "kex", "PQC-3"),
        "Diffie-Hellman Group 5 (1536-bit)": ("VULNERABLE", "CRITICAL", "kex", "PQC-4"),
        "Diffie-Hellman Group 2 (1024-bit)": ("VULNERABLE", "CRITICAL", "kex", "PQC-4"),
        "Diffie-Hellman Group 14 (2048-bit)": ("VULNERABLE", "HIGH", "kex", "PQC-2"),
        "Diffie-Hellman Group 20 (ECP-384)": ("VULNERABLE", "HIGH", "kex", "PQC-2"),
        "ECDHE (Elliptic Curve Diffie-Hellman Ephemeral)": ("VULNERABLE", "HIGH", "kex", "PQC-2"),
        "HMAC-SHA1": ("WEAK", "LOW", "mac", "PQC-3"), "HMAC-MD5": ("WEAK", "LOW", "mac", "PQC-4"),
        "3DES / Triple DES": ("WEAK", "HIGH", "cipher", "PQC-4"),
        "CBC-mode cipher (non-AEAD)": ("WEAK", "LOW", "mode", "PQC-3"),
        "AES-256-GCM": ("SAFE", "INFO", "cipher", "PQC-2"), "AES-256": ("SAFE", "INFO", "cipher", "PQC-4"),
        AES128: ("SAFE", "INFO", "cipher", "PQC-3"), "SHA-384": ("SAFE", "INFO", "hash", "PQC-2"),
    },
    "fortigate.cfg": {
        "Static RSA key exchange (no forward secrecy)": ("VULNERABLE", "HIGH", "kex", "PQC-2"),
        "Diffie-Hellman group exchange (SSH; server-chosen group)": ("VULNERABLE", "HIGH", "kex", "PQC-3"),
        "Diffie-Hellman Group 14 (2048-bit)": ("VULNERABLE", "HIGH", "kex", "PQC-4"),
        "Diffie-Hellman Group 5 (1536-bit)": ("VULNERABLE", "CRITICAL", "kex", "PQC-4"),
        "ECC P-256 / secp256r1": ("VULNERABLE", "HIGH", "kex", "PQC-3"),
        "Curve25519 / X25519": ("VULNERABLE", "HIGH", "kex", "PQC-3"),
        "HMAC-MD5": ("WEAK", "LOW", "mac", "PQC-4"), "HMAC-SHA1": ("WEAK", "LOW", "mac", "PQC-4"),
        "3DES / Triple DES": ("WEAK", "HIGH", "cipher", "PQC-4"),
        "TLS 1.1": ("WEAK", "MEDIUM", "protocol", "PQC-2"),
        "CBC-mode cipher (non-AEAD)": ("WEAK", "LOW", "mode", "PQC-4"),
        "ML-KEM-768 (IKEv2 additional key exchange)": ("SAFE", "INFO", "kex", "PQC-4"),
        "AES-256-GCM": ("SAFE", "INFO", "cipher", "PQC-3"), "AES-256": ("SAFE", "INFO", "cipher", "PQC-3"),
        AES128: ("SAFE", "INFO", "cipher", "PQC-4"), SHA256: ("SAFE", "INFO", "hash", "PQC-3"),
        "ChaCha20-Poly1305": ("SAFE", "INFO", "cipher", "PQC-3"),
    },
    "paloalto.set": {
        "Diffie-Hellman Group 2 (1024-bit)": ("VULNERABLE", "CRITICAL", "kex", "PQC-4"),
        "Diffie-Hellman Group 19 (ECP-256)": ("VULNERABLE", "HIGH", "kex", "PQC-4"),
        "Diffie-Hellman Group 20 (ECP-384)": ("VULNERABLE", "HIGH", "kex", "PQC-4"),
        "HMAC-SHA1": ("WEAK", "LOW", "mac", "PQC-4"),
        "3DES / Triple DES": ("WEAK", "HIGH", "cipher", "PQC-4"),
        "TLS 1.0": ("WEAK", "MEDIUM", "protocol", "PQC-2"),
        "CBC-mode cipher (non-AEAD)": ("WEAK", "LOW", "mode", "PQC-4"),
        "AES-256-GCM": ("SAFE", "INFO", "cipher", "PQC-4"), AES128: ("SAFE", "INFO", "cipher", "PQC-4"),
        "SHA-512": ("SAFE", "INFO", "hash", "PQC-4"),
    },
    "paloalto.xml": {
        "Diffie-Hellman Group 2 (1024-bit)": ("VULNERABLE", "CRITICAL", "kex", "PQC-4"),
        "Diffie-Hellman Group 14 (2048-bit)": ("VULNERABLE", "HIGH", "kex", "PQC-4"),
        "HMAC-SHA1": ("WEAK", "LOW", "mac", "PQC-4"),
        "3DES / Triple DES": ("WEAK", "HIGH", "cipher", "PQC-4"),
        "CBC-mode cipher (non-AEAD)": ("WEAK", "LOW", "mode", "PQC-4"),
        "AES-256-GCM": ("SAFE", "INFO", "cipher", "PQC-4"), AES128: ("SAFE", "INFO", "cipher", "PQC-4"),
    },
    "junos.set": {
        "RSA (key size not shown)": ("VULNERABLE", "MEDIUM", "sig", "PQC-4"),
        "Diffie-Hellman group14 (2048-bit MODP, SSH)": ("VULNERABLE", "HIGH", "kex", "PQC-3"),
        "Diffie-Hellman Group 14 (2048-bit)": ("VULNERABLE", "HIGH", "kex", "PQC-4"),
        "Diffie-Hellman Group 5 (1536-bit)": ("VULNERABLE", "CRITICAL", "kex", "PQC-4"),
        "Diffie-Hellman Group 20 (ECP-384)": ("VULNERABLE", "HIGH", "kex", "PQC-4"),
        "ECC P-256 / secp256r1": ("VULNERABLE", "HIGH", "kex", "PQC-3"),
        "HMAC-SHA1": ("WEAK", "LOW", "mac", "PQC-3"),
        "3DES / Triple DES": ("WEAK", "HIGH", "cipher", "PQC-4"),
        "CBC-mode cipher (non-AEAD)": ("WEAK", "LOW", "mode", "PQC-3"),
        "AES-256": ("SAFE", "INFO", "cipher", "PQC-3"), AES128: ("SAFE", "INFO", "cipher", "PQC-3"),
        "SHA-384": ("SAFE", "INFO", "hash", "PQC-4"),
    },
    "f5.conf": {
        "RSA (key size not shown)": ("VULNERABLE", "MEDIUM", "sig", "PQC-2"),
        "Static RSA key exchange (no forward secrecy)": ("VULNERABLE", "HIGH", "kex", "PQC-2"),
        "ECC P-256 / secp256r1 (classical fallback)": ("VULNERABLE", "LOW", "fallback", "PQC-2"),
        "RC4": ("WEAK", "CRITICAL", "cipher", "PQC-2"),
        "X25519MLKEM768": ("SAFE", "INFO", "kex", "PQC-2"),
        "AES-256-GCM": ("SAFE", "INFO", "cipher", "PQC-2"), "SHA-384": ("SAFE", "INFO", "hash", "PQC-2"),
    },
}


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_every_setting_of_the_device_is_read_right(name):
    got = {f.title.split(": ", 1)[-1]: (f.quantum_status, f.severity, f.pqc_role, f.control_id) for f in read(name)}
    assert got == EXPECTED[name]


@pytest.mark.parametrize("name, platform", [
    ("cisco_ios.cfg", "cisco"), ("cisco_asa.cfg", "cisco"), ("fortigate.cfg", "fortios"), ("paloalto.set", "panos"),
    ("paloalto.xml", "panos"), ("junos.set", "junos"), ("f5.conf", "f5")])
def test_the_vendor_is_recognised(name, platform):
    with open(os.path.join(HERE, name), encoding="utf-8") as f:
        assert pqc_fixes.platform_of(f.read(), name) == platform


# ── What to do about it, for this device ──────────────────────────────────────

def _steps(name, algorithm):
    f = next(f for f in read(name) if f.title.endswith(algorithm))
    return f.remediation + " " + f.remediation_actionable


def test_the_advice_is_the_device_s_own_setting():
    assert "set addke1 36" in _steps("fortigate.cfg", "Diffie-Hellman Group 14 (2048-bit)")
    assert "pqc mlkem768 optional" in _steps("cisco_ios.cfg", "Diffie-Hellman Group 20 (ECP-384)")
    assert "PAN-OS 11.2" in _steps("paloalto.set", "Diffie-Hellman Group 20 (ECP-384)")
    assert "ssl-static-key-ciphers disable" in _steps("fortigate.cfg", "Static RSA key exchange (no forward secrecy)")
    # No vendor fact was checked for Junos: no version is named.
    junos = _steps("junos.set", "Diffie-Hellman Group 20 (ECP-384)")
    assert "RFC 9370" in junos and "Junos" not in junos


def test_an_ssh_method_of_a_router_gets_ssh_advice_not_vpn_advice():
    text = _steps("cisco_ios.cfg", "Diffie-Hellman group14 (2048-bit MODP, SSH)")
    assert "SSH" in text and "tunnel" not in text and "sshd" not in text


def test_a_short_vpn_group_is_replaced_now():
    text = _steps("fortigate.cfg", "Diffie-Hellman Group 5 (1536-bit)")
    assert "below 2048 bits" in text and "group 19, 20 or 21" in text and "set addke1 36" in text


# ── Both halves of one key exchange ───────────────────────────────────────────

def test_fortigate_group_beside_ml_kem_is_half_of_a_hybrid():
    def phase1(addke):
        return ('config vpn ipsec phase1-interface\n    edit "a"\n        set dhgrp 21\n' + addke + '    next\nend\n')
    assert "Diffie-Hellman Group 21 (ECP-521)" in judge(phase1(""))
    both = judge(phase1("        set addke1 37\n"))
    assert set(both) == {"ML-KEM-1024 (IKEv2 additional key exchange)"}
    optional = judge(phase1("        set addke1 37 0\n"))
    assert optional["Diffie-Hellman Group 21 (ECP-521) (classical fallback)"].severity == "LOW"
    other = judge('config vpn ipsec phase1-interface\n    edit "a"\n        set dhgrp 21\n        set addke1 36\n    next\n'
                  '    edit "b"\n        set dhgrp 14\n    next\nend\n')
    assert "Diffie-Hellman Group 14 (2048-bit)" in other and "Diffie-Hellman Group 21 (ECP-521)" not in other


def test_cisco_group_beside_ml_kem():
    base = "crypto ikev2 proposal P\n encryption aes-gcm-256\n prf sha384\n group 20\n"
    assert "Diffie-Hellman Group 20 (ECP-384)" in judge(base)
    assert "Diffie-Hellman Group 20 (ECP-384) (classical fallback)" in judge(base + " pqc mlkem768 optional\n")
    required = judge(base + " pqc mlkem768 required\n!\ncrypto ikev2 proposal Q\n group 19\n")
    assert "ML-KEM-768" in required and "Diffie-Hellman Group 19 (ECP-256)" in required
    assert not [n for n in required if "Group 20" in n]


# ── Words that only look like it ──────────────────────────────────────────────

def test_numbers_that_are_not_key_exchange_groups():
    assert not judge("interface Vlan10\n standby 5 ip 10.0.0.254\n standby 5 priority 110\naaa group server radius RAD-GROUP-2\n"
                     "line vty 0 4\n access-class 23 in\nobject-group network GROUP-14\nset group 14\n")


def test_tls_versions_in_every_spelling():
    for text, name in (("set admin-https-ssl-versions tlsv1-1", "TLS 1.1"), ("min-version tls1-0", "TLS 1.0"),
                       ("min-version tls1-1", "TLS 1.1"), ("ssl_protocols TLSv1;", "TLS 1.0"),
                       ("MinimumProtocolVersion: TLSv1_2016", "TLS 1.0")):
        assert name in judge(text), text
    for text in ("set admin-https-ssl-versions tlsv1-2 tlsv1-3", "min-version tls1-2", "protocol: TLSv1_2",
                 "protocol: TLSv1_3"):
        assert not [n for n in judge(text) if n.startswith("TLS 1.")], text


def test_tls13_state_of_devices():
    assert _tls_state("    set admin-https-ssl-versions tlsv1-2 tlsv1-3")[0] is True
    assert _tls_state("    set admin-https-ssl-versions tlsv1-1 tlsv1-2") == (False, ["TLSv1.1", "TLSv1.2"])
    assert _tls_state("set shared ssl-tls-service-profile M protocol-settings max-version tls1-2")[0] is False
    assert _tls_state("    options { dont-insert-empty-fragments no-tlsv1.3 }")[0] is False
    assert _tls_state("# options { no-tlsv1.3 }")[0] is None
    assert _tls_state("ip http tls-version TLSv1.2")[0] is False


def test_rsa_key_of_a_router():
    got = judge("crypto key generate rsa general-keys label SSH modulus 1024\n")
    assert got["RSA1024"].severity == "CRITICAL"
    got = judge("crypto pki trustpoint T\n rsakeypair TP-self-signed-1234567890 2048\n")
    assert list(got) == ["RSA2048"]
