# -*- coding: utf-8 -*-
"""What a PQC finding tells the client to do, for the assets and weaknesses added in December 2026: the right kind of fix,
the weakness and standard it cites, and no CVE box on the page."""
import os
import re
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, ROOT)
os.environ.setdefault("POSTGRES_PASSWORD", "")

from src.backend.vapt import pqc_refs
from src.backend.vapt.parsers.pqc_parser import PQCParser


def one(text, name, platform="", category="Server"):
    head = f"# @asset category={category}; platform={platform}; exposure=unknown; name=lab\n\n\n"
    actionable, informational = PQCParser().parse("evidence.conf", head + text + "\n")
    f = next(f for f in actionable + informational if f.title.split(": ", 1)[-1] == name)
    saved = {"title": f.title, "plugin_id": f.plugin_id, "quantum_status": f.quantum_status,
             "nist_80053_controls": f.nist_80053_controls}
    return f, f.remediation + " " + f.remediation_actionable, saved


@pytest.mark.parametrize("text, name, words, cwe", [
    ("ssl_ciphers TLS_RSA_WITH_NULL_SHA", "NULL cipher suites (no encryption)", "unencrypted", "CWE-319"),
    ("ssl_ciphers EXP-RC4-MD5", "Export-grade cipher suites (40 or 56-bit keys)", "40- and 56-bit", "CWE-326"),
    ("ssl_ciphers ADH-AES256-SHA", "Anonymous cipher suites (no server authentication)", "no identity", "CWE-322"),
    ("Ciphers blowfish-cbc", "Blowfish (64-bit block cipher)", "SWEET32", "CWE-327"),
    ("cipher = aes-256-ecb", "ECB-mode cipher", "AES-256-GCM", "CWE-327"),
    ("Diffie-Hellman 1024-bit", "Diffie-Hellman 1024-bit", "below 2048 bits", "CWE-326"),
])
def test_each_weakness_has_its_own_fix_and_weakness_id(text, name, words, cwe):
    _f, advice, saved = one(text, name)
    assert words in advice, advice
    assert pqc_refs.cwe_for(saved) == cwe
    assert pqc_refs.cwe_name(cwe)
    assert any(r.startswith(cwe + ": ") for r in pqc_refs.standards(saved))


def test_an_export_suite_is_not_called_a_short_rsa_key():
    _f, _a, saved = one("ssl_ciphers EXP-RC4-MD5", "Export-grade cipher suites (40 or 56-bit keys)")
    refs = " ".join(pqc_refs.standards(saved))
    assert "RSA and Diffie-Hellman keys below 2048" not in refs and "SP 800-52" in refs


def test_a_vpn_gateway_s_group_is_fixed_in_the_tunnel_not_in_tls():
    _f, advice, _s = one("DH group 19 (ECP-256)", "Diffie-Hellman Group 19 (ECP-256)", "ipsec", "VPN")
    assert "RFC 9370" in advice and "IKEv1 cannot carry ML-KEM" in advice
    assert "TLS" not in advice and "strongSwan" not in advice


def test_an_ssh_server_that_is_not_openssh_is_not_told_to_edit_sshd_config():
    _f, advice, _s = one("KexAlgorithms diffie-hellman-group14-sha256", "Diffie-Hellman group14 (2048-bit MODP, SSH)", "ssh",
                         "SSH / Remote Access")
    assert "SSH" in advice and "sshd" not in advice and "KexAlgorithms" not in advice


def test_a_key_that_wraps_data_keys_is_replaced_by_aes_not_by_a_tls_group():
    _f, advice, _s = one("KeySpec: RSA_4096\nKeyUsage: ENCRYPT_DECRYPT", "RSA4096", "aws-kms", "Cloud")
    assert "AES-256" in advice and "X25519MLKEM768" not in advice and "TLS" not in advice


def test_a_signing_key_in_a_key_store():
    _f, advice, _s = one("algorithm: EC_SIGN_P256_SHA256", "ECC P-256 / secp256r1", "gcp-kms", "Cloud")
    assert "ML-DSA" in advice and "AWS" not in advice


def test_windows_advice_names_the_update_that_brought_hybrid_groups():
    _f, advice, _s = one("Key exchange groups: X25519", "Curve25519 / X25519", "windows")
    assert "Enable-TlsEccCurve" in advice and "KB5099536" in advice


def test_a_load_balancer_in_aws_gets_a_listener_policy():
    _f, advice, _s = one("Key exchange groups: X25519", "Curve25519 / X25519", "aws-elb", "Load Balancer")
    assert "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09" in advice


def test_the_page_shows_no_cve_box_on_a_pqc_finding():
    with open(os.path.join(ROOT, "src", "frontend", "app.js"), encoding="utf-8") as fh:
        js = fh.read()
    at = js.index("CVE References (click to view on NVD)")
    assert re.search(r"isPqc \? \"\" : `\s*<div[^>]*>\s*<label[^>]*>[^<]*$", js[at - 400:at]), js[at - 400:at]
