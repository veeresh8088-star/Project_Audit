# -*- coding: utf-8 -*-
"""The PQC scan, checked as a lead PQC auditor would check it (2026-11-04).

dev_only/tests/fixtures/pqc holds thirteen configurations of the kinds a PQC
assessment receives (nginx, Apache, HAProxy, OpenSSH, strongSwan, certificate
dumps, Spring, Kubernetes, MySQL, AWS KMS, Authenticode, java.security).
expected_findings.json is what each must give -- written down before the scan
was run on them, nothing extra and nothing missing.

The defects these pin, found reviewing the scan's output on real configs:
  * an algorithm the evidence turns OFF was reported: "!MD5" in nginx's own
    default cipher string, "-TLSv1" in Apache's SSLProtocol, Java's
    disabledAlgorithms, sshd's "-" lists, HAProxy's "no-sslv3";
  * every quantum-vulnerable finding was "harvest now, decrypt later" and
    C:HIGH, signatures included (only key exchange is harvested);
  * HMAC-SHA1 was "SHA-1" with the SHA-1 collision CVE; a cipher suite's
    "-SHA" MAC was a finding of its own beside its CBC one;
  * "DES-CBC3-SHA" (3DES) was single DES; SSH's CBC got TLS's Lucky Thirteen
    CVE; IKE DH groups got Logjam's TLS-only CVE;
  * a TLS minimum of 1.2 and "TLSv1.2,TLSv1.3" were "TLSv1.2 VULNERABLE";
  * one MySQL listener was three findings in three controls (PQC-5/6/2);
  * almost every finding on an internet-facing web server was CRITICAL;
  * a SHA-1 or CBC finding was told to "replace with ML-KEM";
  * a LOW finding on a HIGH-priority asset scored a HIGH risk.
"""
import json
import os

import pytest

from src.backend.vapt import pqc_fixes, pqc_refs
from src.backend.vapt.parsers.pqc_parser import PQCParser

D = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "pqc")
EXPECTED = json.load(open(os.path.join(D, "expected_findings.json"), encoding="utf-8"))
_SEV = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


def _scan(name):
    a, i = PQCParser().parse(name, open(os.path.join(D, name), encoding="utf-8").read())
    return a + i


def _probe(text, name="probe.conf"):
    a, i = PQCParser().parse(name, text)
    return a + i


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_each_sample_gives_exactly_the_findings_a_lead_auditor_expects(name):
    got = sorted([f.title, f.quantum_status, f.severity, f.control_id] for f in _scan(name))
    assert got == EXPECTED[name]


@pytest.mark.parametrize("text", [
    "ssl_ciphers HIGH:!aNULL:!MD5:!RC4:!3DES;",
    "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\nSSLCipherSuite HIGH:!RC4",
    "jdk.tls.disabledAlgorithms=SSLv3, TLSv1, RC4, DES, \\\n    MD5withRSA, 3DES_EDE_CBC",
    "Ciphers -aes128-cbc,3des-cbc\nMACs -hmac-sha1",
    "bind :443 ssl crt site.pem no-sslv3 no-tlsv10",
    "priority = NORMAL:-VERS-TLS1.0:-VERS-TLS1.1",
])
def test_an_algorithm_the_evidence_turns_off_is_not_a_finding(text):
    weak = [f for f in _probe("TLS cipher configuration\n" + text) if f.quantum_status == "WEAK"]
    assert weak == [], [f.title for f in weak]


def test_a_schannel_protocol_set_to_disabled_is_not_a_finding():
    reg = ("Windows Registry Editor Version 5.00\n"
           "[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.0\\Server]\n"
           "\"Enabled\"=dword:00000000\n\"DisabledByDefault\"=dword:00000001\n")
    assert not [f for f in _probe(reg, "schannel.reg") if "TLS 1.0" in f.title or "TLSv1.0" in f.title]


def test_only_key_exchange_is_harvest_now_decrypt_later():
    for name in EXPECTED:
        for f in _scan(name):
            if f.quantum_status != "VULNERABLE":
                continue
            if f.pqc_role == "sig":
                assert "not exposed by this" in f.description, f.title
                assert f.cia_impact.startswith("C:LOW") and "I:HIGH" in f.cia_impact, (f.title, f.cia_impact)
            if f.pqc_role == "kex":
                assert "harvest now, decrypt later" in f.description, f.title
                assert f.cia_impact.startswith("C:HIGH"), (f.title, f.cia_impact)


def test_key_exchange_severity_follows_exposure_and_strength():
    for name in EXPECTED:
        for f in _scan(name):
            if f.quantum_status != "VULNERABLE" or f.pqc_role != "kex":
                continue
            bits = getattr(f, "_pqc_bits", None)
            if bits and bits < 2048:
                assert f.severity == "CRITICAL", f.title
            elif "not evidenced" in f.title:
                assert f.severity == ("MEDIUM" if f.exposure_context == "EXTERNAL" else "LOW"), f.title
            else:
                assert f.severity == ("HIGH" if f.exposure_context == "EXTERNAL" else "MEDIUM"), f.title


def test_hmac_sha1_is_not_the_sha1_collision():
    for name in ("sshd_config", "ipsec_branch.conf"):
        macs = [f for f in _scan(name) if f.title.endswith("HMAC-SHA1")]
        assert macs and all(f.severity == "LOW" and f.cve_list == [] for f in macs)


def test_cves_are_the_protocols_own():
    ssh_cbc = next(f for f in _scan("sshd_config") if "CBC" in f.title)
    tls_cbc = next(f for f in _scan("nginx_edge.conf") if "CBC" in f.title)
    assert ssh_cbc.cve_list == ["CVE-2008-5161"] and tls_cbc.cve_list == ["CVE-2013-0169"]
    for f in _scan("ipsec_branch.conf"):
        assert "CVE-2015-4000" not in f.cve_list, f.title          # Logjam is a TLS export-suite flaw


def test_3des_named_by_openssl_is_3des():
    titles = [f.title for f in _scan("apache_intranet.conf")]
    assert any(t.endswith("3DES / Triple DES") for t in titles)
    assert not any(t.endswith(": DES") for t in titles)


def test_weak_findings_are_never_told_to_use_a_pqc_standard():
    for name in EXPECTED:
        for f in _scan(name):
            if f.quantum_status == "WEAK":
                for std in ("ML-KEM", "ML-DSA", "FIPS 203", "FIPS 204"):
                    assert std not in f.remediation and std not in f.remediation_actionable, (f.title, std)


def test_a_tls_minimum_of_1_2_is_not_a_finding_and_1_2_only_is_a_gap():
    ok = _probe("server.ssl.enabled=true\nserver.ssl.enabled-protocols=TLSv1.2,TLSv1.3\n", "app.properties")
    assert not [f for f in ok if "TLS 1.3 not enabled" in f.title]
    assert any("TLS 1.3 not enabled" in f.title for f in _scan("spring_application.properties"))


def test_one_database_listener_is_one_finding_under_tls():
    fs = _scan("mysql_my.cnf")
    assert len(fs) == 1 and fs[0].control_id == "PQC-2" and fs[0].title.startswith("PQC Readiness Gap: MySQL TLS")


def test_risk_never_runs_more_than_one_level_above_severity():
    for name in EXPECTED:
        for f in _scan(name):
            if f.risk_band:
                assert _SEV.index(f.risk_band) <= _SEV.index(f.severity) + 1, (f.title, f.severity, f.risk_band)


def test_every_finding_cites_real_mitre_cwes_and_the_transition_dates():
    for name in EXPECTED:
        for f in _scan(name):
            d = dict(f.to_dict(), title=f.title, plugin_id=f.plugin_id)
            refs = pqc_refs.standards(d)
            if f.quantum_status in ("VULNERABLE", "WEAK"):
                assert refs and refs[0].split(":")[0] in ("CWE-327", "CWE-326", "CWE-328", "CWE-319"), refs
                assert "CWE-1240" not in " ".join(refs)
            if f.quantum_status == "VULNERABLE":
                assert any("deprecated after 2030, disallowed after 2035" in r for r in refs), refs


def test_the_coverage_answers_the_knowledge_files_questions_from_the_findings():
    findings = []
    for name in EXPECTED:
        for f in _scan(name):
            d = f.to_dict()
            d.update(title=f.title, control_id=f.control_id, source_files=name)
            findings.append(d)
    rows = {r["control"]: r for r in pqc_refs.coverage(findings)}
    assert [rows[f"PQC-{n}"]["status"] for n in range(1, 13)] == (
        ["Assessed"] * 5 + ["Not evidenced"] * 2 + ["Assessed"] * 2 + ["Manual review"] * 3)
    assert all(len(r["questions"]) == 2 and all(q["answer"] for q in r["questions"]) for r in rows.values())
    assert "sshd_config" in rows["PQC-3"]["questions"][0]["answer"]
    assert rows["PQC-7"]["guidance"]                     # nothing uploaded: the knowledge file's guidance


def test_a_signature_seen_only_in_the_cipher_suites_is_what_the_server_accepts():
    """The owner's Mozilla nginx config (2026-11-06) names ECDHE-RSA-* and ECDHE-ECDSA-* suites and no
    certificate (ssl_certificate /path/to/signed_cert_plus_intermediates), yet the advice said "Keep the RSA
    certificate for now". The suites say what the server accepts; a certificate in the evidence keeps its wording."""
    conf = ("server {\n    listen 443 ssl;\n    ssl_certificate /path/to/signed_cert_plus_intermediates;\n}\n"
            "ssl_protocols TLSv1.2 TLSv1.3;\n"
            "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;\n"
            "ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256;\n")
    sigs = {f.title.split(": ", 1)[1]: f for f in _probe(conf, "nginx.conf") if f.pqc_role == "sig"}
    assert sorted(sigs) == ["ECDSA", "RSA (key size not shown)"]
    for name, f in sigs.items():
        algo = name.split(" (")[0]
        assert (f.severity, f.quantum_status) == ("MEDIUM", "VULNERABLE"), name
        assert f"accepts {algo} certificates" in f.description and "not in this evidence" in f.description, \
            f.description
        assert "not exposed by this" in f.description
        assert f.remediation.startswith(f"The cipher suites accept {algo} certificates"), f.remediation
        assert "`ssl_certificate`" in f.remediation_actionable and "openssl x509 -in" in f.remediation_actionable
    # Apache and HAProxy name their own certificate setting.
    for name, setting in (("apache_intranet.conf", "`SSLCertificateFile`"), ("haproxy.cfg", "`crt`")):
        found = [f for f in _scan(name) if f.pqc_role == "sig"]
        assert found and all("not in this evidence" in f.description and setting in f.remediation_actionable
                             for f in found), (name, [f.remediation_actionable for f in found])
    # A certificate or key in the evidence: its own wording, as before.
    for name in ("certs_x509.txt", "nginx_edge.conf", "nginx_pqc_hybrid.conf", "ipsec_branch.conf"):
        for f in _scan(name):
            if f.pqc_role == "sig":
                assert "not in this evidence" not in f.description, (name, f.title)
                assert not f.remediation.startswith("The cipher suites accept"), (name, f.title)
    # Named by a suite first and by a certificate later in one file: the certificate decides.
    both = ("ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256;\n"
            "Certificate:\n    Signature Algorithm: ecdsa-with-SHA256\n")
    sig = [f for f in _probe(both, "edge.txt") if f.pqc_role == "sig" and "ECDSA" in f.title]
    assert len(sig) == 1 and "not in this evidence" not in sig[0].description, [f.description for f in sig]
    assert sig[0].remediation.startswith("Keep the ECDSA certificate for now"), sig[0].remediation


def test_the_advice_states_only_checked_versions():
    rec, steps = pqc_fixes.advise("ecc-x25519", "kex", "VULNERABLE", "Curve25519 / X25519", "openssh", {})
    assert "9.9" in steps and "mlkem768x25519-sha256" in steps
    rec, steps = pqc_fixes.advise("tls-gap", "kex", "VULNERABLE", "MySQL TLS", "mysql", {"gap": "not-evidenced"})
    assert "-starttls mysql`" in steps


def test_every_finding_survives_the_sessions_duplicate_check():
    """The runner drops findings that share a key. Keyed on the rule or the CVE,
    "DH modp2048" went as a duplicate of "DH modp1024", RSA2048 of RSA4096 in
    one certificate dump, and 3DES of DES (both SWEET32)."""
    for name in EXPECTED:
        fs = _scan(name)
        assert len({f.dedup_key() for f in fs}) == len(fs), name
    two = _probe("ssl_ciphers DES-CBC3-SHA:DES-CBC-SHA;\nssl_protocols TLSv1.2;")
    assert len({f.dedup_key() for f in two}) == len(two)
