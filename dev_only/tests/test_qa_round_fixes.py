# -*- coding: utf-8 -*-
"""What the role-by-role QA pass of 2026-10-23 found, fixed.

    pytest dev_only/tests/test_qa_round_fixes.py -v

- Sign-in: the password step answered with the account's authenticator QR --
  an otpauth:// URI holding its TOTP secret -- so a correct password alone gave
  away the second factor. It returns only that a code is needed now.
- Two auditee accounts were created by the app itself, with a password written
  in its code, when none existed; the page listed them as report recipients.
  They are not created, and that password no longer signs in.
- Forgot Password answered "Account not found" for an unknown username.
- The assistant said "CVE-2016-2183 is not present in this session" about a
  session whose SWEET32 finding carries it: it was never told a finding's CVSS,
  CVE/CWE or CIA impact. It also named the session by its internal id.
- Selective scope: see test_selective_policy_scope.py (stack-gated).
- Every Nessus finding read "Confidence: Certain", a rating Nessus never gives;
  a .txt file was badged XML; the admin log's Filter Auditor box filtered only
  the download.
- The VAPT summary called a posture with an open High "stable"; a fix's re-test
  step browsed to the IP of a certificate issued for a host name.
"""
import io
import json
import os
import re
from types import SimpleNamespace

import pyotp
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import src.backend.api.login as login
import src.backend.security.passwords as passwords
from src.backend.security.passwords import _hash_pw
from src.backend.api.audit import _chat_finding_line
from src.backend.jobs.runner import _with_policy_documents
from src.backend.vapt.parsers.finding_schema import Finding as PF
from src.backend.reports import export as rx
from src.backend import prompts as P
from src.database.db import Base, User

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SECRET = pyotp.random_base32()
PW = "Owner@2026Box!"


def _read(*parts):
    return io.open(os.path.join(ROOT, *parts), encoding="utf-8").read()


@pytest.fixture
def auth(tmp_path, monkeypatch):
    eng = create_engine("sqlite:///" + str(tmp_path / "auth.db"))
    Base.metadata.create_all(eng)
    S = sessionmaker(bind=eng)
    monkeypatch.setattr(login, "SessionLocal", S)
    monkeypatch.setattr(passwords, "SessionLocal", S)
    monkeypatch.setattr(login, "log_system_event", lambda *a, **k: None)
    monkeypatch.setattr(login, "_require_auth", lambda _r: {"username": "a", "role": "auditor"}, raising=False)
    s = S()
    s.add(User(username="owner@testmail.com", password_hash=_hash_pw(PW), role="auditor", totp_secret=SECRET))
    s.commit()
    s.close()
    app = FastAPI()
    app.include_router(login.router, prefix="/api")
    return {"S": S, "client": TestClient(app)}


# ── sign-in ──────────────────────────────────────────────────────────────────

def test_a_correct_password_does_not_hand_out_the_second_factor(auth):
    r = auth["client"].post("/api/auth/login", json={"username": "owner@testmail.com", "password": PW})
    assert r.status_code == 200
    body = r.json()
    assert body["requires_otp"] is True and "qr_code_base64" not in body
    assert SECRET not in json.dumps(body)
    # The code from the account's own authenticator still signs in.
    v = auth["client"].post("/api/auth/verify-otp", json={"username": "owner@testmail.com",
                                                           "otp_code": pyotp.TOTP(SECRET).now(),
                                                           "login_ticket": body["login_ticket"]})
    assert v.status_code == 200 and v.json()["token"]


def test_no_auditee_is_created_with_a_password_from_the_code(auth, monkeypatch):
    import src.backend.api.audit as audit_ep           # noqa: F401  (_require_auth lives in login)
    monkeypatch.setattr(login, "_require_auth", lambda _r: {"username": "a", "role": "auditor"})
    r = auth["client"].get("/api/auth/auditees")
    assert r.status_code == 200 and r.json()["auditees"] == []
    s = auth["S"]()
    try:
        assert s.query(User).filter(User.role == "auditee").count() == 0
    finally:
        s.close()


@pytest.mark.parametrize("name", ["auditee@organization.com", "auditee2@organization.com"])
def test_an_install_that_has_them_cannot_sign_in_with_that_password(auth, name):
    s = auth["S"]()
    s.add(User(username=name, password_hash=_hash_pw("Auditee@123"), role="auditee", totp_secret=SECRET))
    s.commit()
    s.close()
    r = auth["client"].post("/api/auth/login", json={"username": name, "password": "Auditee@123"})
    assert r.status_code == 403 and "default password" in r.json()["detail"]


def test_the_page_no_longer_offers_them_as_recipients():
    js = _read("src", "frontend", "app.js")
    body = js[js.index("async function populateAuditeeSelector("):js.index("// ── FILE UPLOAD & EVIDENCE COLLECTOR ENGINE")]
    assert "auditee@organization.com" not in body and "No auditee account yet" in body


def test_forgot_password_does_not_say_which_usernames_exist(auth):
    c = auth["client"]
    known = c.post("/api/auth/forgot-password/request", json={"username": "owner@testmail.com"})
    unknown = c.post("/api/auth/forgot-password/request", json={"username": "nobody@testmail.com"})
    assert known.status_code == unknown.status_code == 200
    assert known.json()["message"] == unknown.json()["message"]
    reset = c.post("/api/auth/forgot-password/reset",
                   json={"username": "nobody@testmail.com", "otp_code": "123456", "new_password": "Changed@2026Box!"})
    wrong = c.post("/api/auth/forgot-password/reset",
                   json={"username": "owner@testmail.com", "otp_code": "000000", "new_password": "Changed@2026Box!"})
    assert reset.status_code == wrong.status_code == 401 and reset.json() == wrong.json()


# ── the assistant ────────────────────────────────────────────────────────────

def _vapt(**kw):
    base = dict(control_id="VAPT-14", control_name="SSL Medium Strength Cipher Suites Supported (SWEET32)",
                status="Non-Compliant", final_result=None, severity="HIGH", severity_score=7.5,
                cve_refs="CVE-2016-2183", cia_impact="C:HIGH | I:NONE | A:NONE (estimated from CWE-326)",
                target="10.20.30.40:443/tcp (www)", source_tool="Nessus", source_files="scan.nessus",
                description="Medium strength ciphers.", reasoning="", is_saved_to_shakthi=False,
                quantum_status="")
    base.update(kw)
    return SimpleNamespace(**base)


def test_the_assistant_is_told_each_findings_cvss_cve_and_cia():
    line = _chat_finding_line(_vapt(), is_scan=True)
    assert "CVSS=7.5" in line and "CVE/CWE=CVE-2016-2183" in line
    assert "CIA impact=C:HIGH | I:NONE | A:NONE (estimated from CWE-326)" in line
    bare = _chat_finding_line(_vapt(severity_score=0.0, cve_refs=None, cia_impact=None), is_scan=True)
    assert "CVSS=none assigned" in bare and "CVE/CWE=none" in bare and "CIA impact" not in bare


def test_the_assistant_names_the_session_by_its_title():
    src = _read("src", "backend", "api", "audit.py")
    body = src[src.index("def api_send_chat_message("):]
    body = body[:body.index("\n@router")]
    assert "session_id=session_name, finding_count=" in body
    assert "`{session_id}`" not in body


# ── Selective scope (the helper; the run is in test_selective_policy_scope.py) ──

FILES = ["Backup_and_Restore_Policy.docx", "Restore_Test_Report_Mar2025.docx",
         "NTP_Configuration_Record.txt", "Logging_and_Monitoring_Policy.docx"]
TEXTS = {"Backup_and_Restore_Policy.docx": "3.1 Backups SHALL run nightly with 30-day retention.",
         "Logging_and_Monitoring_Policy.docx": "3.4  Clock synchronisation SHALL be maintained across all logging sources.",
         "NTP_Configuration_Record.txt": "System clock synchronized: yes."}


def test_a_name_match_without_a_policy_is_given_the_policy_that_names_its_subject():
    assert _with_policy_documents(["NTP_Configuration_Record.txt"], FILES, "8.17 Clock Synchronization", TEXTS) == [
        "NTP_Configuration_Record.txt", "Logging_and_Monitoring_Policy.docx"]


def test_a_policy_about_something_else_is_not_added():
    """Given every policy, 8.17 was failed on the Backup policy's review date."""
    got = _with_policy_documents(["NTP_Configuration_Record.txt"], FILES, "8.17 Clock Synchronization", TEXTS)
    assert "Backup_and_Restore_Policy.docx" not in got
    assert _with_policy_documents(["x.txt"], ["x.txt", "Backup_Policy.docx"], "5.15 Access Control",
                                  {"Backup_Policy.docx": "Access to backups is controlled."}) == ["x.txt"]
    assert _with_policy_documents(["x.txt"], ["x.txt", "Access_Control_Policy.docx"], "5.15 Access Control",
                                  {"Access_Control_Policy.docx": "Access control SHALL be role based."}) == [
        "x.txt", "Access_Control_Policy.docx"]


def test_a_control_that_matched_a_policy_by_name_is_left_as_it_was():
    assert _with_policy_documents(["Backup_and_Restore_Policy.docx"], FILES, "8.13 Information Backup", TEXTS) == [
        "Backup_and_Restore_Policy.docx"]
    assert _with_policy_documents(["ntp.txt"], ["ntp.txt", "scan.nessus"], "8.17 Clock Synchronization", {}) == ["ntp.txt"]


def test_only_selective_adds_them():
    src = _read("src", "backend", "jobs", "runner.py")
    assert '_selective = str(scoping_mode or "").upper() == "MANUAL"' in src
    assert src.count("_with_policy_documents(") == 3          # the definition and two uses, each gated
    assert src.count("if _selective else tier2_matched") == 1 and src.count("if _selective else tier3_matched") == 1


# ── confidence, badges, the admin log ────────────────────────────────────────

def test_a_tool_that_states_no_confidence_gets_none():
    assert PF(title="x", severity="HIGH").confidence == ""
    from src.backend.vapt.parsers.nessus_parser import NessusParser
    data = _read("dev_only", "tests", "fixtures", "two_host_findings.nessus")
    act, info = NessusParser().parse("two.nessus", data)
    assert act and all(not f.confidence for f in list(act) + list(info or []))
    assert rx._vapt_confidence({"source_tool": "Nessus", "confidence": ""}) == ""


def test_a_text_file_is_badged_txt():
    js = _read("src", "frontend", "app.js")
    assert js.count('["txt", "log", "conf", "cfg", "ini"].includes(ext)') == 3
    assert '["xml", "json", "txt", "html", "htm"]' not in js


def test_filter_auditor_filters_the_list_shown():
    js = _read("src", "frontend", "app.js")
    assert 'id="admin-log-auditor-filter"\n                        type="text" oninput="filterAdminLogRows()"' in js \
        or 'oninput="filterAdminLogRows()"' in js
    load = js[js.index("async function loadAdminOverridesData("):js.index("function filterAdminLogRows(")]
    assert "filterAdminLogRows();" in load


# ── the VAPT prompts ─────────────────────────────────────────────────────────

def test_the_summary_does_not_call_a_posture_with_an_open_high_stable():
    assert "While a CRITICAL or HIGH finding is listed, never call the posture stable" in P.EXECUTIVE_SUMMARY_PROMPT


def test_a_scanners_note_beside_an_address_is_not_a_host_in_the_summary():
    """Found on the live run: "the assessment targeted the (www) host"."""
    from src.backend.vapt.summary import summarise_findings
    hosts = summarise_findings([{"target": "10.20.30.40:443/tcp (www)", "severity": "HIGH"},
                                {"target": "https://shop.test/catalog [category parameter]", "severity": "LOW"},
                                {"target": "https://[2001:db8::1]/login", "severity": "LOW"}])["hosts"]
    # Each as the machine it names (vapt/summary._machine): port and path are not hosts.
    assert hosts == ["10.20.30.40", "2001:db8::1", "shop.test"]


def test_the_summary_counts_machines_not_their_ports():
    """3 machines were "seven hosts": each host:port counted on its own."""
    from src.backend.vapt.summary import summarise_findings
    hosts = summarise_findings([{"target": t, "severity": "HIGH"} for t in (
        "10.20.30.40:22/tcp", "10.20.30.40:443/tcp", "10.20.30.40:8009/tcp", "10.20.30.41:445/tcp",
        "10.20.30.41:3389/tcp", "app03", "https://shop.test/login", "https://shop.test/admin")])["hosts"]
    assert hosts == ["10.20.30.40", "10.20.30.41", "app03", "shop.test"]


def test_the_summary_is_not_cut_off_while_the_model_writes(monkeypatch):
    """A customer's CPU took over 10 minutes and the report kept the standard text."""
    import src.backend.ai.client as llm
    from src.backend.vapt.summary import generate_report_narrative
    sent = {}

    def fake(prompt, model, **kw):
        sent.update(kw)
        return '{"overview": "' + "o" * 60 + '", "recommendations": "' + "r" * 60 + '"}'
    monkeypatch.setattr(llm, "query_llm", fake)
    assert generate_report_narrative([{"title": "T", "severity": "HIGH", "target": "h"}], model="m")
    assert sent["no_time_limit"] is True and sent["timeout"] is None
    generate_report_narrative([{"title": "T", "severity": "HIGH", "target": "h"}], model="m", timeout=5)
    assert sent["no_time_limit"] is False and sent["timeout"] == 5          # a caller's own ceiling stands


def test_the_re_test_step_uses_the_host_name_the_evidence_gives():
    assert "by\n     the host name its evidence gives (a URL, or a certificate's CN)" in P.REMEDIATION_POINTWISE_PROMPT
