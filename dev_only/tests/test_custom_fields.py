# -*- coding: utf-8 -*-
"""Fields the auditor adds to a finding in Modify ("+ Add field"): named by
them, saved with the finding, sent to the card, and printed with the finding in
every final report -- ISO (Word, and the PDF), VAPT and PQC (Word and PDF).
"""
import io
import json

import pytest
from docx import Document
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pypdf import PdfReader
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import src.backend.api.audit as audit_ep
from src.database.db import AuditReport, Base, Finding

ROWS = [{"name": "Business owner", "value": "Finance team"},
        {"name": "Retest date", "value": "30 Nov 2026"}]


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng = create_engine("sqlite:///" + str(tmp_path / "cf.db"))
    Base.metadata.create_all(eng)
    S = sessionmaker(bind=eng)
    monkeypatch.setattr(audit_ep, "SessionLocal", S)
    monkeypatch.setattr(audit_ep, "_require_auth", lambda _r: {"username": "lead.auditor", "role": "admin"})
    monkeypatch.setattr(audit_ep, "_assert_session_access", lambda *a, **k: None)
    monkeypatch.setattr(audit_ep, "log_system_event", lambda *a, **k: None)
    app = FastAPI()
    app.include_router(audit_ep.router, prefix="/api")
    return {"S": S, "client": TestClient(app)}


def _session(S, sid, framework, **finding):
    s = S()
    rep = AuditReport(session_id=sid, session_title=sid, framework=framework, created_by="a", status="Completed")
    s.add(rep)
    s.flush()
    row = Finding(report_id=rep.id, **finding)
    s.add(row)
    s.commit()
    fid = row.id
    s.close()
    return fid


def _vapt(S, sid="cf-vapt"):
    return _session(S, sid, "VAPT Framework Controls", control_id="VAPT-INJ-01", control_name="SQL injection in login",
                    severity="HIGH", severity_score=8.1, status="Non-Compliant", target="https://shop.test/login",
                    description="The username is concatenated into SQL.", recommendation="Use parameterised queries.",
                    evidence_snippet="username=admin' OR '1'='1", source_tool="Burp Suite")


def _put(c, fid, **body):
    return c.put(f"/api/audit/findings/{fid}", json=dict({"status": "Non-Compliant"}, **body))


def _texts(c, sid):
    docx = Document(io.BytesIO(c.get(f"/api/audit/export/docx?session_id={sid}").content))
    word = "\n".join(p.text for p in docx.paragraphs)
    word += "\n" + "\n".join(cell.text for t in docx.tables for r in t.rows for cell in r.cells)
    pdf = c.get(f"/api/audit/export/pdf?session_id={sid}")
    assert pdf.status_code == 200, pdf.text[:300]
    text = " ".join(" ".join(p.extract_text() or "" for p in PdfReader(io.BytesIO(pdf.content)).pages).split())
    return word, text


def test_added_fields_are_saved_sent_to_the_card_and_cleared(env):
    c, S = env["client"], env["S"]
    fid = _vapt(S)
    r = _put(c, fid, custom_fields=ROWS + [{"name": "", "value": ""}])        # an empty row is left out
    assert r.status_code == 200, r.text
    s = S()
    assert json.loads(s.get(Finding, fid).custom_fields) == ROWS
    s.close()
    got = c.get("/api/audit/findings?session_id=cf-vapt&include_info=true").json()["findings"][0]
    assert got["custom_fields"] == ROWS
    # Left out of a save, they stay; [] removes them.
    assert _put(c, fid, description="Edited.").status_code == 200
    assert c.get("/api/audit/findings?session_id=cf-vapt&include_info=true").json()["findings"][0]["custom_fields"] == ROWS
    assert _put(c, fid, custom_fields=[]).status_code == 200
    s = S()
    assert s.get(Finding, fid).custom_fields is None
    s.close()


def test_a_field_needs_both_its_name_and_its_value(env):
    c = env["client"]
    fid = _vapt(env["S"])
    r = _put(c, fid, custom_fields=[{"name": "Owner", "value": ""}])
    assert r.status_code == 422 and "Fill in a value for 'Owner'" in r.text
    r = _put(c, fid, custom_fields=[{"name": "", "value": "Finance"}])
    assert r.status_code == 422 and "Give each added field a name" in r.text
    r = _put(c, fid, custom_fields=[{"name": f"F{i}", "value": "v"} for i in range(21)])
    assert r.status_code == 422 and "at most 20" in r.text
    # Markup is kept as written (it is escaped where it is shown).
    assert _put(c, fid, custom_fields=[{"name": "Payload", "value": "<script>alert(1)</script>"}]).status_code == 200


def test_the_vapt_reports_print_them_with_the_finding(env):
    c = env["client"]
    _put(c, _vapt(env["S"]), custom_fields=ROWS)
    word, pdf = _texts(c, "cf-vapt")
    assert "Additional Details:" in word and "Business owner: Finance team" in word and "Retest date: 30 Nov 2026" in word
    assert "Additional Details:" in pdf and "Business owner: Finance team" in pdf and "Retest date: 30 Nov 2026" in pdf


def test_the_iso_reports_print_them_under_the_observation(env):
    c, S = env["client"], env["S"]
    fid = _session(S, "cf-iso", "ISO 27001", control_id="8.13", control_name="Information backup",
                   severity="P2 - High", status="Non-Compliant", final_result="NON_COMPLIANT",
                   description="No restore test since March 2025.", recommendation="Test restores quarterly.",
                   source_files="Backup_Policy.txt", policy_present="Yes", evidence_present="No")
    assert _put(c, fid, custom_fields=ROWS).status_code == 200
    word, pdf = _texts(c, "cf-iso")
    assert "Business owner: Finance team" in word and "Retest date: 30 Nov 2026" in word
    assert "Business owner: Finance team" in pdf


def test_the_pqc_reports_print_them_too(env):
    c, S = env["client"], env["S"]
    fid = _session(S, "cf-pqc", "PQC", control_id="PQC-1", control_name="Quantum-Vulnerable Algorithm Detected: RSA2048",
                   severity="CRITICAL", status="Non-Compliant", target="portal.test", quantum_status="VULNERABLE",
                   description="RSA-2048 certificate.", recommendation="Plan ML-KEM / ML-DSA migration.",
                   source_tool="PQC-Scan")
    assert _put(c, fid, custom_fields=ROWS).status_code == 200
    word, pdf = _texts(c, "cf-pqc")
    assert "Business owner: Finance team" in word
    assert "Business owner: Finance team" in pdf


def test_a_finding_without_them_prints_no_heading(env):
    c = env["client"]
    _vapt(env["S"])
    word, pdf = _texts(c, "cf-vapt")
    assert "Additional Details:" not in word and "Additional Details:" not in pdf
