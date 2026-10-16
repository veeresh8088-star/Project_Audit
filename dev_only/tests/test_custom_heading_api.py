# -*- coding: utf-8 -*-
"""The heading an auditor sets in Modify comes back with the findings.

    pytest dev_only/tests/test_custom_heading_api.py -v

Modify saved custom_heading and both reports printed it, but /audit/findings
never returned it, so the VAPT card kept the scanner's name and reopening Modify
showed the old name again. Checked in a browser: after Modify the card shows
the new heading, and so does the dialog when reopened.
"""
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import src.backend.api.audit as audit_ep
from src.database.db import AuditReport, Base, Finding


@pytest.fixture
def api(tmp_path, monkeypatch):
    eng = create_engine("sqlite:///" + str(tmp_path / "heading.db"))
    Base.metadata.create_all(eng)
    S = sessionmaker(bind=eng)
    monkeypatch.setattr(audit_ep, "SessionLocal", S)
    monkeypatch.setattr(audit_ep, "_require_auth", lambda _r: {"username": "a", "role": "admin"})
    monkeypatch.setattr(audit_ep, "_assert_session_access", lambda *a, **k: None)
    app = FastAPI()
    app.include_router(audit_ep.router, prefix="/api")
    s = S()
    rep = AuditReport(session_id="heading-api", session_title="h", framework="VAPT Framework Controls", created_by="a")
    s.add(rep)
    s.commit()
    s.add(Finding(report_id=rep.id, control_id="VAPT-4", control_name="Reflected Cross-Site Scripting",
                  severity="HIGH", status="Non-Compliant", final_result="NON_COMPLIANT",
                  custom_heading="Reflected XSS in the search box"))
    s.add(Finding(report_id=rep.id, control_id="VAPT-5", control_name="SQL injection",
                  severity="HIGH", status="Non-Compliant", final_result="NON_COMPLIANT"))
    s.commit()
    s.close()
    return TestClient(app)


def test_the_findings_carry_the_custom_heading(api):
    rows = api.get("/api/audit/findings", params={"session_id": "heading-api"}).json()["findings"]
    by_name = {r["control_name"]: r for r in rows}
    assert by_name["Reflected Cross-Site Scripting"]["custom_heading"] == "Reflected XSS in the search box"
    assert by_name["SQL injection"]["custom_heading"] == ""                  # none set: empty, not missing
    assert by_name["Reflected Cross-Site Scripting"]["control_name"] == "Reflected Cross-Site Scripting"
