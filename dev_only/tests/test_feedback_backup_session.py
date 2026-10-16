# -*- coding: utf-8 -*-
"""A feedback backup keeps each record's session.

    pytest dev_only/tests/test_feedback_backup_session.py -v

The knowledge loop uses a record only in the session it was made in. The backup
dropped the session, so every record restored from it had none and never
taught anything again. Export now writes the session; import relinks a record
to its session when that session exists here and keeps it as a record only when
it does not, and says how many of each. The same decision in two sessions is
two records, not a duplicate.
"""
import io
import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import src.backend.api.audit as audit_ep
from src.database.db import AuditorFeedback, AuditReport, Base


@pytest.fixture
def api(tmp_path, monkeypatch):
    eng = create_engine("sqlite:///" + str(tmp_path / "fb.db"))
    Base.metadata.create_all(eng)
    S = sessionmaker(bind=eng)
    monkeypatch.setattr(audit_ep, "SessionLocal", S)
    monkeypatch.setattr(audit_ep, "_require_auth", lambda _r: {"username": "a", "role": "auditor"})
    s = S()
    s.add(AuditReport(session_id="sess-here", session_title="here", framework="ISO 27001", created_by="a"))
    s.add(AuditorFeedback(control_id="8.13 Information Backup", finding="Backups are tested quarterly.",
                          corrected_status="Rejected", reject_reason="False positive", session_id="sess-here"))
    s.commit()
    s.close()
    app = FastAPI()
    app.include_router(audit_ep.router, prefix="/api")
    return S, TestClient(app)


def _rows(S):
    s = S()
    try:
        return sorted((r.control_id, r.session_id) for r in s.query(AuditorFeedback).all())
    finally:
        s.close()


def test_export_writes_the_session(api):
    _S, client = api
    rows = client.get("/api/audit/feedback/export").json()["feedback"]
    assert rows[0]["session_id"] == "sess-here"


def test_restoring_relinks_a_record_to_its_session(api):
    S, client = api
    backup = client.get("/api/audit/feedback/export").json()["feedback"]
    s = S()
    s.query(AuditorFeedback).delete()
    s.commit()
    s.close()
    r = client.post("/api/audit/feedback/import",
                    files={"file": ("b.json", io.BytesIO(json.dumps(backup).encode()), "application/json")}).json()
    assert r["success"] and r["linked"] == 1
    assert _rows(S) == [("8.13 Information Backup", "sess-here")]


def test_a_session_not_here_is_kept_as_a_record_only(api):
    S, client = api
    item = {"control_id": "8.15 Logging", "finding": "Logs kept 90 days.", "corrected_status": "Accepted",
            "session_id": "sess-elsewhere"}
    r = client.post("/api/audit/feedback/import",
                    files={"file": ("b.json", io.BytesIO(json.dumps([item]).encode()), "application/json")}).json()
    assert r["success"] and r["linked"] == 0 and "kept as records only" in r["message"]
    assert ("8.15 Logging", None) in _rows(S)


def test_the_same_decision_in_another_session_is_not_a_duplicate(api):
    S, client = api
    s = S()
    s.add(AuditReport(session_id="sess-two", session_title="two", framework="ISO 27001", created_by="a"))
    s.commit()
    s.close()
    item = {"control_id": "8.13 Information Backup", "finding": "Backups are tested quarterly.",
            "corrected_status": "Rejected", "reject_reason": "False positive", "session_id": "sess-two"}
    body = json.dumps([item]).encode()
    first = client.post("/api/audit/feedback/import", files={"file": ("b.json", io.BytesIO(body), "application/json")}).json()
    again = client.post("/api/audit/feedback/import", files={"file": ("b.json", io.BytesIO(body), "application/json")}).json()
    assert first["linked"] == 1 and again["linked"] == 0             # the second import is the duplicate
    assert "belong to a session" not in again["message"]              # nothing imported, nothing to say
    assert _rows(S).count(("8.13 Information Backup", "sess-two")) == 1
    assert ("8.13 Information Backup", "sess-here") in _rows(S)
