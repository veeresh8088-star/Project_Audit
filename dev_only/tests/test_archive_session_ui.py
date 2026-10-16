# -*- coding: utf-8 -*-
"""Recent Sessions can archive a session, and undo it.

    pytest dev_only/tests/test_archive_session_ui.py -v

DELETE /audit/sessions/{id} archives a session (kept in full, off the list), but
no button called it, so sessions only ever piled up. Each Recent Sessions entry
now has Archive, with a confirm and an Undo that restores the status it had. A
running scan's session cannot be archived until the scan ends. Checked in a
browser: archive, undo, archive again.
"""
import io
import os

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import src.backend.api.audit as audit_ep
from src.database.db import AuditReport, Base

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
JS = io.open(os.path.join(ROOT, "src", "frontend", "app.js"), encoding="utf-8").read()


@pytest.fixture
def api(tmp_path, monkeypatch):
    eng = create_engine("sqlite:///" + str(tmp_path / "arch.db"))
    Base.metadata.create_all(eng)
    S = sessionmaker(bind=eng)
    monkeypatch.setattr(audit_ep, "SessionLocal", S)
    monkeypatch.setattr(audit_ep, "_require_auth", lambda _r: {"username": "a", "role": "auditor"})
    monkeypatch.setattr(audit_ep, "log_system_event", lambda *a, **k: None)
    s = S()
    s.add(AuditReport(session_id="arch-1", session_title="To archive", framework="ISO 27001",
                      created_by="a", status="Reviewed & Finalized"))
    s.commit()
    s.close()
    app = FastAPI()
    app.include_router(audit_ep.router, prefix="/api")
    return S, TestClient(app)


def _status(S):
    s = S()
    try:
        return s.query(AuditReport).filter(AuditReport.session_id == "arch-1").first().status
    finally:
        s.close()


def test_archive_and_undo_keep_the_status(api):
    S, client = api
    r = client.delete("/api/audit/sessions/arch-1").json()
    assert r["success"] and r["previous_status"] == "Reviewed & Finalized" and _status(S) == "Archived"
    assert client.post("/api/audit/sessions/arch-1/restore", params={"status": r["previous_status"]}).status_code == 200
    assert _status(S) == "Reviewed & Finalized"


def test_a_running_scan_cannot_be_archived(api):
    S, client = api
    with audit_ep._bg_lock:
        audit_ep._bg_running.add("arch-1")
    try:
        r = client.delete("/api/audit/sessions/arch-1")
        assert r.status_code == 409 and "archive it" in r.json()["detail"]
        assert _status(S) == "Reviewed & Finalized"
    finally:
        with audit_ep._bg_lock:
            audit_ep._bg_running.discard("arch-1")


def test_each_session_entry_has_archive_and_undo():
    body = JS[JS.index("function renderFilteredRecentSessionsList("):JS.index("function filterRecentSessionsList(")]
    assert 'class="archive-session-link"' in body
    assert "ev.stopPropagation();" in body and "archiveRecentSession(s.session_id" in body
    fn = JS[JS.index("async function archiveRecentSession("):JS.index("async function restoreArchivedSession(")]
    assert "confirm(" in fn and '{ method: "DELETE" }' in fn
    assert "showUndoToast(" in fn and "restoreArchivedSession(sessionId, data.previous_status)" in fn
    assert "/restore?status=" in JS[JS.index("async function restoreArchivedSession("):]
