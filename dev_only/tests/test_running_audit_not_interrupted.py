# -*- coding: utf-8 -*-
"""An audit that is still running is not offered as "interrupted".

Seen while writing the user manual: signing in a second time while an ISO audit
was running brought up "Audit Scan Interrupted -- Resume Analysis / Discard &
Reset" for that very audit. Its checkpoint is in_progress, which the endpoint
treated the same as a stopped run. Resume would start the same controls a
second time; Discard would throw away the record of a live run.

Also here: without ?username= the endpoint filtered by nobody, so any signed-in
user saw every user's unfinished audits.
"""
import json
import uuid

import pytest
from fastapi import HTTPException

from src.backend.api import audit as audit_ep
from src.backend.jobs.running import _bg_lock, _bg_running
from src.database.db import AuditCheckpoint, AuditReport, SessionLocal, force_master

OWNER = "pytest_owner_" + uuid.uuid4().hex[:6]
OTHER = "pytest_other_" + uuid.uuid4().hex[:6]


def _make(db, user, status):
    sid = "pytest_intr_" + uuid.uuid4().hex[:10]
    with force_master():
        db.add(AuditReport(session_id=sid, session_title="interrupted guard " + sid[-4:],
                           framework="ISO 27001", status="In Progress", created_by=user))
        db.add(AuditCheckpoint(session_id=sid, bg_key=sid, ai_model="llama.cpp",
                               file_names_json=json.dumps(["a.pdf"]), selected_sls_json=json.dumps([1, 2]),
                               completed_controls=1, total_controls=2, status=status))
        db.commit()
    return sid


@pytest.fixture
def db_rows(monkeypatch):
    db = SessionLocal()
    made = {"running": _make(db, OWNER, "in_progress"),
            "stopped": _make(db, OWNER, "interrupted"),
            "others": _make(db, OTHER, "interrupted")}
    monkeypatch.setattr(audit_ep, "_require_auth", lambda request: {"username": OWNER, "role": "auditor"})
    with _bg_lock:
        _bg_running.add(made["running"])
    yield made
    with _bg_lock:
        _bg_running.discard(made["running"])
    with force_master():
        for sid in made.values():
            db.query(AuditCheckpoint).filter(AuditCheckpoint.session_id == sid).delete()
            db.query(AuditReport).filter(AuditReport.session_id == sid).delete()
        db.commit()
    db.close()


def _offered(username):
    out = audit_ep.api_get_interrupted_checkpoints(request=None, username=username)
    return {s["session_id"] for s in out["interrupted_sessions"]}


def test_a_running_audit_is_not_offered(db_rows):
    offered = _offered(OWNER)
    assert db_rows["running"] not in offered
    assert db_rows["stopped"] in offered


def test_once_it_stops_it_is_offered(db_rows):
    with _bg_lock:
        _bg_running.discard(db_rows["running"])
    assert db_rows["running"] in _offered(OWNER)


def test_without_a_username_only_your_own_are_listed(db_rows):
    offered = _offered(None)
    assert db_rows["stopped"] in offered
    assert db_rows["others"] not in offered


def test_resume_and_discard_refuse_a_running_audit(db_rows):
    sid = db_rows["running"]
    with pytest.raises(HTTPException) as exc:
        audit_ep.api_resume_checkpoint({"session_id": sid}, None, None)
    assert exc.value.status_code == 409
    with pytest.raises(HTTPException) as exc:
        audit_ep.api_discard_checkpoint({"session_id": sid}, None)
    assert exc.value.status_code == 409
