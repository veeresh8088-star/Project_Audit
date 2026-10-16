# -*- coding: utf-8 -*-
"""The knowledge loop of a framework audit (ISO 27001, NIST, SOC 2 ...) is per
session.

  - A result the auditor rejected is remembered for the session; a rerun of the
    session that reaches it again (same control, same verdict) is carried
    forward as rejected, with who, why and when -- the rerun used to delete the
    findings and bring the rejected result back.
  - Restoring or changing the finding forgets it.
  - The accept / modify priors the model is given come from the same session
    only; no session, no hints.
  - Another session -- another client -- is never steered by these decisions.
"""
import io
import os

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import src.backend.api.audit as audit_ep
import src.database.db as db_mod
from src.backend.iso.feedback import get_auditor_feedback_few_shot
from src.backend.vapt import dismissed
from src.database.db import AuditorFeedback, AuditReport, Base, Finding

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CTRL = "8.13 Information Backup"


@pytest.fixture
def db(tmp_path, monkeypatch):
    eng = create_engine("sqlite:///" + str(tmp_path / "k.db"))
    Base.metadata.create_all(eng)
    S = sessionmaker(bind=eng)
    monkeypatch.setattr(audit_ep, "SessionLocal", S)
    monkeypatch.setattr(db_mod, "SessionLocal", S)
    monkeypatch.setattr(audit_ep, "_require_auth", lambda _r: {"username": "lead.auditor", "role": "admin"})
    monkeypatch.setattr(audit_ep, "_assert_session_access", lambda *a, **k: None)
    monkeypatch.setattr(audit_ep, "log_system_event", lambda *a, **k: None)
    s = S()
    rep = AuditReport(session_id="iso-a", session_title="client A", framework="ISO 27001")
    s.add(rep)
    s.flush()
    f = Finding(report_id=rep.id, control_id=CTRL, control_name=CTRL, status="Non-Compliant",
                final_result="NON_COMPLIANT", severity="P3 Medium",
                description="Missing Requirements: Backup logs", evidence_snippet="RTO 3 h 12 min", recommendation="r")
    s.add(f)
    s.commit()
    fid = f.id
    s.close()
    return S, fid


def _put(fid, **kw):
    return audit_ep.api_update_finding(fid, audit_ep.UpdateFindingRequest(**kw), object())


def _memory(S, session_id):
    s = S()
    try:
        return dismissed.load(s, session_id)
    finally:
        s.close()


# ── the key ──────────────────────────────────────────────────────────────────

def test_the_key_is_the_control_and_the_verdict():
    k = dismissed.control_key(CTRL, "non_compliant", CTRL)
    assert k == dismissed.control_key(CTRL, "NON_COMPLIANT", CTRL)
    assert k != dismissed.control_key(CTRL, "COMPLIANT", CTRL), "another verdict is a new result"
    assert dismissed.is_suppressible(k)
    assert dismissed.control_key("", "COMPLIANT") == "" and dismissed.control_key(CTRL, "") == ""


def test_a_checklist_question_is_told_apart_by_its_words():
    """Checklist items are numbered Q1, Q2 ... in every checklist."""
    assert (dismissed.control_key("Q1", "NON_COMPLIANT", "Is MFA enforced for admins?")
            != dismissed.control_key("Q1", "NON_COMPLIANT", "Are backups encrypted?"))


def test_vapt_keys_are_judged_as_before():
    assert not dismissed.is_suppressible("tool:screenshot|title:xss|target:web application endpoint")
    assert dismissed.is_suppressible("nessus:42873|target:10.20.30.40:443/tcp")


# ── recording, per session ───────────────────────────────────────────────────

def test_a_rejection_is_remembered_for_its_session_only(db):
    S, fid = db
    _put(fid, status="Rejected", reject_reason="False positive", comment="restore test meets the RTO")
    mem = _memory(S, "iso-a")
    key = dismissed.control_key(CTRL, "NON_COMPLIANT", CTRL)
    assert key in mem
    assert (mem[key].reason, mem[key].comment, mem[key].decided_by) == (
        "False positive", "restore test meets the RTO", "lead.auditor")
    assert _memory(S, "iso-b") == {}


def test_restoring_forgets_it(db):
    S, fid = db
    _put(fid, status="Rejected", reject_reason="False positive", comment="restore test meets the RTO")
    _put(fid, status="Non-Compliant")
    assert _memory(S, "iso-a") == {}


def test_changing_the_verdict_forgets_it(db):
    S, fid = db
    _put(fid, status="Rejected", reject_reason="Out of scope", comment="backups run by the parent company")
    _put(fid, status="Compliant")
    assert _memory(S, "iso-a") == {}


def test_the_carried_note_says_who_why_and_when(db):
    S, fid = db
    _put(fid, status="Rejected", reject_reason="False positive", comment="restore test meets the RTO")
    note = dismissed.note_for(list(_memory(S, "iso-a").values())[0], run="audit run")
    assert note.startswith("Carried forward: rejected in an earlier audit run of this session as false positive by lead.auditor on ")
    assert '"restore test meets the RTO"' in note and "Restore it to report it again." in note


# ── the rerun carries it forward ─────────────────────────────────────────────

def test_the_iso_worker_carries_the_session_decisions_into_a_rerun():
    """_run_ollama_bg deletes the session's findings and writes the rerun's: it
    reads the session's memory first and applies it by control and verdict."""
    src = io.open(os.path.join(ROOT, "src", "backend", "jobs", "runner.py"), encoding="utf-8").read()
    start = src.index("def _run_ollama_bg(")
    body = src[start:src.index("\ndef ", start + 10)]
    delete_at = body.index("db_write.query(Finding).filter(Finding.report_id == report.id).delete()")
    load_at = body.index("_session_memory = _supp.load(db_write, _sid)")
    assert delete_at < load_at
    assert '_supp.control_key(_cid, f.get("final_result"), _cname)' in body
    assert 'status=_kept.get("status", "COMPLIANT" if is_comp else f_status)' in body
    assert '_supp.note_for(_decision, run="audit run")' in body


# ── the model's priors: this session's only ──────────────────────────────────

def test_the_model_gets_this_sessions_priors_only(db):
    S, fid = db
    _put(fid, status="Accepted")
    assert "recorded it as NON_COMPLIANT" in get_auditor_feedback_few_shot([CTRL], session_id="iso-a")
    assert get_auditor_feedback_few_shot([CTRL], session_id="iso-b") == ""
    assert get_auditor_feedback_few_shot([CTRL]) == "", "no session, no hints"


def test_feedback_rows_carry_their_session(db):
    S, fid = db
    _put(fid, status="Rejected", reject_reason="False positive", comment="restore test meets the RTO")
    s = S()
    rows = s.query(AuditorFeedback).all()
    s.close()
    assert rows and all(r.session_id == "iso-a" for r in rows)


def test_the_graph_is_given_the_session():
    steps = io.open(os.path.join(ROOT, "src", "backend", "iso", "steps.py"), encoding="utf-8").read()
    assert 'session_id=state.get("session_id")' in steps
    runner = io.open(os.path.join(ROOT, "src", "backend", "jobs", "runner.py"), encoding="utf-8").read()
    assert '"session_id": checkpoint_session_id,' in runner
