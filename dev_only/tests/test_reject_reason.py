# -*- coding: utf-8 -*-
"""Rejecting a finding records why -- False positive, False negative or Out of
scope -- and the auditor's comment, and the knowledge loop words its hint by it.

The Reject button used to ask for an optional reason in a browser prompt and
keep it only in a document-rejection note. Nothing said whether the finding was
a false alarm or a missed gap, and those teach the next audit opposite things.
"""
import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import src.backend.api.audit as audit_ep
from src.backend.iso.feedback import format_loop_hints
from src.backend.shared.finding_status import REJECT_REASONS, normalise_reject_reason
from src.database.db import AuditorFeedback, AuditReport, Base, Finding


@pytest.fixture
def db(tmp_path, monkeypatch):
    eng = create_engine("sqlite:///" + str(tmp_path / "r.db"))
    Base.metadata.create_all(eng)
    S = sessionmaker(bind=eng)
    monkeypatch.setattr(audit_ep, "SessionLocal", S)
    monkeypatch.setattr(audit_ep, "_require_auth", lambda _r: {"username": "lead.auditor", "role": "admin"})
    monkeypatch.setattr(audit_ep, "_assert_session_access", lambda *a, **k: None)
    monkeypatch.setattr(audit_ep, "log_system_event", lambda *a, **k: None)
    s = S()
    rep = AuditReport(session_id="iso-r", session_title="iso", framework="ISO 27001")
    s.add(rep)
    s.flush()
    f = Finding(report_id=rep.id, control_id="8.17 Clock Synchronization", control_name="8.17 Clock Synchronization",
                status="Non-Compliant", final_result="NON_COMPLIANT", severity="P2 High",
                description="NTP is not synchronised on the servers.", evidence_snippet="NTP synchronized: yes",
                recommendation="r")
    s.add(f)
    s.commit()
    fid = f.id
    s.close()
    return S, fid


def _put(fid, **kw):
    return audit_ep.api_update_finding(fid, audit_ep.UpdateFindingRequest(**kw), object())


def _row(S, fid):
    s = S()
    try:
        f = s.query(Finding).get(fid)
        return f.status, f.reject_reason, f.review_note, f.final_result
    finally:
        s.close()


def test_the_three_reasons_and_nothing_else():
    assert REJECT_REASONS == ("False positive", "False negative", "Out of scope")
    assert normalise_reject_reason("false_negative") == "False negative"
    assert normalise_reject_reason("OUT OF SCOPE") == "Out of scope"
    assert normalise_reject_reason("") == ""
    with pytest.raises(ValueError):
        normalise_reject_reason("because")


def test_reject_keeps_the_reason_the_comment_and_the_verdict(db):
    S, fid = db
    _put(fid, status="Rejected", reject_reason="False positive", comment="NTP shows synchronized: yes")
    status, reason, note, verdict = _row(S, fid)
    assert (status, reason, note) == ("Rejected", "False positive", "NTP shows synchronized: yes")
    assert verdict == "NON_COMPLIANT"          # a rejection says nothing about the control
    s = S()
    fb = s.query(AuditorFeedback).filter(AuditorFeedback.control_id == "8.17 Clock Synchronization").all()
    s.close()
    assert any(r.reject_reason == "False positive" and r.auditor_comments == "NTP shows synchronized: yes" for r in fb)


def test_restore_forgets_the_reason(db):
    S, fid = db
    _put(fid, status="Rejected", reject_reason="Out of scope", comment="server decommissioned")
    _put(fid, status="Non-Compliant")
    assert _row(S, fid)[1] is None


def test_an_unknown_reason_is_refused_and_nothing_changes(db):
    S, fid = db
    with pytest.raises(HTTPException) as e:
        _put(fid, status="Rejected", reject_reason="I disagree", comment="x")
    assert e.value.status_code == 400
    assert _row(S, fid)[0] == "Non-Compliant"


class _Fb(object):
    def __init__(self, reason, comment="NTP shows synchronized: yes"):
        self.control_id = "8.17"
        self.corrected_status = "Rejected"
        self.final_verdict = "NON_COMPLIANT"
        self.finding = "NTP is not synchronised on the servers."
        self.auditor_comments = comment
        self.reject_reason = reason


def test_the_hint_names_a_false_positive_and_quotes_the_auditor():
    text = format_loop_hints([_Fb("False positive")])
    assert "rejected a previous finding as a FALSE POSITIVE" in text
    assert "The auditor's reason: \"NTP shows synchronized: yes\"" in text
    assert "Do NOT repeat or generate this false finding" in text


def test_a_false_negative_asks_to_check_the_evidence_not_to_assume_the_gap():
    text = format_loop_hints([_Fb("False negative", "the backup policy is past its review date")])
    assert "FALSE NEGATIVE" in text
    assert "report it only if the uploaded documents show it" in text
    assert "Do NOT repeat" not in text


def test_out_of_scope_gives_no_instruction_either_way():
    text = format_loop_hints([_Fb("Out of scope", "the server is not in this audit")])
    line = next(l for l in text.splitlines() if "8.17" in l)
    assert "OUT OF SCOPE" in line and "the server is not in this audit" in line
    assert "Do NOT" not in line and "report it only" not in line


def test_a_row_from_before_reasons_reads_as_it_always_did():
    text = format_loop_hints([_Fb(None, "")])
    assert "Note that a previous finding was REJECTED by the auditor" in text


def test_restore_takes_the_rejection_back_out_of_the_knowledge_loop(db):
    """A rejection made by mistake must not go on steering later audits."""
    S, fid = db
    _put(fid, status="Rejected", reject_reason="False negative", comment="clicked the wrong card")
    _put(fid, status="Non-Compliant")
    s = S()
    rows = s.query(AuditorFeedback).filter(AuditorFeedback.control_id == "8.17 Clock Synchronization").all()
    s.close()
    assert not [r for r in rows if r.corrected_status == "Rejected"], "the undone rejection is still in the loop"
    assert not [r for r in rows if r.corrected_status == "Non-Compliant"], "undoing taught the loop something"


def test_restore_drops_the_rejection_comment_so_it_is_not_reused(db):
    S, fid = db
    _put(fid, status="Rejected", reject_reason="Out of scope", comment="server decommissioned")
    _put(fid, status="Non-Compliant")
    _put(fid, status="Accepted")
    assert _row(S, fid)[2] is None
    s = S()
    rows = s.query(AuditorFeedback).filter(AuditorFeedback.corrected_status == "Accepted").all()
    s.close()
    assert rows and not [r for r in rows if "decommissioned" in (r.auditor_comments or "")]
