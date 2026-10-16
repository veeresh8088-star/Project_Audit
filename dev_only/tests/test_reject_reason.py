# -*- coding: utf-8 -*-
"""Rejecting a finding records why -- False positive, False negative or Out of
scope -- and the auditor's comment, and the session's knowledge loop uses it: a
rerun of the session that reaches the same result carries the rejection forward
(test_session_knowledge_loop.py); one that reaches a different result shows the
auditor the earlier decision on its card. No rejection is told to the model.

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


def test_the_rejection_records_who_and_when(db):
    S, fid = db
    _put(fid, status="Rejected", reject_reason="Out of scope", comment="server decommissioned")
    s = S()
    f = s.get(Finding, fid)
    s.close()
    assert f.verified_by == "lead.auditor" and f.verified_date is not None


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


@pytest.mark.parametrize("reason", ["False positive", "False negative", "Out of scope", None])
def test_no_rejection_is_put_to_the_model(reason):
    """Two live audits of the same documents went wrong when one was: a false
    negative with its comment made 8.17 (NTP synchronised on all five servers)
    NON_COMPLIANT, and the old false-positive hint ("a previous finding was
    REJECTED: '<the finding>'. Do NOT repeat") made 8.13 report backup logs
    missing that three earlier runs had found."""
    assert format_loop_hints([_Fb(reason, "two of the servers had no NTP source configured")]) == ""


def _later_result(S, session_id, verdict, same_report_as=None):
    """A finding of 8.17 from a later run: in the same report, or another session's."""
    s = S()
    if same_report_as is not None:
        rep_id = s.get(Finding, same_report_as).report_id
    else:
        rep = AuditReport(session_id=session_id, session_title=session_id, framework="ISO 27001")
        s.add(rep)
        s.flush()
        rep_id = rep.id
    later = Finding(report_id=rep_id, control_id="8.17 Clock Synchronization", control_name="8.17 Clock Synchronization",
                    status=verdict.title(), final_result=verdict, severity="N/A",
                    description="NTP is not synchronised on the servers.", evidence_snippet="e", recommendation="r")
    s.add(later)
    s.commit()
    later_id = later.id
    s.close()
    return later_id


def _notes(S, ids, session_id):
    s = S()
    try:
        rows = s.query(Finding).filter(Finding.id.in_(ids)).all()
        rep = s.query(AuditReport).filter(AuditReport.session_id == session_id).first()
        return audit_ep._knowledge_loop_notes(s, rows, rep)
    finally:
        s.close()


def test_a_rerun_with_another_result_shows_the_earlier_rejection_on_its_card(db):
    """...with the reason, the comment and the verdict that was rejected -- also
    when the new finding is worded exactly as the rejected one."""
    S, fid = db
    _put(fid, status="Rejected", reject_reason="False positive", comment="NTP shows synchronized: yes")
    later_id = _later_result(S, "iso-r", "COMPLIANT", same_report_as=fid)
    notes = _notes(S, (fid, later_id), "iso-r")
    assert notes[later_id][0]["reason"] == "False positive"
    assert notes[later_id][0]["comment"] == "NTP shows synchronized: yes"
    assert notes[later_id][0]["verdict"] == "NON_COMPLIANT"
    assert fid not in notes, "a rejected finding is listed with its own reason, not given notes"


def test_another_session_is_told_nothing(db):
    """The knowledge loop is per session: one client's decisions never reach
    another client's audit."""
    S, fid = db
    _put(fid, status="Rejected", reject_reason="False negative", comment="two servers had no NTP source configured")
    other = _later_result(S, "iso-other", "COMPLIANT")
    assert _notes(S, (other,), "iso-other") == {}


def test_a_vapt_session_gets_no_control_level_notes(db):
    S, fid = db
    _put(fid, status="Rejected", reject_reason="False negative", comment="x")
    s = S()
    rows = s.query(Finding).all()
    notes = audit_ep._knowledge_loop_notes(s, rows, AuditReport(session_id="v", framework="VAPT Framework Controls"))
    s.close()
    assert notes == {}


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
