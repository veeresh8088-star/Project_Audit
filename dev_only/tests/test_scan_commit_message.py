# -*- coding: utf-8 -*-
"""Saving a scan says what was found, not "Compliance Score: 0%".

Seen while writing the user manual: saving a VAPT session with two open
vulnerabilities answered "Successfully committed 2 audit record(s) to Shakthi DB
(Compliance Score: 0%)" -- which reads as a failed audit. A VAPT session is
summed up by open / closed findings, a PQC scan by how its algorithms grade,
and every other framework keeps its compliance score.
"""
import uuid

import pytest

from src.backend.api import audit as audit_ep
from src.database.db import (AdminAuditLog, AuditReport, ComplianceScore, Finding, SessionLocal,
                             SystemEvent, force_master)

USER = "pytest_commit_" + uuid.uuid4().hex[:6]


def _session(framework, rows):
    sid = "pytest_commit_" + uuid.uuid4().hex[:10]
    db = SessionLocal()
    with force_master():
        rep = AuditReport(session_id=sid, session_title="commit message " + sid[-4:],
                          framework=framework, status="Draft", created_by=USER)
        db.add(rep)
        db.flush()
        for i, extra in enumerate(rows):
            db.add(Finding(report_id=rep.id, control_id=f"C-{i}", control_name=f"Finding {i}",
                           severity="HIGH", human_verified=True, is_saved_to_shakthi=True, **extra))
        db.commit()
    db.close()
    return sid


@pytest.fixture
def commit(monkeypatch):
    made, logged = [], []
    monkeypatch.setattr(audit_ep, "_require_auth", lambda request: {"username": USER, "role": "auditor"})

    def run(framework, rows):
        sid = _session(framework, rows)
        made.append(sid)
        msg = audit_ep.api_commit_session_findings(sid, request=None, force=False, auditor_user=USER)["message"]
        db = SessionLocal()
        with force_master():
            log = db.query(AdminAuditLog).filter(AdminAuditLog.session_id == sid).first()
            logged.append(log.details if log else None)
        db.close()
        return msg

    run.logged = logged
    yield run
    # A commit also writes the score, the admin log and a system event; none of
    # them may outlive the test.
    db = SessionLocal()
    with force_master():
        for sid in made:
            rep = db.query(AuditReport).filter(AuditReport.session_id == sid).first()
            if rep:
                db.query(Finding).filter(Finding.report_id == rep.id).delete()
                db.query(ComplianceScore).filter(ComplianceScore.report_id == rep.id).delete()
                db.delete(rep)
            db.query(AdminAuditLog).filter(AdminAuditLog.session_id == sid).delete()
            db.query(SystemEvent).filter(SystemEvent.session_id == sid).delete()
        db.commit()
    db.close()


def test_a_vapt_save_counts_open_and_closed(commit):
    msg = commit("VAPT Framework Controls", [
        dict(status="Open", final_result="NON_COMPLIANT"),
        dict(status="Accepted", final_result="NON_COMPLIANT"),
        dict(status="Accepted", final_result="CLOSED"),
    ])
    assert "(2 open, 1 closed)" in msg
    assert "Compliance Score" not in msg
    assert commit.logged[-1] == "Committed 3 finding(s) to Shakthi DB (2 open, 1 closed)."   # the admin log too


def test_a_pqc_save_grades_the_algorithms(commit):
    msg = commit("PQC", [
        dict(status="Open", final_result="NON_COMPLIANT", quantum_status="VULNERABLE"),
        dict(status="Open", final_result="NON_COMPLIANT", quantum_status="WEAK"),
        dict(status="Open", final_result="COMPLIANT", quantum_status="SAFE"),
        dict(status="Open", final_result="COMPLIANT", quantum_status="SAFE"),
    ])
    assert "(1 quantum-vulnerable, 1 weak, 2 compliant)" in msg
    assert "open" not in msg and "Compliance Score" not in msg


def test_a_pqc_save_counts_its_compliant_and_its_closed_apart(commit):
    """A rejected one is out of the report, and a closed one is not a current risk."""
    msg = commit("PQC", [
        dict(status="Non-Compliant", quantum_status="VULNERABLE"),
        dict(status="Closed", final_result="CLOSED", quantum_status="VULNERABLE"),
        dict(status="Informational", quantum_status="SAFE"),
        dict(status="Rejected", reject_reason="False positive", quantum_status="WEAK"),
    ])
    assert "committed 3 finding(s)" in msg
    assert "(1 quantum-vulnerable, 0 weak, 1 compliant, 1 closed)" in msg


def test_an_iso_save_keeps_its_compliance_score(commit):
    msg = commit("ISO 27001", [
        dict(status="Accepted", final_result="COMPLIANT"),
        dict(status="Accepted", final_result="NON_COMPLIANT"),
    ])
    assert msg == "Successfully committed 2 audit record(s) to Shakthi DB (Compliance Score: 50%)."
    assert commit.logged[-1] == "Committed 2 audit record(s) to Shakthi DB (Compliance Score: 50%)."
