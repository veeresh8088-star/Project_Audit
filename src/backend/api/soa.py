"""/api/audit/soa/{session_id}: the Statement of Applicability of an ISO/IEC 42001 session.

GET returns the 38 Annex A rows (src/backend/reports/soa.py). PUT stores the
auditor's reasons for the controls left out; an auditee may read, not write.
Other frameworks have no Statement of Applicability here: 400.
Rows count the findings the reports count.
"""
import json
from typing import Dict

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from src.backend.api.login import _require_auth
from src.backend.reports import soa
from src.database.db import AuditReport, Finding, SessionLocal, force_master

router = APIRouter(prefix="/audit", tags=["Auditing Operations"])


class SoaUpdate(BaseModel):
    exclusions: Dict[str, str] = {}


def _report(db, session_id, auth_user):
    from src.backend.api.audit import _assert_session_access
    report = db.query(AuditReport).filter(AuditReport.session_id == session_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="Audit session not found.")
    _assert_session_access(db, report, auth_user)
    if not soa.is_iso42001(report.framework):
        raise HTTPException(status_code=400, detail="A Statement of Applicability is kept for ISO 42001 sessions only.")
    return report


def _payload(db, report, saved_only=False):
    # The same findings the reports print: export/docx and export/pdf take every
    # finding of the session unless asked for saved ones, or the session is final.
    query = db.query(Finding).filter(Finding.report_id == report.id)
    if saved_only or report.status == "Reviewed & Finalized":
        query = query.filter((Finding.is_saved_to_shakthi == True) | (Finding.human_verified == True))  # noqa: E712
    findings = query.all()
    return {"success": True, "title": soa.TITLE,
            "rows": soa.rows(findings, soa.load_exclusions(report.soa_json))}


@router.get("/soa/{session_id}")
def api_get_soa(session_id: str, request: Request, saved_only: bool = False):
    auth_user = _require_auth(request)
    db = SessionLocal()
    try:
        with force_master():
            return _payload(db, _report(db, session_id, auth_user), saved_only)
    finally:
        db.close()


@router.put("/soa/{session_id}")
def api_put_soa(session_id: str, body: SoaUpdate, request: Request):
    auth_user = _require_auth(request)
    if auth_user.get("role") == "auditee":
        raise HTTPException(status_code=403, detail="Only the auditor records why a control is left out.")
    db = SessionLocal()
    try:
        with force_master():
            report = _report(db, session_id, auth_user)
            report.soa_json = json.dumps({"exclusions": soa.clean_exclusions(body.exclusions)})
            db.commit()
            return _payload(db, report)
    finally:
        db.close()
