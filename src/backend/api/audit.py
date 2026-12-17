from fastapi import APIRouter, HTTPException, Query, UploadFile, File, Form, BackgroundTasks, Request
from pydantic import BaseModel, field_validator
from typing import List, Optional
from src.backend.security.clean_text import clean_safe_text as _clean_safe_text
from src.backend.shared import paths as _paths
import os
import io
import re
import shutil
import uuid
import json
import threading
from datetime import datetime, timezone
from src.database.db import (
    SessionLocal,
    User,
    AuditReport,
    EvidenceFile,
    Finding,
    ComplianceScore,
    ChatMessage,
    AuditCheckpoint,
    DocumentChunk,
    AuditRecord,
    AuditorFeedback,
    force_master
)
from src.backend.jobs.running import _bg_store, _bg_results, _bg_running, _bg_lock, _bg_stop_flags, _auditor_sessions, MAX_AUDITS_PER_AUDITOR, MAX_CONCURRENT_AUDITS, current_audit_limit, progress_view
from src.backend.jobs.runner import (
    _run_ollama_bg,
    _run_fast_technical_vapt_bg,
    get_resumable_checkpoint,
    log_system_event
)
from src.backend.security.upload_check import scan_document, MAX_ZIP_RATIO, DANGEROUS_EXTENSIONS
from src.backend.shared.file_reader import extract_text
from src.backend.iso.search import save_document_chunks
from src.backend.ai.client import query_llm
from src.backend.api.login import _require_auth
from src.backend.reports import soa as _soa
from src.backend.security.privacy import redact_pii
# One vocabulary for the statuses a finding can be moved to. Three layers have
# to agree on it -- this endpoint, src/backend/iso/feedback.py, and the mirror in
# app.js -- and they did not; see that module for what the disagreement cost.
from src.backend.shared.finding_status import derive_final_result as _derive_final_result

def retrieve_chat_context(db, session_id: str, query_text: str, top_k: int = 5) -> str:
    """Retrieves pointwise RAG context chunks from ShaktiDB document chunks."""
    report = db.query(AuditReport).filter(AuditReport.session_id == session_id).first()
    if not report:
        return ""
    
    # Get evidence files
    ev_files = db.query(EvidenceFile).filter(EvidenceFile.report_id == report.id).all()
    file_names = [f.filename for f in ev_files]
    if not file_names:
        return ""
        
    # Get chunks (scoped to this session's report_id -- see report_id column note
    # on DocumentChunk: filename alone isn't a safe key across sessions)
    chunks = db.query(DocumentChunk).filter(
        DocumentChunk.filename.in_(file_names),
        DocumentChunk.report_id == report.id
    ).all()
    if not chunks:
        return ""
        
    # Embed query and chunks
    from src.backend.ai.client import get_embedding
    query_vector = get_embedding(query_text)
    if not query_vector:
        # Keyword fallback
        scored = []
        q_words = [w.lower() for w in query_text.split() if len(w) > 3]
        for c in chunks:
            c_text = c.content.lower()
            score = sum(1 for w in q_words if w in c_text)
            scored.append((score, c.content))
        scored.sort(key=lambda x: x[0], reverse=True)
        return "\n\n".join([item[1] for item in scored[:top_k]])
        
    from src.backend.iso.search import _cosine_similarity, _chunk_embeddings_cache
    scored = []
    for c in chunks:
        chunk_key = (c.filename, c.chunk_index)
        c_vector = _chunk_embeddings_cache.get(chunk_key)
        if not c_vector:
            c_vector = get_embedding(c.content)
            if c_vector:
                _chunk_embeddings_cache[chunk_key] = c_vector
        if c_vector:
            sim = _cosine_similarity(query_vector, c_vector)
            scored.append((sim, c.content))
            
    scored.sort(key=lambda x: x[0], reverse=True)
    return "\n\n".join([item[1] for item in scored[:top_k]])

router = APIRouter(prefix="/audit", tags=["Auditing Operations"])


def _poc_line(block, label):
    """A "Label: value" line from the proof-of-concept block the VAPT worker
    writes into evidence_snippet ("Target Host: ...", "Scanner: ...")."""
    import re as _re
    m = _re.search(rf"(?m)^{_re.escape(label)}:\s*(.+?)\s*$", block or "")
    return m.group(1).strip() if m else ""


def _known_exploited_line(refs):
    try:
        from src.backend.vapt.parsers.control_mapper import known_exploited_line
        return known_exploited_line(refs)
    except Exception:
        return ""


def _vapt_scanner_fields(f):
    """What the scanner itself reported about a VAPT finding, for the report.

    The exporters were given the uploaded FILE NAME as the target, a score from
    a fixed table (Critical 9.8, High 8.0, Medium 5.5) in place of the one the
    scanner assessed, no scanner name (so they guessed one from keywords), no
    confidence and no CWE. A client reviewing a delivered PortSwigger report
    listed every one of these. Rows saved before the columns existed fall back
    to the lines the worker wrote into the proof block.
    """
    import re as _re
    block = f.evidence_snippet or ""
    refs = [r.strip() for r in (getattr(f, "cve_refs", None) or "").split(",") if r.strip()]
    if not refs:
        # The worker now writes CWE ids on a "CWE(s):" line of their own.
        refs = list(dict.fromkeys(r.upper() for r in _re.findall(
            r"CVE-\d{4}-\d{4,7}|CWE-\d+", _poc_line(block, "CVE(s)") + " " + _poc_line(block, "CWE(s)"),
            _re.IGNORECASE)))
    try:
        score = float(f.severity_score or 0.0)
    except (TypeError, ValueError):
        score = 0.0
    return {
        "target": (getattr(f, "target", None) or _poc_line(block, "Target Host")
                   or f.source_files or "Not recorded"),
        "source_tool": getattr(f, "source_tool", None) or _poc_line(block, "Scanner") or "",
        "confidence": getattr(f, "confidence", None) or "",
        "cvss_vector": getattr(f, "cvss_vector", None) or "",
        "cve_list": refs,
        # "CVE-... is in CISA's Known Exploited Vulnerabilities catalog (...)"
        "known_exploited": _known_exploited_line(refs),
        # None = the scanner assigned no score; the exporters say so rather
        # than print a number nobody assessed.
        "severity_score": score if score > 0 else None,
    }


def _vapt_rounds(db, report):
    """A VAPT session's scan versions, oldest first (src/backend/vapt/retest.py).

    A session scanned before versions were recorded, but holding findings,
    reads as one version reconstructed from them.
    """
    from src.backend.vapt import retest as _rt
    rounds = _rt.load_rounds(getattr(report, "vapt_rounds_json", None))
    if rounds:
        return rounds
    rows = db.query(Finding.source_files, Finding.target, Finding.evidence_snippet).filter(
        Finding.report_id == report.id).all()
    if not rows:
        return []
    return [_rt.legacy_first_round(
        [{"source_files": r[0], "target": _rt.target_of(r[1], r[2])} for r in rows],
        getattr(report, "created_at", None))]


def _vapt_retest_fields(f):
    """A saved finding's retest columns, for the exporters."""
    from src.backend.vapt.retest import parse_history
    return {"retest_status": getattr(f, "retest_status", None) or "",
            "first_round": getattr(f, "first_round", None) or 1,
            "retest_history": parse_history(getattr(f, "retest_history", None))}


def _vapt_export_version(db, report, findings_mapped, round_no, include_summary):
    """Set the findings to the version being exported and return (the versions
    the report's Retest summary lists, the version exported).

    An earlier version (round_no below the latest) is exported as it stood:
    only what it had found, with the status it gave (vapt_retest.view_as_of_round).
    """
    from src.backend.vapt.retest import view_as_of_round
    rounds = _vapt_rounds(db, report)
    latest = max((int(r["round"]) for r in rounds), default=1)
    chosen = latest
    try:
        wanted = int(round_no) if round_no is not None else latest
    except (TypeError, ValueError):
        wanted = latest
    if 1 <= wanted < latest:
        chosen = wanted
        findings_mapped[:] = view_as_of_round(findings_mapped, chosen)
        rounds = [r for r in rounds if int(r["round"]) <= chosen]
    return (rounds if include_summary else []), chosen


def _vapt_unscanned_files(db, report, ev_files):
    """The session's evidence files that no earlier version scanned."""
    from src.backend.vapt import retest as _rt
    ids, names = _rt.scanned_files(_vapt_rounds(db, report))
    return [ev for ev in ev_files if ev.id not in ids and (ev.filename or "") not in names]


def _load_report_narrative(report, version=None, latest_version=None):
    """The scan's own executive summary / tactical recommendations, or None.

    Persisted on the report row by the VAPT/PQC worker when the auditor opted into
    AI recommendations. Falls back to the in-memory store for a report written by a
    worker running right now whose row has not been updated yet. None means the
    exporters keep their standard wording, which is a complete report on its own --
    so a missing or malformed narrative can never blank a section.

    A VAPT session keeps each version's summary under "by_round" (bg_worker.
    _save_report_narrative): `version` -- the one exported, or the latest --
    gets its own, or none. One summary was kept and rewritten by each AI run,
    so v1 exported as it stood after a retest printed v2's summary.
    """
    data = None
    try:
        raw = getattr(report, "report_narrative_json", None)
        if raw:
            data = json.loads(raw)
    except Exception:
        data = None
    if not isinstance(data, dict) or not (data.get("overview") or data.get("by_round")):
        try:
            from src.backend.jobs.running import _bg_store
            data = (_bg_store.get("report_narrative") or {}).get(getattr(report, "session_id", None))
        except Exception:
            data = None
    if not isinstance(data, dict):
        return None
    by_round = data.get("by_round")
    want = version if version is not None else latest_version
    if isinstance(by_round, dict) and want is not None:
        own = by_round.get(str(want))
        return own if isinstance(own, dict) and own.get("overview") else None
    # One summary, written for the version that was then the latest: not an
    # earlier version's.
    if version is not None and latest_version is not None and int(version) < int(latest_version):
        return None
    return data if data.get("overview") else None


def _vapt_latest_round(db, report):
    """The newest scan version of a VAPT session (1 when it has none recorded)."""
    try:
        return max((int(r["round"]) for r in _vapt_rounds(db, report)), default=1)
    except Exception:
        return None

# --- Request Schemas ---
class StartAuditRequest(BaseModel):
    session_id: str
    selected_sls: List[int]
    model_choice: str
    audit_mode: str = "Deep"
    # Live sidebar framework sent by the client at run-start time.
    # Allows the backend to sync the session's stored framework before routing,
    # so sessions created under one framework (e.g. ISO 27001 default) that the
    # user later switched to VAPT/PQC don't get misrouted by the governance guardrail.
    current_framework: Optional[str] = None
    custom_evidence: Optional[dict] = None
    custom_documents: Optional[dict] = None
    # Scope mode this run was started in ("CUSTOMIZE" / "EXCEL" / ...). It decides
    # whether a control is judged on evidence alone or on policy AND evidence.
    # Previously this only travelled inside custom_evidence["excel_items"], so a
    # run whose items were missing (or a resume that lost them) silently fell back
    # to the policy rule and failed every question-based row on a policy document
    # the auditor never put in scope.
    scoping_mode: Optional[str] = None
    username: Optional[str] = None
    is_resume: Optional[bool] = False
    reset_findings: Optional[bool] = False
    # Set by the client only after the auditor has read and accepted the
    # re-run warning. Absent, a re-run that would mix evidence sets is refused
    # with a 409 carrying the details the warning is built from.
    confirm_rerun: Optional[bool] = False
    # Hybrid parser+LLM opt-in, VAPT/PQC only. The deterministic parser output
    # -- severity, CVE list, control mapping -- is unaffected either way; this
    # only asks the LLM to rewrite the remediation text so it names the actual
    # service/config found instead of a canned one-line placeholder, and to write
    # the report's executive summary from what this scan actually found.
    #
    # ON by default: the canned text it replaces ("Investigate service
    # misconfiguration and apply vendor patches/hardening.", "follow the guidelines
    # suggested by OWASP, OSSTMM and NIST") is what customers reported as generic,
    # and an auditor should not have to know to opt in to get a usable report.
    # Turning it OFF still gives a pure-parser scan with no LLM call at all, which
    # is the mode to use when speed matters or when "no AI touched this" has to be
    # stated -- the findings themselves are identical either way.
    ai_recommendations: Optional[bool] = True
    # VAPT scanner sessions only: scan just the files added since the last
    # version and compare them with the findings the session already holds
    # (src/backend/vapt/retest.py) -- still open, fixed, new, not retested. Off, a
    # run behaves as it always has: unsaved findings are replaced by a scan of
    # every file.
    vapt_retest: Optional[bool] = False
    # VAPT scanner sessions only (src/backend/vapt/severities.py): the
    # severities this run brings in -- the ticks shown when Run is clicked.
    # Absent, every severity, as a run always was.
    vapt_severities: Optional[List[str]] = None
    # VAPT scanner sessions only: add this run to the latest version instead
    # of starting over -- the findings it holds stay as they are, and only
    # severities (and, in version 1, files) it does not hold yet come in.
    vapt_add: Optional[bool] = False

# Longer than the 5000 the other content fields of a finding keep. A VAPT proof
# of concept is kept whole (up to finding_schema.POC_MAX_CHARS plus the worker's
# header lines), and the Modify dialog sends it back on every save -- at 5000 a
# finding with a 5,285-character proof could not be saved at all. A scanner's
# description and remediation can run as long.
_FINDING_CONTENT_LIMITS = {"evidence_snippet": 30000, "description": 20000, "reasoning": 20000,
                           "recommendation": 20000, "remediation_actionable": 20000, "target": 4000}
# VAPT scanner fields picked or typed as short values.
_VAPT_SHORT_LIMITS = {"source_tool": 100, "confidence": 20, "cvss_vector": 200,
                      "category": 200, "cia_impact": 300}


_CUSTOM_FIELDS_MAX = 20


def _clean_custom_fields(rows):
    """The added fields as they are kept: each with a name and a value (a row
    left empty is dropped; a row with only one of them is refused, saying
    which), at most _CUSTOM_FIELDS_MAX. Markup is allowed and escaped where
    shown, as in the finding's other text."""
    out = []
    for row in rows or []:
        if not isinstance(row, dict):
            raise ValueError("Each added field needs a name and a value.")
        name = (_clean_safe_text(str(row.get("name") or ""), "Field name", 100, allow_markup=True) or "").strip()
        value = (_clean_safe_text(str(row.get("value") or ""), "Field value", 2000, allow_markup=True) or "").strip()
        if not name and not value:
            continue
        if not name:
            raise ValueError("Give each added field a name.")
        if not value:
            raise ValueError(f"Fill in a value for '{name}', or remove that field.")
        out.append({"name": name, "value": value})
    if len(out) > _CUSTOM_FIELDS_MAX:
        raise ValueError(f"A finding keeps at most {_CUSTOM_FIELDS_MAX} added fields.")
    return out


def _custom_fields_of(f):
    """A finding's added fields, as stored ([] when none)."""
    try:
        rows = json.loads(getattr(f, "custom_fields", None) or "[]")
    except (TypeError, ValueError):
        return []
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []


class UpdateFindingRequest(BaseModel):
    status: str
    severity: Optional[str] = None
    description: Optional[str] = None
    evidence_snippet: Optional[str] = None
    recommendation: Optional[str] = None
    reasoning: Optional[str] = None
    # ISO Impact, as the card and the report show it. None = leave unchanged.
    business_impact: Optional[str] = None
    policy_present: Optional[str] = None
    evidence_present: Optional[str] = None
    source_files: Optional[str] = None
    comment: Optional[str] = None
    # Why a rejected finding was thrown out: False positive / False negative /
    # Out of scope (finding_status.REJECT_REASONS). Its comment comes in `comment`.
    reject_reason: Optional[str] = None
    # Policy vs Evidence split (RAG accuracy overhaul, Phase 5/6/7) -- manual overrides
    policy_status: Optional[str] = None
    policy_assessment: Optional[str] = None
    policy_name: Optional[str] = None
    policy_version: Optional[str] = None
    policy_clause: Optional[str] = None
    policy_effective_date: Optional[str] = None
    policy_review_date: Optional[str] = None
    policy_expiry_date: Optional[str] = None
    policy_validity: Optional[str] = None
    policy_finding: Optional[str] = None
    policy_gap: Optional[str] = None
    evidence_status: Optional[str] = None
    evidence_assessment: Optional[str] = None
    evidence_date: Optional[str] = None
    evidence_freshness: Optional[str] = None
    evidence_finding: Optional[str] = None
    evidence_gap: Optional[str] = None
    evidence_relevance: Optional[str] = None
    final_result: Optional[str] = None
    final_reason: Optional[str] = None
    # Custom heading override (VAPT + ISO): auditor-set display title in UI and reports
    custom_heading: Optional[str] = None
    # What the scanner reported about a VAPT finding (the same columns the
    # worker saves), editable from the Modify dialog. None = leave unchanged.
    target: Optional[str] = None
    source_tool: Optional[str] = None
    confidence: Optional[str] = None
    cvss_vector: Optional[str] = None
    cve_refs: Optional[str] = None             # "CVE-2021-44228, CWE-502"
    category: Optional[str] = None             # risk category
    cia_impact: Optional[str] = None           # "C:HIGH | I:HIGH | A:NONE"
    remediation_actionable: Optional[str] = None
    severity_score: Optional[str] = None       # "7.5"; "" = no score assigned
    # Fields the auditor adds in Modify ("Add field"), each named by them:
    # [{"name": "Business owner", "value": "Finance team"}]. Shown on the card
    # and printed in every report. None = leave unchanged; [] removes them all.
    custom_fields: Optional[List[dict]] = None

    @field_validator("custom_fields")
    @classmethod
    def _validate_custom_fields(cls, v):
        if v is None:
            return v
        return _clean_custom_fields(v)

    # Short status/enum-like fields (e.g. "COMPLIANT", version strings, dates)
    _SHORT_FIELDS = (
        "status", "severity", "policy_status", "policy_assessment", "policy_validity",
        "evidence_status", "evidence_assessment", "evidence_relevance", "final_result",
        "policy_name", "policy_version", "policy_clause", "evidence_freshness",
        "policy_effective_date", "policy_review_date", "policy_expiry_date", "evidence_date",
    )
    # Long free text that quotes EVIDENCE, and so may legitimately contain markup:
    # the proof of a stored XSS is "<script>...</script>". Control characters are
    # still refused. Every one of these is escaped where the UI renders it.
    _CONTENT_FIELDS = (
        "description", "evidence_snippet", "recommendation", "reasoning", "business_impact", "comment",
        "policy_finding", "policy_gap", "evidence_finding", "evidence_gap",
        "final_reason", "custom_heading", "remediation_actionable", "target",
    )
    # Long fields holding a value picked from a list, or a filename. No legitimate
    # markup, so the strict rule stays.
    _LONG_STRICT_FIELDS = ("policy_present", "evidence_present", "source_files")

    @field_validator(*_SHORT_FIELDS)
    @classmethod
    def _validate_short_fields(cls, v, info):
        if v is None:
            return v
        return _clean_safe_text(v, info.field_name.replace("_", " ").title(), 100)

    @field_validator(*_LONG_STRICT_FIELDS)
    @classmethod
    def _validate_long_strict_fields(cls, v, info):
        if v is None:
            return v
        return _clean_safe_text(v, info.field_name.replace("_", " ").title(), 5000)

    @field_validator(*_CONTENT_FIELDS)
    @classmethod
    def _validate_content_fields(cls, v, info):
        if v is None:
            return v
        return _clean_safe_text(v, info.field_name.replace("_", " ").title(),
                                _FINDING_CONTENT_LIMITS.get(info.field_name, 5000),
                                allow_markup=True)

    @field_validator(*_VAPT_SHORT_LIMITS)
    @classmethod
    def _validate_vapt_short_fields(cls, v, info):
        if v is None:
            return v
        return _clean_safe_text(v, info.field_name.replace("_", " ").title(),
                                _VAPT_SHORT_LIMITS[info.field_name])

    @field_validator("cve_refs")
    @classmethod
    def _validate_cve_refs(cls, v):
        """CVE and CWE ids only, upper-cased, comma-separated. Anything else is
        refused rather than stored: these ids become NVD links, KEV look-ups
        and the OWASP category."""
        if v is None:
            return v
        refs = [r.strip().upper() for r in re.split(r"[,;\s]+", _clean_safe_text(v, "CVE / CWE", 2000)) if r.strip()]
        bad = [r for r in refs if not re.fullmatch(r"CVE-\d{4}-\d{4,7}|CWE-\d{1,5}", r)]
        if bad:
            raise ValueError(f"CVE / CWE must be ids like CVE-2021-44228 or CWE-79, not: {', '.join(bad[:3])}")
        return ", ".join(dict.fromkeys(refs))

    @field_validator("severity_score")
    @classmethod
    def _validate_severity_score(cls, v):
        """A CVSS base score, 0.0-10.0, or "" for none assigned."""
        if v is None:
            return v
        v = str(v).strip()
        if not v:
            return ""
        try:
            score = float(v)
        except ValueError:
            raise ValueError("CVSS score must be a number from 0.0 to 10.0.")
        if not 0.0 <= score <= 10.0:
            raise ValueError("CVSS score must be a number from 0.0 to 10.0.")
        return f"{score:.1f}"

class ChatSendRequest(BaseModel):
    session_id: str
    message: str
    model_choice: str
    username: Optional[str] = None  # logged-in user sending this message

    @field_validator("message")
    @classmethod
    def _validate_message(cls, v):
        return _clean_safe_text(v, "Message", 5000, required=True)

    @field_validator("username")
    @classmethod
    def _validate_username(cls, v):
        if v is None:
            return v
        return _clean_safe_text(v, "Username", 100)

class AssignAuditorRequest(BaseModel):
    session_id: str
    assigned_auditor_username: str

class DeleteEvidenceRequest(BaseModel):
    session_id: str
    file_id: Optional[int] = None
    filename: Optional[str] = None

class UndoDeleteEvidenceRequest(BaseModel):
    session_id: str
    file_id: Optional[int] = None
    filename: Optional[str] = None

class DeleteAllEvidenceRequest(BaseModel):
    session_id: str

class ImportAuditeeEvidenceRequest(BaseModel):
    source_session_id: str
    target_session_id: str
    filenames: Optional[List[str]] = None

# --- Endpoints ---

# Marker written into AuditReport.status to hide a session from the user's list.
# Deliberately reuses the existing status column so this needs no migration -- the
# customer delivery is explicitly a no-schema-change release.
_ARCHIVED_STATUS = "Archived"


@router.delete("/sessions/{session_id}")
def api_archive_session(session_id: str, request: Request):
    """Archives a session: hidden from the user's list, retained in the ledger.

    There was no delete route at all, and app.js never called one, so a session
    could only ever accumulate. "Remove this from my list" is a function users
    reasonably expect, and its absence pushed people toward deleting rows by hand.

    This is an ARCHIVE, not a DELETE. An audit report, its findings and its
    evidence are the record of an assessment that was performed -- destroying them
    on a click would break the ledger the rest of the system is built on
    (checkpoints, compliance scores, admin audit logs all reference report_id).
    The same soft-delete-plus-undo shape already used for evidence files applies
    here: the row stays, the status marks it archived, and the action is logged
    and reversible via POST /sessions/{session_id}/restore.
    """
    auth_user = _require_auth(request)
    db = SessionLocal()
    try:
        with force_master():
            report = db.query(AuditReport).filter(AuditReport.session_id == session_id).first()
            if not report:
                raise HTTPException(status_code=404, detail="Session not found.")
            _assert_session_access(db, report, auth_user)
            # A running scan's session leaves the list only when the scan ends:
            # archived mid-run, its progress had no place left to show.
            _assert_session_not_running(session_id, "archive it")

            if report.status == _ARCHIVED_STATUS:
                return {"success": True, "message": "Session is already archived.",
                        "session_id": session_id, "already_archived": True}

            previous_status = report.status
            report.status = _ARCHIVED_STATUS
            db.commit()
            log_system_event(
                "SESSION_ARCHIVED", "INFO",
                f"Session '{report.session_title}' archived (previous status: {previous_status})",
                session_id=session_id, actor=auth_user.get("username"),
            )
            return {
                "success": True,
                "message": f"Session '{report.session_title}' archived. Findings and evidence are retained.",
                "session_id": session_id,
                "previous_status": previous_status,
            }
    finally:
        db.close()


@router.post("/sessions/{session_id}/restore")
def api_restore_session(session_id: str, request: Request, status: str = "Draft"):
    """Restores an archived session to the user's list."""
    auth_user = _require_auth(request)
    db = SessionLocal()
    try:
        with force_master():
            report = db.query(AuditReport).filter(AuditReport.session_id == session_id).first()
            if not report:
                raise HTTPException(status_code=404, detail="Session not found.")
            _assert_session_access(db, report, auth_user)

            if report.status != _ARCHIVED_STATUS:
                return {"success": True, "message": "Session is not archived.",
                        "session_id": session_id, "status": report.status}

            report.status = status or "Draft"
            db.commit()
            log_system_event(
                "SESSION_RESTORED", "INFO",
                f"Session '{report.session_title}' restored to '{report.status}'",
                session_id=session_id, actor=auth_user.get("username"),
            )
            return {"success": True, "message": f"Session '{report.session_title}' restored.",
                    "session_id": session_id, "status": report.status}
    finally:
        db.close()


@router.post("/sessions")
def api_create_session(
    request: Request,
    session_title: str = Form(...),
    framework: str = Form("All Standards"),
    username: str = Form("admin")
):
    auth_user = _require_auth(request)
    # The caller-supplied username field previously decided who a session was
    # created for with no verification -- any authenticated user could create
    # a session "as admin" or anyone else just by setting this form field.
    # Trust the verified JWT identity instead unless the caller is admin.
    if username != auth_user.get("username") and auth_user.get("role") != "admin":
        username = auth_user.get("username")
    try:
        session_title = _clean_safe_text(session_title, "Session Title", 200, required=True)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    session_id = uuid.uuid4().hex
    db = SessionLocal()
    try:
        user_row = db.query(User).filter(User.username == username).first()
        auditee_id = user_row.id if (user_row and user_row.role and user_row.role.lower() == "auditee") else None
        
        with force_master():
            report = AuditReport(
                session_id=session_id,
                session_title=session_title,
                created_by=username,
                auditee_id=auditee_id,
                framework=framework,
                status="Draft"
            )
            db.add(report)
            db.commit()
            log_system_event("SESSION_CREATED", "INFO", f"Session '{session_title}' created (framework: {framework})", session_id=session_id, actor=username)
            return {"success": True, "session_id": session_id, "session_title": session_title}
    except Exception as e:
        print(f"[CREATE SESSION ERROR] {e}", flush=True)
        raise HTTPException(status_code=500, detail="Failed to create session. Please try again.")
    finally:
        db.close()

def _enforce_max_sessions_limit(db, username: str, max_sessions: int = 50):
    """
    Enforces a strict cap of `max_sessions` per user account.
    If a user has more than `max_sessions` audit sessions, the oldest ones
    (and their associated findings, evidence records, and checkpoints) are automatically purged.
    """
    if not username or not username.strip():
        return
    try:
        user_reports = db.query(AuditReport).filter(
            AuditReport.created_by == username
        ).order_by(AuditReport.created_at.desc()).all()

        if len(user_reports) > max_sessions:
            reports_to_delete = user_reports[max_sessions:]
            delete_ids = [r.id for r in reports_to_delete]
            delete_sids = [r.session_id for r in reports_to_delete if r.session_id]

            if delete_ids:
                db.query(Finding).filter(Finding.report_id.in_(delete_ids)).delete(synchronize_session=False)
                db.query(EvidenceFile).filter(EvidenceFile.report_id.in_(delete_ids)).delete(synchronize_session=False)
                db.query(ComplianceScore).filter(ComplianceScore.report_id.in_(delete_ids)).delete(synchronize_session=False)
                db.query(DocumentChunk).filter(DocumentChunk.report_id.in_(delete_ids)).delete(synchronize_session=False)
            if delete_sids:
                db.query(AuditCheckpoint).filter(AuditCheckpoint.session_id.in_(delete_sids)).delete(synchronize_session=False)

            db.query(AuditReport).filter(AuditReport.id.in_(delete_ids)).delete(synchronize_session=False)
            db.commit()
    except Exception as e:
        print(f"[Session Auto-Purge Warning]: {e}", flush=True)

@router.get("/admin/all-reports")
def api_admin_all_reports(request: Request, limit: int = 200):
    """Every auditor's audit reports, for admin oversight.

    /sessions is deliberately scoped to one user (an admin can pass ?username= to
    look someone up, but has to know who to ask for). There was no way to see what
    the team as a whole has produced, or to pull a finished report without knowing
    its session id -- so an admin could authorise a download they had no way to
    find. The export endpoints already permit admins (_assert_session_access lets
    role == "admin" through), so this only supplies the listing that was missing;
    it grants no access that did not already exist.
    """
    auth_user = _require_auth(request)
    if auth_user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Access denied. Admin only.")

    db = SessionLocal()
    try:
        from src.database.db import Finding, AuditReport
        limit = max(1, min(int(limit or 200), 1000))
        reports = (db.query(AuditReport)
                     .order_by(AuditReport.created_at.desc())
                     .limit(limit)
                     .all())

        # One grouped count rather than a query per report -- this list is for an
        # admin dashboard and would otherwise fire N+1 queries on every open.
        from sqlalchemy import func
        counts = dict(
            db.query(Finding.report_id, func.count(Finding.id))
              .group_by(Finding.report_id)
              .all()
        )
        saved_counts = dict(
            db.query(Finding.report_id, func.count(Finding.id))
              .filter((Finding.is_saved_to_shakthi == True) | (Finding.human_verified == True))
              .group_by(Finding.report_id)
              .all()
        )

        out = []
        for r in reports:
            out.append({
                "session_id": r.session_id,
                "session_title": r.session_title or "(untitled)",
                "auditor": r.assigned_auditor_username or r.created_by or "unknown",
                "framework": r.framework or "ISO 27001",
                "status": r.status or "Draft",
                "created_at": r.created_at.isoformat() if r.created_at else None,
                "reviewed_at": r.reviewed_at.isoformat() if r.reviewed_at else None,
                "total_findings": int(counts.get(r.id, 0)),
                # What a download would actually contain: the export filters to
                # saved/verified findings, so a report with 0 here produces an
                # empty document however many drafts it holds.
                "committed_findings": int(saved_counts.get(r.id, 0)),
            })
        return {"success": True, "reports": out, "count": len(out)}
    except HTTPException:
        raise
    except Exception as e:
        print(f"[ADMIN ALL REPORTS ERROR] {e}", flush=True)
        raise HTTPException(status_code=500, detail="Failed to load audit reports.")
    finally:
        db.close()


@router.get("/sessions")
def api_get_sessions(request: Request, username: Optional[str] = None):
    """Returns sessions strictly scoped to the requesting user.

    `username` is optional and defaults to the JWT-authenticated identity --
    the frontend no longer needs to (and shouldn't) echo its own email back in
    the query string on every poll, which was landing in plaintext in access
    logs for zero benefit (the JWT already identifies the caller). It's only
    meaningful as an explicit override for an admin looking up someone else.
    """
    auth_user = _require_auth(request)
    if not username or not username.strip():
        username = auth_user.get("username")
    if not username:
        return {"success": True, "sessions": []}
    if username != auth_user.get("username") and auth_user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Access denied. You can only view your own sessions.")

    db = SessionLocal()
    try:
        # NOTE: _enforce_max_sessions_limit intentionally NOT called here (read path).
        # It runs on session CREATION only, to avoid an expensive DB scan+delete on
        # every 10-second UI poll. See api_create_session for the enforcement call.

        user = db.query(User).filter(User.username == username).first()
        user_id = user.id if user else None

        # Strict Account Isolation: User sees only sessions created by them OR assigned to their auditee_id
        if user_id:
            query = db.query(AuditReport).filter(
                (AuditReport.created_by == username) | (AuditReport.auditee_id == user_id)
            )
        else:
            query = db.query(AuditReport).filter(AuditReport.created_by == username)

        # Archived sessions are hidden from the list but never removed -- see
        # api_archive_session. _ARCHIVED_STATUS is the marker.
        query = query.filter(
            (AuditReport.status.is_(None)) | (AuditReport.status != _ARCHIVED_STATUS)
        )

        # Read from MASTER, not a replica.
        #
        # api_create_session writes inside force_master(), but this is a separate
        # request, so RoutingSession.get_bind() sent it to a slave -- and the
        # master->slave sync runs on its own schedule. A user who created a session
        # and immediately listed got an empty list back; confirmed by execution, the
        # row was present in all three databases while this endpoint returned zero.
        # The 10-second UI poll hid it, but "create then list" is exactly what a
        # script or a fast click does.
        #
        # Safe to pin: the query is user-scoped and small, and it runs far less often
        # than the 1-second /status poll that the replicas actually exist to absorb.
        with force_master():
            reports = query.order_by(AuditReport.created_at.desc()).all()
        result = []
        for r in reports:
            score_row = db.query(ComplianceScore).filter(ComplianceScore.report_id == r.id).first()
            score_pct = score_row.score_percent if score_row else 0
            findings_count = db.query(Finding).filter(
                Finding.report_id == r.id,
                ~Finding.severity.ilike("%INFO%"),
                ~Finding.status.ilike("%INFO%")
            ).count()
            
            auditee_name = None
            if r.auditee_id:
                u = db.query(User).filter(User.id == r.auditee_id).first()
                if u:
                    auditee_name = u.username

            result.append({
                "id": r.id,
                "session_id": r.session_id,
                "session_title": r.session_title,
                "auditee_name": auditee_name,
                "framework": r.framework,
                "status": r.status,
                "score_percent": score_pct,
                "findings_count": findings_count,
                "created_at": str(r.created_at)
            })
        return {"success": True, "sessions": result}
    finally:
        db.close()

@router.get("/auditee-sessions")
def api_get_auditee_sessions(request: Request, username: Optional[str] = None):
    """Returns sessions scoped to the requesting user's role.

    Auditee callers see their own submitted sessions (created_by == them, or
    auditee_id assigned to them). Auditor/admin callers must see ONLY sessions
    a real auditee actually submitted (auditee_id set) — never the caller's
    own auditor-run sessions, which have no auditee attached and would
    otherwise get mislabeled here as if the auditor were the auditee.
    """
    auth_user = _require_auth(request)
    if not username or not username.strip():
        username = auth_user.get("username")
    if not username:
        return {"success": True, "sessions": []}
    # Only the account owner, or an auditor/admin (who legitimately browse
    # auditee submissions), may trigger a lookup for a given username.
    if username != auth_user.get("username") and auth_user.get("role") not in ("admin", "auditor"):
        raise HTTPException(status_code=403, detail="Access denied.")

    db = SessionLocal()
    try:
        with force_master():
            user = db.query(User).filter(User.username == username).first()
            user_id = user.id if user else None
            is_auditee_caller = bool(user and user.role and user.role.lower() == "auditee")

            if is_auditee_caller and user_id:
                query = db.query(AuditReport).filter(
                    (AuditReport.auditee_id == user_id) | (AuditReport.created_by == username)
                )
            else:
                # Auditor/admin view: only sessions a real auditee actually submitted.
                query = db.query(AuditReport).filter(AuditReport.auditee_id.isnot(None))
                if auth_user.get("role") != "admin":
                    # A non-admin auditor only sees sessions the auditee specifically
                    # routed to them via "Target Auditor Assignment" -- previously this
                    # showed every auditee's submission to every auditor account,
                    # regardless of who it was actually sent to.
                    query = query.filter(AuditReport.assigned_auditor_username == auth_user.get("username"))

            reports = query.order_by(AuditReport.created_at.desc()).all()

            result = []
            for r in reports:
                auditee_username = None
                if r.auditee_id:
                    u = db.query(User).filter(User.id == r.auditee_id).first()
                    # Only trust auditee_id if it still resolves to a real auditee-role
                    # user. Stale rows (e.g. from a users-table reset that reused IDs)
                    # can leave auditee_id pointing at an auditor account — never
                    # surface that as if it were a genuine auditee submission.
                    if u and u.role and u.role.lower() == "auditee":
                        auditee_username = u.username

                if not auditee_username and not is_auditee_caller:
                    continue  # Stale/invalid auditee_id — skip, not a real auditee session.

                files_count = db.query(EvidenceFile).filter(
                    EvidenceFile.report_id == r.id,
                    EvidenceFile.is_auditor_uploaded == False
                ).count()

                result.append({
                    "id": r.id,
                    "session_id": r.session_id,
                    "session_title": r.session_title,
                    "auditee_username": auditee_username or (r.created_by if is_auditee_caller else "Auditee Client"),
                    "files_count": files_count,
                    "status": r.status or "Submitted",
                    "assigned_auditor": r.assigned_auditor_username or "Unassigned",
                    "created_at": str(r.created_at)
                })
            return {"success": True, "sessions": result}
    finally:
        db.close()


class ImportAuditeeEvidenceRequest(BaseModel):
    source_session_id: str
    target_session_id: str
    filenames: List[str]


@router.post("/import-auditee-evidence")
def api_import_auditee_evidence(req: ImportAuditeeEvidenceRequest, request: Request):
    """Copies selected evidence files from an auditee's submitted session into
    the calling auditor's own active workspace session, so they can actually
    be evaluated in an audit run.

    The frontend's "Add to Workspace" button (addAuditeeFilesToWorkspace() in
    app.js) has been calling this exact route for a while; it never existed
    here. Every click 404'd, was caught by the frontend's own try/catch, and
    surfaced only as a generic "Network error adding files to workspace" toast
    -- indistinguishable from an actual connectivity blip. An auditee's
    uploaded evidence could be BROWSED in the sidebar (GET /auditee-sessions +
    GET /evidence) but never actually pulled into an auditor's own session to
    be used for anything.

    Files are COPIED -- a new file on disk under the target report, a new
    EvidenceFile row -- rather than re-pointed at the source's own file_path.
    Sharing the physical file between two sessions would mean a delete in
    either one silently affects the other; every other evidence file in this
    app is independent once it belongs to a report, and an imported one is no
    different.
    """
    auth_user = _require_auth(request)
    if not req.filenames:
        raise HTTPException(status_code=400, detail="No files selected to import.")

    db = SessionLocal()
    try:
        with force_master():
            src_report = db.query(AuditReport).filter(AuditReport.session_id == req.source_session_id).first()
            if not src_report:
                raise HTTPException(status_code=404, detail="Source auditee session not found.")
            _assert_session_access(db, src_report, auth_user)

            tgt_report = db.query(AuditReport).filter(AuditReport.session_id == req.target_session_id).first()
            if not tgt_report:
                raise HTTPException(status_code=404, detail="Target workspace session not found.")
            _assert_session_access(db, tgt_report, auth_user)
            _assert_session_not_running(req.target_session_id, "add evidence")

            src_files = db.query(EvidenceFile).filter(
                EvidenceFile.report_id == src_report.id,
                EvidenceFile.filename.in_(req.filenames),
                (EvidenceFile.is_deleted == False) | (EvidenceFile.is_deleted.is_(None))
            ).all()
            if not src_files:
                raise HTTPException(status_code=404, detail="None of the selected files were found in the source session.")

            imported, skipped = [], []
            tgt_dir = os.path.normpath(os.path.join(os.getcwd(), "data", "evidence", str(tgt_report.id)))
            os.makedirs(tgt_dir, exist_ok=True)

            for sf in src_files:
                if not sf.file_path or not os.path.exists(sf.file_path):
                    skipped.append(sf.filename)
                    continue

                existing = db.query(EvidenceFile).filter(
                    EvidenceFile.report_id == tgt_report.id,
                    EvidenceFile.filename == sf.filename,
                    (EvidenceFile.is_deleted == False) | (EvidenceFile.is_deleted.is_(None))
                ).first()
                if existing:
                    skipped.append(sf.filename)   # already present in the workspace
                    continue

                # Same path-traversal guard as the regular upload endpoint.
                dest_path = os.path.join(tgt_dir, "auditee_import_" + sf.filename)
                if not os.path.abspath(dest_path).startswith(os.path.abspath(tgt_dir)):
                    skipped.append(sf.filename)
                    continue
                shutil.copyfile(sf.file_path, dest_path)

                db.add(EvidenceFile(
                    report_id=tgt_report.id,
                    filename=sf.filename,
                    file_path=os.path.abspath(dest_path),
                    is_auditor_uploaded=False,
                    status="Completed",
                ))
                imported.append(sf.filename)

            db.commit()
            try:
                log_system_event(
                    "AUDITEE_EVIDENCE_IMPORTED", "INFO",
                    f"Imported {len(imported)} file(s) from auditee session {req.source_session_id} "
                    f"into workspace {req.target_session_id}",
                    session_id=req.target_session_id, actor=auth_user.get("username"),
                )
            except Exception:
                pass

            return {
                "success": True,
                "imported_count": len(imported),
                "imported_files": imported,
                "skipped_files": skipped,
            }
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        print(f"[IMPORT AUDITEE EVIDENCE ERROR] {e}", flush=True)
        raise HTTPException(status_code=500, detail="Failed to import auditee evidence.")
    finally:
        db.close()


def _session_is_technical(framework, control_ids):
    """Whether a session exports as a technical (VAPT/PQC) report.

    The framework recorded on the session decides. It is set when the session is
    created and re-synced from the live sidebar at /audit/start, so by export
    time it is the auditor's stated intent for this run.

    The control ids are a fallback for sessions that never recorded a framework
    at all -- they must NOT be able to override a recorded one. They used to:
    the rule was "framework says VAPT *or* any finding's control id contains
    VAPT/PQC", so a single stray control id turned a whole ISO audit into a VAPT
    report. That is not hypothetical -- five ISO 27001 reports in this database
    hold 1,497 findings with VAPT-* control ids between them, and every one of
    them exported as a VAPT report while the UI, the session title and the
    framework column all said ISO 27001.

    An ISO checklist row labelled "VAPT-1", or a Checklist-mode question that
    mentions PQC, was enough to trigger it on a customer machine.
    """
    _fw = str(framework or "").strip().upper()
    if _fw:
        return "VAPT" in _fw or "PQC" in _fw
    return any(
        "VAPT" in str(_c or "").upper() or "PQC" in str(_c or "").upper()
        for _c in control_ids
    )


def get_or_create_audit_report(db, session_id: str, default_title: str = None, default_framework: str = "ISO 27001", username: str = None):
    report = db.query(AuditReport).filter(AuditReport.session_id == session_id).first()
    if not report:
        if username:
            _enforce_max_sessions_limit(db, username, max_sessions=50)
        title = default_title or f"Audit Session ({session_id[:8]})"
        user_id = None
        if username:
            u = db.query(User).filter(User.username == username).first()
            if u and u.role and u.role.lower() == "auditee":
                user_id = u.id
        report = AuditReport(
            session_id=session_id,
            session_title=title,
            framework=default_framework,
            created_by=username,
            auditee_id=user_id,
            status="Draft",
            created_at=datetime.now(timezone.utc).replace(tzinfo=None)
        )
        db.add(report)
        db.commit()
        db.refresh(report)
    return report

def _bg_extract_and_chunk(filename: str, file_bytes: bytes, report_id: int = None):
    try:
        f_like = io.BytesIO(file_bytes)
        f_like.name = filename
        extracted = extract_text(f_like)
        if extracted:
            save_document_chunks(filename, extracted, report_id=report_id)
    except Exception as err:
        print(f"[BG CHUNK ERROR] '{filename}': {err}", flush=True)

@router.post("/upload")
async def api_upload_evidence(
    request: Request,
    session_id: str = Form(...),
    is_auditor_uploaded: bool = Form(True),
    files: List[UploadFile] = File(...),
    bg_tasks: BackgroundTasks = None,
    username: Optional[str] = Form(None)
):
    """
    FIX: async def + await f.read() → Uvicorn event loop reads all 10 concurrent
    upload streams in parallel without blocking any thread.
    Single batch db.commit() after the loop → SQLite lock held for ~0.002s
    instead of 8 separate lock events per user.
    Exponential backoff retry (max 3 attempts) → no infinite hang on DB lock.
    """
    auth_user = _require_auth(request)
    import time
    import random
    import re
    import traceback
    from sqlalchemy.exc import OperationalError

    db = SessionLocal()
    try:
        with force_master():
            report = get_or_create_audit_report(db, session_id, username=username or auth_user.get("username"))
            _assert_session_access(db, report, auth_user)
            # Uploading mid-scan is the mirror of deleting mid-scan: the file
            # lands, the auditor sees it in the list, and the running audit
            # never reads it -- because /audit/start already snapshotted the
            # evidence. The report then omits a file the screen says was
            # submitted, which is the same screen-vs-report contradiction as a
            # mid-run delete, only quieter.
            _assert_session_not_running(session_id, "add evidence")
            report_id = report.id
            _fw = (report.framework or "").upper()
            # A PQC zip keeps every member too: its configs are .conf, .cfg, .yaml,
            # .pem, sshd_config ..., which the list below the VAPT rule never had.
            vapt_upload = "VAPT" in _fw or "PQC" in _fw

        # ── REQUEST-LEVEL LIMITS: cap file count and total bytes per upload request.
        # The per-file check below doesn't stop e.g. 50 files at 99MB each (~5GB)
        # in one request -- each file is read fully into memory before its own
        # size is even checked, so without this, a large batch of individually
        # "legal" files is still a real memory-exhaustion / DoS vector. Admin-
        # editable (src/backend/shared/settings.py) instead of fixed, so these can be
        # tuned without a code change + restart. ──
        from src.backend.shared.settings import get_setting
        MAX_FILES_PER_REQUEST = get_setting("max_files_per_upload")
        MAX_FILE_SIZE_BYTES = get_setting("max_file_size_mb") * 1024 * 1024
        MAX_TOTAL_REQUEST_BYTES = get_setting("max_upload_total_mb") * 1024 * 1024
        if len(files) > MAX_FILES_PER_REQUEST:
            raise HTTPException(
                status_code=413,
                detail=f"Too many files in one upload ({len(files)}). Please upload at most {MAX_FILES_PER_REQUEST} files at a time."
            )

        uploaded_details = []
        blocked_details = []
        new_evidence_records = []  # Collect all new DB records first
        total_bytes_so_far = 0

        for f in files:
            # ── FIX 1: async await → non-blocking stream read from all 10 tabs at once ──
            file_bytes = await f.read()

            # ── FILE SIZE LIMIT (prevent DoS via large upload) ──
            if len(file_bytes) > MAX_FILE_SIZE_BYTES:
                raise HTTPException(
                    status_code=413,
                    detail=f"File '{f.filename}' exceeds the maximum allowed size of {MAX_FILE_SIZE_BYTES // (1024*1024)}MB. Please upload a smaller file."
                )

            total_bytes_so_far += len(file_bytes)
            if total_bytes_so_far > MAX_TOTAL_REQUEST_BYTES:
                raise HTTPException(
                    status_code=413,
                    detail=f"This upload batch exceeds the {MAX_TOTAL_REQUEST_BYTES // (1024*1024)}MB total limit per request. Please upload fewer files at once."
                )

            # ── ZIP Auto-Unpack: Extract all contained documents into individual evidence files ──
            sub_files = []
            zip_blocked = False
            if f.filename.lower().endswith(".zip"):
                import zipfile
                try:
                    with zipfile.ZipFile(io.BytesIO(file_bytes)) as zf:
                        for entry in sorted(zf.namelist()):
                            if entry.endswith("/") or "__MACOSX" in entry or os.path.basename(entry).startswith("."):
                                continue
                            ext = os.path.splitext(entry.lower())[1]
                            # Every type a file can be uploaded as on its own. A zip
                            # of a .png screenshot, a .webp one and a .nessus scan
                            # kept only the .png: the others were dropped unseen.
                            kept = ext in (
                                ".pdf", ".docx", ".doc", ".xlsx", ".xls", ".csv",
                                ".pptx", ".ppt", ".txt", ".html", ".htm", ".json",
                                ".png", ".jpg", ".jpeg", ".webp", ".bmp", ".tif", ".tiff", ".gif",
                                ".xml", ".nessus", ".gnmap", ".nmap", ".log", ".md", ".markdown",
                                ".jsonl", ".sarif", ".rtf"
                            )
                            # A VAPT scan reads a file by what it holds, whatever its
                            # extension (nmap output saved as .out is read as nmap),
                            # as it reads one uploaded on its own. A zip of a .nessus
                            # scan and nmap.out kept the scan and dropped nmap.out
                            # unseen: 2 findings of 9. Every member is kept now but a
                            # program or script, and one left out is named.
                            if not kept and vapt_upload:
                                inner_name = os.path.basename(entry)
                                if ext in DANGEROUS_EXTENSIONS:
                                    blocked_details.append({"filename": inner_name, "reason": (
                                        f"A program or script ({ext}) inside {f.filename}: not uploaded.")})
                                    zip_blocked = True
                                    continue
                                kept = inner_name.lower() not in ("thumbs.db", "desktop.ini")
                            if kept:
                                # Check the entry's declared size/ratio BEFORE decompressing
                                # it -- previously zf.read() decompressed every matching
                                # member fully into memory first, and scan_document()'s
                                # zip-bomb check only ran afterward (and only if the
                                # extracted member's own extension was itself an archive
                                # type, so a plain .pdf/.txt member was never size-checked
                                # at all). A small crafted zip with one highly-compressible
                                # member could trigger unbounded memory allocation here.
                                info = zf.getinfo(entry)
                                if info.file_size > MAX_FILE_SIZE_BYTES:
                                    inner_name = os.path.basename(entry)
                                    print(f"[ZIP UNPACK BLOCKED] '{inner_name}' inside {f.filename} declares {info.file_size} bytes uncompressed, exceeds {MAX_FILE_SIZE_BYTES} byte limit -- skipped without decompressing.", flush=True)
                                    if vapt_upload:
                                        blocked_details.append({"filename": inner_name, "reason": (
                                            f"Larger than {MAX_FILE_SIZE_BYTES // (1024 * 1024)}MB inside {f.filename}: "
                                            f"not uploaded.")})
                                        zip_blocked = True
                                    continue
                                if info.compress_size > 0 and (info.file_size / info.compress_size) > MAX_ZIP_RATIO:
                                    inner_name = os.path.basename(entry)
                                    print(f"[ZIP UNPACK BLOCKED] '{inner_name}' inside {f.filename} has a {info.file_size / info.compress_size:.0f}:1 compression ratio, exceeds the safe {MAX_ZIP_RATIO}:1 limit -- skipped without decompressing.", flush=True)
                                    if vapt_upload:
                                        blocked_details.append({"filename": inner_name, "reason": (
                                            f"Compressed {info.file_size / info.compress_size:.0f}:1 inside {f.filename}, "
                                            f"above the safe {MAX_ZIP_RATIO}:1: not uploaded.")})
                                        zip_blocked = True
                                    continue
                                inner_bytes = zf.read(entry)
                                inner_name = os.path.basename(entry)
                                sub_files.append((inner_name, inner_bytes))
                except Exception as zip_err:
                    print(f"[ZIP UNPACK WARNING] Failed to unpack {f.filename}: {zip_err}", flush=True)

            if not sub_files:
                if zip_blocked:
                    continue        # each member left out is named above
                sub_files = [(f.filename, file_bytes)]

            for sub_name, sub_bytes in sub_files:
                f_like = io.BytesIO(sub_bytes)
                f_like.name = sub_name

                # Security Scan — full 4-layer scan (magic bytes, VBA macros, zip-bomb
                # ratio/size, embedded dangerous extensions). Text isn't extracted yet
                # at upload time, so Layer 4 (text-content checks) is a no-op here.
                is_clean, reason = scan_document(sub_name, sub_bytes, "")
                if not is_clean:
                    print(f"[UPLOAD BLOCKED] session={session_id} | file={sub_name} | {reason}", flush=True)
                    log_system_event("MALWARE_BLOCKED", "CRITICAL", f"File blocked by security scan: {sub_name} ({reason})", session_id=session_id, actor=username or "Auditor")
                    blocked_details.append({"filename": sub_name, "reason": reason})
                    continue  # Not written to disk or the database

                # Store file on local disk
                ev_dir = os.path.normpath(os.path.join(os.getcwd(), "data", "evidence", str(report_id)))
                os.makedirs(ev_dir, exist_ok=True)
                prefix = "auditor_" if is_auditor_uploaded else "auditee_"

                # ── PATH TRAVERSAL FIX: sanitize filename ──
                safe_filename = os.path.basename(sub_name)
                safe_filename = re.sub(r"[^\w\-\.]", "_", safe_filename).lstrip(".")
                if not safe_filename:
                    safe_filename = "upload_file"
                dest_path = os.path.join(ev_dir, prefix + safe_filename)

                if not os.path.abspath(dest_path).startswith(os.path.abspath(ev_dir)):
                    continue

                f_like.seek(0)
                with open(dest_path, "wb") as dest_f:
                    dest_f.write(sub_bytes)

                # Check existence but don't commit yet — collect all records first.
                # Only ACTIVE records count as a real collision -- a prior query here
                # matched soft-deleted rows too (EvidenceFile.is_deleted isn't a real
                # deletion, just a hide-from-list flag for 1-click Undo), so deleting a
                # file and re-uploading one with the same name found the deleted row,
                # treated it as "already exists", and silently skipped creating any
                # record at all -- even though the new bytes were written to disk and
                # the API response still reported it as "Processed". Now a matching
                # soft-deleted row is revived (not left orphaned) instead of blocking
                # the upload.
                with force_master():
                    existing = db.query(EvidenceFile).filter(
                        EvidenceFile.report_id == report_id,
                        EvidenceFile.filename == safe_filename
                    ).first()
                    if existing and (existing.is_deleted is False or existing.is_deleted is None):
                        pass  # genuinely already active -- nothing to add or revive
                    elif existing:
                        # Soft-deleted row for this filename -- revive it in place
                        # rather than creating a second, colliding record.
                        existing.is_deleted = False
                        existing.file_path = os.path.abspath(dest_path)
                        existing.is_auditor_uploaded = is_auditor_uploaded
                        existing.status = "Completed"
                        new_evidence_records.append(existing)
                    else:
                        new_ev = EvidenceFile(
                            report_id=report_id,
                            filename=safe_filename,
                            file_path=os.path.abspath(dest_path),
                            is_auditor_uploaded=is_auditor_uploaded,
                            status="Completed"
                        )
                        db.add(new_ev)
                        new_evidence_records.append(new_ev)

                # Asynchronously extract text & save chunks in background thread
                if bg_tasks:
                    bg_tasks.add_task(_bg_extract_and_chunk, safe_filename, sub_bytes, report_id)
                else:
                    _bg_extract_and_chunk(safe_filename, sub_bytes, report_id)

                uploaded_details.append({
                    "filename": safe_filename,
                    "status": "Processed",
                    "bytes": len(sub_bytes)
                })


        # ── FIX 2: Single batch commit for ALL files → SQLite locked for ~0.002s total ──
        # ── FIX 3: Exponential backoff retry (max 3 attempts) → no infinite hang ──────
        if new_evidence_records:
            MAX_RETRIES = 3
            for attempt in range(MAX_RETRIES):
                try:
                    with force_master():
                        db.commit()
                    break  # Success — exit retry loop
                except OperationalError as lock_err:
                    if attempt == MAX_RETRIES - 1:
                        # All 3 retries exhausted — fail fast, don't hang forever
                        print(f"[UPLOAD DB ERROR] session={session_id} | DB locked after {MAX_RETRIES} retries: {lock_err}", flush=True)
                        raise HTTPException(
                            status_code=503,
                            detail="Server is busy processing other uploads. Please retry in a moment."
                        )
                    # Exponential backoff with jitter to prevent thundering herd:
                    # Attempt 0 → wait ~0.5s, Attempt 1 → wait ~1.0s, Attempt 2 → wait ~2.0s
                    backoff_s = (0.5 * (2 ** attempt)) + random.uniform(0, 0.2)
                    print(f"[UPLOAD RETRY] session={session_id} | DB locked, retrying in {backoff_s:.2f}s (attempt {attempt + 1}/{MAX_RETRIES})", flush=True)
                    time.sleep(backoff_s)

        log_system_event("FILE_UPLOAD", "INFO", f"{len(uploaded_details)} file(s) uploaded: {', '.join(d['filename'] for d in uploaded_details)}", session_id=session_id, actor=username or "Auditor")
        return {"success": True, "files": uploaded_details, "blocked": blocked_details}
    except HTTPException:
        raise
    except Exception as e:
        print(f"[UPLOAD ERROR] session={session_id} | {e}\n{traceback.format_exc()}", flush=True)
        raise HTTPException(status_code=500, detail="Upload processing failed. Please try again.")
    finally:
        db.close()

@router.get("/users/auditors")
def api_get_registered_auditors(request: Request):
    """Returns list of real registered auditor accounts only.

    Deliberately excludes admin: this list feeds the auditee's "Target
    Auditor Assignment" dropdown, which is meant to route evidence to a
    working auditor, not to the platform admin account.
    """
    _require_auth(request)
    db = SessionLocal()
    try:
        with force_master():
            auditors = db.query(User).filter(User.role.in_(["auditor", "AUDITOR"])).all()
            res = []
            for a in auditors:
                res.append({
                    "id": a.id,
                    "username": a.username,
                    "role": a.role
                })
            return {"success": True, "auditors": res}
    finally:
        db.close()

@router.post("/assign-auditor")
def api_assign_auditor(req: AssignAuditorRequest, request: Request):
    """Assigns an audit session and its files to a specific real Auditor user.

    Called by the auditee who owns the session (the "Target Auditor
    Assignment" dropdown on their Upload Evidence tab) -- the old
    role-gate here (admin/auditor only) rejected every real auditee caller
    with a 403, since "auditee" was never in the allowed list. Replaced with
    an ownership check (_assert_session_access) so the actual owner of the
    session -- whichever role they are -- can assign it, while still
    blocking one auditee from hijacking another's session by session_id.
    """
    auth_user = _require_auth(request)
    db = SessionLocal()
    try:
        with force_master():
            report = db.query(AuditReport).filter(AuditReport.session_id == req.session_id).first()
            if not report:
                raise HTTPException(status_code=404, detail="Audit session not found")
            _assert_session_access(db, report, auth_user)

            auditor = db.query(User).filter(
                User.username == req.assigned_auditor_username,
                User.role.in_(["auditor", "AUDITOR"])
            ).first()
            if not auditor:
                raise HTTPException(status_code=400, detail="Target must be a real registered auditor account.")

            report.assigned_auditor_username = req.assigned_auditor_username
            report.assigned_auditor_id = auditor.id
            db.query(EvidenceFile).filter(EvidenceFile.report_id == report.id).update(
                {EvidenceFile.assigned_auditor_username: req.assigned_auditor_username},
                synchronize_session=False
            )
            db.commit()
            return {"success": True, "assigned_auditor_username": req.assigned_auditor_username}
    finally:
        db.close()

@router.get("/auditee/document-history")
def api_get_auditee_document_history(request: Request, username: Optional[str] = None):
    """Returns all evidence files uploaded by the auditee across sessions."""
    auth_user = _require_auth(request)
    if username and username != auth_user.get("username") and auth_user.get("role") not in ("admin", "auditor"):
        raise HTTPException(status_code=403, detail="Access denied.")
    db = SessionLocal()
    try:
        with force_master():
            query = db.query(EvidenceFile, AuditReport).join(
                AuditReport, EvidenceFile.report_id == AuditReport.id
            )
            if username:
                query = query.filter(
                    (AuditReport.created_by == username) | (AuditReport.auditee_id == db.query(User.id).filter(User.username == username).scalar_subquery())
                )
            rows = query.order_by(EvidenceFile.uploaded_at.desc()).all()
            history = []
            for f, r in rows:
                size_str = "0 KB"
                if f.file_path and os.path.exists(f.file_path):
                    sz = os.path.getsize(f.file_path)
                    if sz > 1024 * 1024:
                        size_str = f"{sz / (1024 * 1024):.1f} MB"
                    elif sz > 1024:
                        size_str = f"{sz / 1024:.1f} KB"
                    else:
                        size_str = f"{sz} B"
                assigned_auditor = f.assigned_auditor_username or r.assigned_auditor_username or "Unassigned"
                history.append({
                    "id": f.id,
                    "filename": f.filename,
                    "size_str": size_str,
                    "uploaded_at": str(f.uploaded_at),
                    "session_id": r.session_id,
                    "session_title": r.session_title,
                    "assigned_auditor": assigned_auditor,
                    "status": f.status or "Submitted",
                    "is_deleted": bool(f.is_deleted),
                    "is_auditor": bool(f.is_auditor_uploaded)
                })
            return {"success": True, "history": history}
    finally:
        db.close()

def _assert_session_access(db, report, auth_user):
    """Raises 403 unless the caller owns this audit session: its creator, its
    assigned auditee, its assigned auditor, or an admin. Session IDs are
    unguessable uuid4 hex, but that's obscurity, not access control -- one
    leaked/shared session_id (a pasted link, a log line, a shared screen)
    would otherwise expose another auditor's live progress, evidence list,
    and findings to any logged-in user, since _require_auth() only checks
    "is this JWT valid", not "does this JWT's owner have any relationship to
    this session". Mirrors the same "Strict Account Isolation" ownership rule
    already enforced in api_get_sessions (created_by == caller, or caller is
    the assigned auditee) -- this just closes the same gap on the
    session_id-keyed endpoints, which had no equivalent check at all.
    """
    if auth_user.get("role") == "admin":
        return
    if report.created_by == auth_user.get("username"):
        return
    if report.assigned_auditor_username and report.assigned_auditor_username == auth_user.get("username"):
        return
    if report.auditee_id:
        user = db.query(User).filter(User.username == auth_user.get("username")).first()
        if user and report.auditee_id == user.id:
            return
    raise HTTPException(status_code=403, detail="Access denied. You do not have access to this session.")


def _refuse_while_discovering(session_id: str):
    """Raises 409 while this session's assets are being discovered. Call holding _bg_lock.

    Real-time inventory (src/backend/inventory): an audit started now would read
    the evidence before discovery has written it. Discovery starts under the same
    lock, asking the same running set, so the two can never overlap.
    """
    from src.backend.inventory.jobs import discovery_active_locked
    if discovery_active_locked(session_id):
        raise HTTPException(status_code=409, detail=(
            "Assets are still being discovered for this session. Run Audit Scan when discovery "
            "finishes (Real-time Inventory shows its progress)."))


def _finding_label(f):
    """A finding as one line: its control and name, each said once."""
    cid = str(f.control_id or "").strip()
    name = str(f.control_name or "").strip()
    if not name or name in cid:
        return cid or name or str(f.status or "")
    if cid and cid in name:
        return name
    return f"{cid} - {name}" if cid else name


def _assert_session_not_running(session_id: str, action: str = "change this session's evidence"):
    """Raises 409 while an audit is running on this session.

    /audit/start snapshots everything the run needs -- the evidence bytes and
    `selected_sls_copy` are passed BY VALUE into the worker thread -- so a
    mid-run change cannot corrupt the run itself. The audit stays internally
    consistent whatever happens on screen.

    The damage is subtler than corruption, and worse for an audit product: the
    SCREEN AND THE REPORT COME TO DISAGREE. An auditor deletes an evidence file
    mid-scan, watches it disappear from the list, and the finished report still
    cites it -- because the running worker is holding bytes read before the
    delete. They believe they removed it. The report says otherwise, and
    nothing on either surface reveals the contradiction.

    The scope panel is already locked in the UI (lockScopeDisplay in app.js),
    but that is a disabled attribute, not a boundary: a direct API call walks
    straight past it. Same reasoning as clean_safe_text being the real
    validation boundary while escapeHtml() is the second layer.

    Both key shapes are checked because the codebase uses both -- /audit/start
    registers the raw session_id, while /audit/stop discards session_id AND
    "bg_{session_id}".
    """
    with _bg_lock:
        running = (session_id in _bg_running) or (f"bg_{session_id}" in _bg_running)
    if running:
        raise HTTPException(
            status_code=409,
            detail=(f"This audit is currently running, so you cannot {action}. "
                    f"The scan is using the evidence exactly as it was when it "
                    f"started. Stop the audit first, or wait for it to finish."),
        )


def _rerun_conflict(db, report):
    """Describe a re-run that would mix evidence sets, or None when it is safe.

    A fresh (non-resume) run purges unverified drafts but DELIBERATELY preserves
    findings the auditor human-verified or committed to the ledger -- correct on
    its own terms, since an auditor's accepted judgement should survive a
    re-scan.

    It stops being correct the moment the evidence changes underneath. Upload
    doc A, run, accept the findings, delete doc A, upload doc B, run again, and
    the session now holds accepted findings judged against a document that is no
    longer part of it, sitting in one report beside new findings judged against
    a different one. Nothing on the report distinguishes them.

    Detection compares the files those preserved findings CITE against the
    evidence currently attached. Reading it from source_files rather than a
    stored fingerprint means no new column and no migration -- and source_files
    is what the report itself prints, so if it is wrong the report was already
    wrong.

    Returns a dict the caller turns into a 409 body, so the warning the auditor
    reads is built from facts rather than a generic caution.
    """
    verified = db.query(Finding).filter(
        Finding.report_id == report.id,
        (Finding.human_verified == True) | (Finding.is_saved_to_shakthi == True),
    ).all()
    if not verified:
        return None                      # nothing preserved -- a re-run is clean

    cited = set()
    for f in verified:
        # A vulnerability the auditor added by hand cites no evidence file of the
        # session ("Manual entry", "Manual entry (their report.docx)"). Read as
        # one, it was always missing, and every later scan or retest of the
        # session was refused.
        if str(f.source_tool or "").strip().lower() == "manual entry":
            continue
        for name in str(f.source_files or "").split(","):
            name = name.strip()
            if name:
                cited.add(name)

    current = {
        e.filename for e in db.query(EvidenceFile).filter(
            EvidenceFile.report_id == report.id,
            (EvidenceFile.is_deleted == False) | (EvidenceFile.is_deleted.is_(None)),
        ).all() if e.filename
    }

    missing = sorted(cited - current)    # cited by an accepted finding, now gone
    added = sorted(current - cited)      # present now, no accepted finding cites it

    # Only the disappearance of cited evidence is a conflict. Added files alone
    # are the ordinary case of an auditor topping up evidence and re-running,
    # which is exactly what the tool is for.
    if not missing:
        return None

    return {
        "reason": "evidence_changed_since_verified_findings",
        "message": (
            f"This session already has {len(verified)} finding(s) you accepted or saved "
            f"to the ledger, and {len(missing)} of the file(s) they cite are no longer "
            f"attached. Re-running now would leave those findings in the report citing "
            f"evidence this session no longer holds."
        ),
        "verified_finding_count": len(verified),
        "missing_evidence": missing[:20],
        "added_evidence": added[:20],
        "session_status": report.status,
        "how_to_proceed": (
            "Re-run anyway to keep the accepted findings as they are, or clear them "
            "first if this session is being re-scoped to different evidence."
        ),
    }


def _resume_conflict(db, report, session_id, selected_sls=None):
    """Describe a resume that would finish the audit on different inputs, or None.

    A resume exists for the case where a run died halfway -- RAM pressure, a
    killed terminal, a machine restart -- and picking up at control 41 instead
    of redoing 1 to 40 is exactly right.

    It is only right while the inputs are the same. /audit/start re-reads the
    evidence list on EVERY start, resume included, so nothing carries the
    original snapshot forward. Between the crash and the resume an auditor can
    delete a document, and there is a window where they certainly can: _bg_running
    lives in memory, so a killed process leaves it empty and the running-audit
    lock that would normally refuse the delete is simply gone.

    The result is one audit report produced from two different evidence sets --
    controls 1 to 40 judged with the document, 41 to 91 judged without it, and
    nothing on the report saying so. Worse than the re-run case, because a
    re-run at least starts a visible new pass.

    AuditCheckpoint already records file_names_json and selected_sls_json, so
    the comparison needs no new column: it is checked against what the
    interrupted run was actually using, not against a guess.
    """
    import json as _json
    with force_master():
        chk = db.query(AuditCheckpoint).filter(
            AuditCheckpoint.session_id == session_id,
            AuditCheckpoint.status.in_(["in_progress", "failed", "paused", "interrupted"]),
        ).order_by(AuditCheckpoint.id.desc()).first()
    if chk is None:
        return None                      # nothing to resume; ordinary start rules apply

    def _load(raw):
        try:
            val = _json.loads(raw or "[]")
            return val if isinstance(val, list) else []
        except (ValueError, TypeError):
            return []

    then_files = {str(f).strip() for f in _load(chk.file_names_json) if str(f).strip()}
    if not then_files:
        return None                      # nothing recorded to compare against

    now_files = {
        e.filename for e in db.query(EvidenceFile).filter(
            EvidenceFile.report_id == report.id,
            (EvidenceFile.is_deleted == False) | (EvidenceFile.is_deleted.is_(None)),
        ).all() if e.filename
    }

    removed = sorted(then_files - now_files)
    added = sorted(now_files - then_files)

    # A control-list change matters for the same reason and is recorded in the
    # same place, so it is reported alongside rather than in a separate guard.
    then_controls = {str(c) for c in _load(chk.selected_sls_json)}
    now_controls = {str(c) for c in (selected_sls or [])}
    controls_changed = bool(now_controls) and then_controls and (then_controls != now_controls)

    if not removed and not added and not controls_changed:
        return None

    parts = []
    if removed:
        parts.append(f"{len(removed)} evidence file(s) removed")
    if added:
        parts.append(f"{len(added)} added")
    if controls_changed:
        parts.append("the selected controls changed")

    return {
        "reason": "inputs_changed_since_interruption",
        "message": (
            f"This audit stopped after {chk.completed_controls or 0} of "
            f"{chk.total_controls or 0} control(s), and its inputs have changed since "
            f"({', '.join(parts)}). Resuming now would finish the report using a "
            f"different set of inputs from the one the completed controls were judged "
            f"against, with nothing on the report saying so."
        ),
        "completed_controls": chk.completed_controls or 0,
        "total_controls": chk.total_controls or 0,
        "removed_evidence": removed[:20],
        "added_evidence": added[:20],
        "controls_changed": controls_changed,
        "how_to_proceed": (
            "Restore the original evidence and resume, or start a fresh scan so every "
            "control is judged against the same inputs."
        ),
    }


@router.get("/evidence")
def api_get_session_evidence(session_id: str, request: Request):
    """Returns list of active (non-deleted) uploaded evidence files for the given session ID."""
    auth_user = _require_auth(request)
    db = SessionLocal()
    try:
        with force_master():
            report = db.query(AuditReport).filter(AuditReport.session_id == session_id).first()
            if not report:
                return {"success": True, "files": []}
            _assert_session_access(db, report, auth_user)

            files = db.query(EvidenceFile).filter(
                EvidenceFile.report_id == report.id,
                (EvidenceFile.is_deleted == False) | (EvidenceFile.is_deleted.is_(None))
            ).order_by(EvidenceFile.uploaded_at.desc()).all()
            # Files a real-time discovery wrote: the page shows them with their asset.
            try:
                from src.backend.api.inventory import realtime_evidence
                _realtime = realtime_evidence(db, report.id, session_id)
            except Exception:
                _realtime = {}
            result = []
            for f in files:
                size_str = "0 KB"
                if f.file_path and os.path.exists(f.file_path):
                    sz = os.path.getsize(f.file_path)
                    if sz > 1024 * 1024:
                        size_str = f"{sz / (1024 * 1024):.1f} MB"
                    elif sz > 1024:
                        size_str = f"{sz / 1024:.1f} KB"
                    else:
                        size_str = f"{sz} B"
                result.append({
                    "id": f.id,
                    "filename": f.filename,
                    "size_str": size_str,
                    "is_auditor": bool(f.is_auditor_uploaded),
                    "assigned_auditor": f.assigned_auditor_username or report.assigned_auditor_username,
                    "created_at": str(f.uploaded_at),
                    "realtime": _realtime.get(f.id),
                })
            return {"success": True, "files": result}
    finally:
        db.close()

@router.post("/evidence/delete")
def api_delete_evidence_file(req: DeleteEvidenceRequest, request: Request):
    """Soft deletes an evidence file for 1-click Undo capability."""
    auth_user = _require_auth(request)
    db = SessionLocal()
    try:
        with force_master():
            report = db.query(AuditReport).filter(AuditReport.session_id == req.session_id).first()
            if not report:
                raise HTTPException(status_code=404, detail="Session not found")
            _assert_session_access(db, report, auth_user)
            _assert_session_not_running(req.session_id, "delete evidence")
            q = db.query(EvidenceFile).filter(EvidenceFile.report_id == report.id)
            if req.file_id:
                q = q.filter(EvidenceFile.id == req.file_id)
            elif req.filename:
                q = q.filter(EvidenceFile.filename == req.filename)
            file_rec = q.first()
            if not file_rec:
                raise HTTPException(status_code=404, detail="File not found")
            file_rec.is_deleted = True
            db.commit()
            log_system_event("FILE_DELETED", "WARNING", f"Evidence file '{file_rec.filename}' soft-deleted", session_id=req.session_id)
            return {"success": True, "message": f"File '{file_rec.filename}' deleted", "file_id": file_rec.id, "filename": file_rec.filename}
    finally:
        db.close()

@router.post("/evidence/delete-all")
def api_delete_all_evidence_files(req: DeleteAllEvidenceRequest, request: Request):
    """Soft deletes all active evidence files for the given session ID."""
    auth_user = _require_auth(request)
    db = SessionLocal()
    try:
        with force_master():
            report = db.query(AuditReport).filter(AuditReport.session_id == req.session_id).first()
            if not report:
                raise HTTPException(status_code=404, detail="Session not found")
            _assert_session_access(db, report, auth_user)
            _assert_session_not_running(req.session_id, "delete all evidence")
            db.query(EvidenceFile).filter(
                EvidenceFile.report_id == report.id,
                (EvidenceFile.is_deleted == False) | (EvidenceFile.is_deleted.is_(None))
            ).update({"is_deleted": True}, synchronize_session=False)
            db.commit()
            log_system_event("ALL_FILES_DELETED", "WARNING", f"All evidence files soft-deleted for session '{req.session_id}'", session_id=req.session_id)
            return {"success": True, "message": "All evidence files deleted"}
    finally:
        db.close()

@router.post("/evidence/undo-delete")
def api_undo_delete_evidence_file(req: UndoDeleteEvidenceRequest, request: Request):
    """Restores a soft-deleted evidence file."""
    auth_user = _require_auth(request)
    db = SessionLocal()
    try:
        with force_master():
            report = db.query(AuditReport).filter(AuditReport.session_id == req.session_id).first()
            if not report:
                raise HTTPException(status_code=404, detail="Session not found")
            _assert_session_access(db, report, auth_user)
            _assert_session_not_running(req.session_id, "restore evidence")
            q = db.query(EvidenceFile).filter(EvidenceFile.report_id == report.id)
            if req.file_id:
                q = q.filter(EvidenceFile.id == req.file_id)
            elif req.filename:
                q = q.filter(EvidenceFile.filename == req.filename)
            file_rec = q.first()
            if not file_rec:
                raise HTTPException(status_code=404, detail="File not found")
            file_rec.is_deleted = False
            db.commit()
            return {"success": True, "message": f"File '{file_rec.filename}' restored", "file_id": file_rec.id, "filename": file_rec.filename}
    finally:
        db.close()

def _capacity_refusal_detail(active: int, limit: int, licensed: bool, advice: str = "") -> str:
    """What the customer is told when an audit cannot be admitted.

    Kept as a function so it can be tested directly; it used to be built inline
    inside the endpoint, where the only way to see the sentence was to saturate
    a real server.

    It used to say "the system is at capacity (limit 16)" and stop there, which
    gives the reader nothing to act on: not why 16, not whether the machine or
    the licence is the constraint, not what to add. The appliance knows all
    three, so it says them. The hardware advice is omitted when a LICENCE is
    what binds -- telling someone to buy CPU when more cores would change
    nothing is worse than saying nothing.
    """
    if licensed:
        why = f"this installation is licensed for {limit} simultaneous audit(s)"
    else:
        why = f"the system is at capacity (limit {limit})"
    detail = (f"{active} audits are currently running or queued across all auditors "
              f"and {why}. Please wait for one to finish before starting a new one.")
    if advice and not licensed:
        detail += f" {advice}"
    return detail


@router.post("/start")
def api_start_audit(req: StartAuditRequest, request: Request):
    auth_user = _require_auth(request)
    bg_key = req.session_id
    print(f"🚀 [API] /audit/start received for session {req.session_id} with {len(req.selected_sls)} controls (mode: {req.audit_mode})", flush=True)

    # ── Resource Guard: refuse new audits when system memory is critically low ──
    # Checked before any locks/state are touched so a refused request leaves no
    # partial state behind. WARNING-level pressure is allowed through (the UI
    # surfaces it); CRITICAL is a hard refuse to avoid pushing the OS toward an
    # OOM kill that could take down Postgres/Redis along with this audit.
    from src.backend.jobs.ram_check import check_memory_pressure
    _mem = check_memory_pressure()
    if _mem["status"] == "CRITICAL":
        log_system_event("RESOURCE_GUARD_CRITICAL", "CRITICAL", f"Audit refused due to critical RAM pressure: {_mem['reason']}", session_id=req.session_id, actor=req.username or "Auditor")
        raise HTTPException(status_code=503, detail=_mem["reason"] + " Please wait for an active audit to finish before starting a new one.")
    elif _mem["status"] == "WARNING":
        log_system_event("RESOURCE_GUARD_WARNING", "WARNING", f"RAM pressure warning: {_mem['reason']}", session_id=req.session_id, actor=req.username or "Auditor")

    # Auditor identity for the per-auditor concurrency limit below. Previously
    # parsed from session_id assuming an "auditor-<username>-<timestamp>" format,
    # but api_create_session actually generates session_id as uuid4().hex -- no
    # dashes, ever -- so this always fell back to session_id[:16], the first 16
    # chars of a random per-session UUID. That's unique to each session, so the
    # limit never actually grouped sessions by auditor; it silently never
    # triggered no matter how many concurrent audits one real auditor started.
    # Use the authenticated identity instead, which is stable across a real
    # auditor's sessions.
    auditor_id = auth_user.get("username") or (req.session_id.split("-")[0] if "-" in req.session_id else req.session_id[:16])

    with _bg_lock:
        if bg_key in _bg_running:
            return {"success": True, "status": "already_running", "message": "Audit is already running."}

        # Before anything below is reserved.
        _refuse_while_discovering(req.session_id)

        # ── Per-Auditor Concurrent Limit ──────────────────────────────────────────
        # Clean up finished sessions from this auditor's active set
        _auditor_sessions[auditor_id] = {
            s for s in _auditor_sessions[auditor_id] if s in _bg_running
        }
        active_count = len(_auditor_sessions[auditor_id])
        if active_count >= MAX_AUDITS_PER_AUDITOR:
            raise HTTPException(
                status_code=429,
                detail=f"You already have {active_count} audits running simultaneously. "
                       f"Maximum allowed is {MAX_AUDITS_PER_AUDITOR} concurrent audits per auditor. "
                       f"Please wait for an existing audit to complete before starting a new one."
            )
        # ── Global Concurrent Limit (across ALL auditors combined) ─────────────────
        # llama-server's own request queue (--cont-batching) has no size limit of
        # its own -- past LLM_SLOTS truly-parallel slots, everything past that
        # just queues silently with growing wait times, and a client's own
        # request timeout can fire before its turn ever comes. Reject here with a
        # clear message instead of letting that happen invisibly.
        global_active_count = len(_bg_running)
        # Two limits, and the lower one wins. The hardware figure above says what
        # this machine can finish; the licence says how many were bought. Neither
        # replaces the other: sixteen bought on a four-core box still cannot
        # finish more than four, and a large box may not exceed what was sold.
        # Sized from the live machine, not from the import-time constant: the
        # real slot count cannot be read until the model server has finished
        # loading its weights, which it has not at import. Cached after the
        # first call, so this costs one probe for the life of the process.
        try:
            _hardware_limit, _hardware_advice = current_audit_limit()
        except Exception:
            _hardware_limit, _hardware_advice = MAX_CONCURRENT_AUDITS, ""
        try:
            from src.backend.security.licence_check import load_entitlements
            _ent = load_entitlements()
            _effective_limit = _ent.concurrent_limit(_hardware_limit)
            _licensed = bool(_ent.enforcing and _ent.seats
                             and _ent.seats <= _hardware_limit)
        except Exception:
            # A licensing fault must not take audits down; the hardware limit
            # still applies and the framework gate has already run by here.
            _effective_limit, _licensed = _hardware_limit, False
        if global_active_count >= _effective_limit:
            # Say what is holding the limit there and what would raise it. The
            # message used to be "the system is at capacity (limit 16)", which
            # gives the customer nothing to act on -- not why 16, not whether
            # the machine or the licence is the constraint, not what to add.
            raise HTTPException(status_code=429, detail=_capacity_refusal_detail(
                global_active_count, _effective_limit, _licensed, _hardware_advice))
        # ─────────────────────────────────────────────────────────────────────────

        _auditor_sessions[auditor_id].add(bg_key)
        # ─────────────────────────────────────────────────────────────────────────

        _bg_stop_flags.pop(bg_key, None)

        # Reserve the slot atomically with the "already running" check above --
        # previously this reservation (_bg_running.add) happened ~150 lines later,
        # right before thread.start(), leaving a TOCTOU gap where two concurrent
        # requests for the same session_id (double submit, retry, two browser tabs)
        # could both pass the check and each spawn their own background thread for
        # the same audit, corrupting findings when both threads write results.
        # Released in the except handlers below if anything fails before the
        # thread actually starts (e.g. the zero-evidence-files guard).
        _bg_running.add(bg_key)
        _bg_store["progress"][bg_key] = {"text": "Initializing analysis...", "percent": 0}

    db = SessionLocal()
    try:
        with force_master():
            report = get_or_create_audit_report(db, req.session_id, username=req.username or auth_user.get("username"))
            _assert_session_access(db, report, auth_user)
            report_id = report.id

            # ── Sync live sidebar framework into the DB record ─────────────────
            # The session was created with whatever framework was in the modal at
            # creation time (defaulted to ISO 27001). If the user later changed
            # the sidebar dropdown, the DB still holds the old value. Sync it now
            # so the governance guardrail uses the correct framework for routing.
            # Only overwrite for the major named frameworks -- ignore empty/unknown.
            _live_fw = (req.current_framework or "").strip()
            _KNOWN_FW_PREFIXES = ("ISO", "SOC", "VAPT", "PQC", "DPDP", "BCMS", "XBOM", "X-BOM", "NIST", "ALL")
            if _live_fw and any(_live_fw.upper().startswith(p) for p in _KNOWN_FW_PREFIXES):
                if (report.framework or "").strip() != _live_fw:
                    print(
                        f"[START AUDIT] Syncing framework: '{report.framework}' -> '{_live_fw}' "
                        f"for session {req.session_id}",
                        flush=True,
                    )
                    report.framework = _live_fw
                    try:
                        db.commit()
                    except Exception:
                        db.rollback()

            # ── Record the scope mode this run was started in ─────────────────
            # AuditReport.scoping_mode has existed since the column was added but
            # nothing ever wrote it, so once a scan finished there was no way to
            # tell from the saved report which mode produced it. The findings
            # endpoint reads it back so the UI can render a Customize run as the
            # question-and-answer sheet it is, rather than as control findings with
            # blank control fields. Written for every mode; only Customize is read.
            _req_mode = (req.scoping_mode or "").strip()
            if _req_mode and (getattr(report, "scoping_mode", None) or "") != _req_mode:
                report.scoping_mode = _req_mode[:50]
                try:
                    db.commit()
                except Exception:
                    db.rollback()

            report_framework = report.framework or ""

            # ── VAPT retest ─────────────────────────────────────────────────
            # Only for a VAPT scanner session that already has findings, and
            # never on a resume (which continues the run it interrupted).
            _vapt_retest = bool(req.vapt_retest) and not req.is_resume
            if _vapt_retest:
                _fw_rt = (report_framework or req.current_framework or "").upper()
                if ("VAPT" not in _fw_rt or "PQC" in _fw_rt
                        or req.audit_mode not in ("VAPT validation", "Technical findings only")):
                    raise HTTPException(status_code=400, detail=(
                        "A retest compares VAPT scanner results; this session is not a VAPT "
                        "scanner session."))
                if db.query(Finding.id).filter(Finding.report_id == report_id).first() is None:
                    raise HTTPException(status_code=400, detail=(
                        "There is no earlier scan in this session to compare with. Run the first "
                        "scan, then upload the retest and run it as a retest."))

            # ── VAPT: the severities this run brings in, and adding to a version ──
            # (src/backend/vapt/severities.py). Only a VAPT or PQC scanner session
            # reads them: any other run -- ISO, a resume -- is exactly as it was.
            from src.backend.vapt import severities as _sv
            _fw_sv = (report_framework or req.current_framework or "").upper()
            _vapt_scanner = (("VAPT" in _fw_sv or "PQC" in _fw_sv)
                             and req.audit_mode in ("VAPT validation", "Technical findings only"))
            _vapt_sevs = None
            _vapt_add_round = None
            _vapt_add_entry = None
            if _vapt_scanner and not req.is_resume:
                try:
                    _vapt_sevs = _sv.chosen(req.vapt_severities, pqc="PQC" in _fw_sv)
                except ValueError as _sv_err:
                    raise HTTPException(status_code=400, detail=str(_sv_err))
                if req.vapt_add and not _vapt_retest and "PQC" not in _fw_sv:
                    _rounds_add = (_vapt_rounds(db, report)
                                   if db.query(Finding.id).filter(Finding.report_id == report_id).first() is not None
                                   else [])
                    if not _rounds_add:
                        raise HTTPException(status_code=400, detail=(
                            "There is no scan in this session to add to yet. Run the scan first."))
                    _vapt_add_entry = max(_rounds_add, key=lambda r: int(r["round"]))
                    _vapt_add_round = int(_vapt_add_entry["round"])
                    # A version takes added runs only until it is saved to
                    # Shakthi DB. Saved, the next scan is the retest that
                    # compares the next version with it (the owner's rule).
                    if not db.query(Finding.id).filter(
                            Finding.report_id == report_id,
                            (Finding.is_saved_to_shakthi.is_(None)) | (Finding.is_saved_to_shakthi == False)  # noqa: E712
                    ).first():
                        raise HTTPException(status_code=409, detail=(
                            f"v{_vapt_add_round} is saved to Shakthi DB, so nothing more is added to it. "
                            f"Upload the newer scan report and run the retest (v{_vapt_add_round + 1}) to compare, "
                            f"or start over."))

            # ── Licensed frameworks ──────────────────────────────────────────
            # Enforced HERE, at the API boundary, not only where the UI builds
            # its dropdown: a filtered dropdown is a convenience, this is the
            # boundary. /audit/start can be called directly.
            #
            # Off unless the installation was built with entitlement enforcement
            # on, so existing deployments -- which carry no entitlement licence --
            # behave exactly as before instead of locking out on upgrade.
            try:
                from src.backend.security.licence_check import (
                    assert_framework_allowed, EntitlementError,
                )
                assert_framework_allowed(req.current_framework or report_framework)
            except EntitlementError as _lic_err:
                log_system_event("LICENCE_DENIED", "WARNING", str(_lic_err),
                                 session_id=req.session_id, actor=req.username)
                raise HTTPException(status_code=403, detail=str(_lic_err))
            except ImportError:
                pass          # entitlements module absent: behave as before

            # ── FRESH SCAN VS RESUME CHECKPOINT CLEANUP ───────────────────────
            # If starting a FRESH scan (is_resume=False):
            # 1. Purge unverified draft findings from previous runs on this session
            #    (Human-verified / saved-to-Shakthi ledger findings are ALWAYS preserved).
            # 2. Discard stale checkpoints from previous runs.
            # If is_resume=True: PRESERVE all findings and checkpoint state.
            # Refuse a re-run that would leave accepted findings citing evidence
            # this session no longer holds -- unless the auditor has seen the
            # warning and said go ahead. Checked BEFORE the purge below, so a
            # refusal changes nothing.
            #
            # A resume is exempt: it continues the same run over the same
            # snapshot, which is the opposite of the situation this guards.
            if not req.confirm_rerun:
                if req.is_resume:
                    # A resume finishes an audit that is already half-judged, so
                    # the question is whether the second half will be judged on
                    # the same inputs as the first.
                    _conflict = _resume_conflict(db, report, req.session_id, req.selected_sls)
                else:
                    _conflict = _rerun_conflict(db, report)
                if _conflict:
                    raise HTTPException(status_code=409, detail=_conflict)

            # A retest keeps every finding: they are what it compares with. A run
            # added to a version keeps them too: it only adds to them.
            # A PQC run only adds (the owner, 2026-11-06: "just keep append option only"): what the
            # session holds stays, saved or not, and the worker leaves out what it holds already.
            # "Clear Draft Findings" on Audit Records is the way to scan a session afresh.
            _pqc_append = _vapt_scanner and "PQC" in _fw_sv and not req.is_resume
            if not req.is_resume and not _vapt_retest and not _vapt_add_round and not _pqc_append:
                try:
                    deleted_drafts = db.query(Finding).filter(
                        Finding.report_id == report_id,
                        (Finding.human_verified != True) | (Finding.human_verified.is_(None)),
                        (Finding.is_saved_to_shakthi != True) | (Finding.is_saved_to_shakthi.is_(None))
                    ).delete(synchronize_session=False)
                    
                    _stale_chk_count = db.query(AuditCheckpoint).filter(
                        AuditCheckpoint.session_id == req.session_id
                    ).delete(synchronize_session=False)
                    
                    if deleted_drafts or _stale_chk_count:
                        db.commit()
                        print(
                            f"[START AUDIT] Fresh scan initialized for session {req.session_id}: "
                            f"cleared {deleted_drafts} unverified draft finding(s) and {_stale_chk_count} stale checkpoint(s).",
                            flush=True
                        )
                except Exception as _clean_err:
                    db.rollback()
                    print(f"[START AUDIT] Stale findings cleanup failed (non-fatal): {_clean_err}", flush=True)
            elif _vapt_retest:
                print(f"[START AUDIT] VAPT retest for session {req.session_id} -- keeping every finding to compare with.", flush=True)
            elif _vapt_add_round:
                print(f"[START AUDIT] VAPT run added to v{_vapt_add_round} of session {req.session_id} -- "
                      f"keeping every finding it holds.", flush=True)
            elif _pqc_append:
                print(f"[START AUDIT] PQC run for session {req.session_id} adds to what it holds -- "
                      f"keeping every finding.", flush=True)
            else:
                print(f"[START AUDIT] Resuming interrupted scan for session {req.session_id} — preserving existing findings.", flush=True)
            # ──────────────────────────────────────────────────────────────────

            # Load evidence files text & bytes from disk. Must exclude
            # soft-deleted files here -- this endpoint is what actually feeds
            # the audit run, so without this filter a file removed via
            # Delete-All/single-delete still got re-loaded into every
            # subsequent audit on this session, appearing "combined" with
            # newly uploaded files even though the UI showed it gone.
            ev_files = db.query(EvidenceFile).filter(
                EvidenceFile.report_id == report_id,
                (EvidenceFile.is_deleted == False) | (EvidenceFile.is_deleted.is_(None))
            ).all()
            if _vapt_retest:
                # Only what the earlier versions did not scan.
                _new_evs = _vapt_unscanned_files(db, report, ev_files)
                if not _new_evs:
                    raise HTTPException(status_code=400, detail=(
                        "Every file in this session was already scanned. Upload the retest "
                        "scan file, then run the retest."))
                ev_files = _new_evs
                # The next version is compared with the decisions saved for this
                # one, so it waits until they are saved: review the version, click
                # "Save to Shakthi DB", then run the retest.
                _unsaved = db.query(Finding.id).filter(
                    Finding.report_id == report_id,
                    (Finding.is_saved_to_shakthi.is_(None)) | (Finding.is_saved_to_shakthi == False)  # noqa: E712
                ).count()
                if _unsaved:
                    from src.backend.vapt import retest as _rt_save
                    _rounds_save = _rt_save.load_rounds(getattr(report, "vapt_rounds_json", None))
                    _latest_v = max((int(r["round"]) for r in _rounds_save), default=1)
                    raise HTTPException(status_code=409, detail=(
                        f"Save v{_latest_v} to Shakthi DB first: {_unsaved} finding(s) are not saved yet. "
                        f"Review them and click \"Save to Shakthi DB\", then run the retest."))
            elif _vapt_add_round:
                # Version 1 holds every file of the session, a file added since
                # included; a retest's version holds only the files it compared
                # (a file newer than it is the next retest's).
                if _vapt_add_round >= 2:
                    _v_ids = {int(x) for x in (_vapt_add_entry.get("file_ids") or []) if str(x).isdigit()}
                    _v_names = set(_vapt_add_entry.get("files") or [])
                    ev_files = [ev for ev in ev_files
                                if ev.id in _v_ids or (not _v_ids and (ev.filename or "") in _v_names)]
                _add_keys = [_sv.file_key(ev.id, ev.filename) for ev in ev_files]
                _add_cov = _sv.with_ids(_sv.covered_of(_vapt_add_entry), [(ev.id, ev.filename) for ev in ev_files])
                if not ev_files or not _sv.anything_to_add(_add_cov, _add_keys, _vapt_sevs):
                    _held = _sv.names(_sv.held_by_all(_add_cov, _add_keys), pqc="PQC" in _fw_sv)
                    raise HTTPException(status_code=400, detail=(
                        f"v{_vapt_add_round} already holds every severity you ticked"
                        + (f" ({_held})" if _held else "") + " for its files. Tick a severity it does not "
                        f"hold yet, upload a new scan file, or start over."))
            ev_file_list = [(ev.file_path, ev.filename) for ev in ev_files]
            _ev_id_by_path = {ev.file_path: ev.id for ev in ev_files}
            _evidence_meta = [{"id": ev.id, "name": ev.filename} for ev in ev_files]

        files_data = []
        file_registry = {}
        for file_path, filename in ev_file_list:
            if os.path.exists(file_path):
                with open(file_path, "rb") as f:
                    file_bytes = f.read()

                files_data.append({
                    "name": filename,
                    "bytes": file_bytes,
                    "text": None
                })
                if _vapt_scanner:
                    # A VAPT version records what it scanned by evidence id.
                    files_data[-1]["evidence_id"] = _ev_id_by_path.get(file_path)

        # ── Refuse to start an audit with zero evidence files ──────────────────
        # Nothing upstream of this ever blocked it: the UI's "Running Scan..."
        # button has no client-side guard, and this endpoint would happily spawn
        # the background worker to run every selected control against an empty
        # file list -- burning real LLM time on every control while retrieval
        # has nothing to search, producing a session's worth of guaranteed
        # no-evidence findings instead of telling the auditor up front to
        # upload something first.
        if not files_data:
            with _bg_lock:
                _auditor_sessions[auditor_id].discard(bg_key)
            raise HTTPException(
                status_code=400,
                detail="No evidence files are attached to this session. Please upload at least one evidence file before starting an audit."
            )

        # Determine standard/scoping & background execution engine.
        # audit_mode is the live per-run signal for "treat this run as VAPT
        # Scan" -- the request body never includes the framework-select
        # dropdown's current value, only audit_mode, so this OR is required:
        # a session not created with framework=VAPT (e.g. "All Standards"
        # with individually-selected VAPT-numbered controls) can still
        # legitimately run VAPT Scan mode.
        #
        # ── Governance Guardrail ────────────────────────────────────────────
        # ISO 27001 / SOC 2 / DPDP / BCMS / X-BOM ALWAYS require LLM-based
        # policy vs evidence evaluation (audit_chains.py / validator.py).
        # If a governance framework somehow sends "Technical findings only"
        # (e.g. stale client state, direct API call), coerce to "Deep" server-
        # side so the correct pipeline is always used regardless of client input.
        _fw_upper = report_framework.upper()
        _is_governance_fw = (
            ("ISO" in _fw_upper and "VAPT" not in _fw_upper and "PQC" not in _fw_upper)
            or "SOC" in _fw_upper or "DPDP" in _fw_upper
            or "BCMS" in _fw_upper or "XBOM" in _fw_upper or "X-BOM" in _fw_upper
        )
        if _is_governance_fw and req.audit_mode in ("Technical findings only", "VAPT validation", "Fast Parser"):
            print(
                f"[AUDIT GUARDRAIL] Governance framework '{report_framework}' received "
                f"audit_mode='{req.audit_mode}' — coercing to 'Deep' (LLM/RAG pipeline required).",
                flush=True,
            )
            req.audit_mode = "Deep"

        is_vapt_std = ("VAPT" in report_framework.upper()
                       or req.audit_mode in ("VAPT validation", "Technical findings only"))
        is_tech_only = req.audit_mode in ("VAPT validation", "Technical findings only")


        if is_vapt_std:
            with force_master():
                report_obj = db.query(AuditReport).filter(AuditReport.session_id == req.session_id).first()
                if report_obj:
                    # PQC sessions keep their own "PQC Framework Controls" label (matches
                    # _FRAMEWORK_CATEGORY_LABELS in controls.py) instead of being renamed to
                    # VAPT's -- everything downstream that gates on "VAPT" in the framework
                    # string already also checks for "PQC" (see is_vapt/_is_vapt_session sites).
                    report_obj.framework = (
                        "PQC Framework Controls" if "PQC" in report_framework.upper()
                        else "VAPT Framework Controls"
                    )
                    try:
                        db.commit()
                    except Exception:
                        db.rollback()
        
        # Close request database session before thread starts so SQLite locks are immediately released
        try:
            db.close()
            db = None
        except Exception:
            pass

        # Spawn Background Worker thread. Reservation (_bg_running / progress init)
        # already happened atomically with the "already running" check above.
        if is_tech_only:
            # report_framework must reach the worker: PQC scans are technical-mode
            # and so run through this same function, but parse_tool_file() disables
            # the PQC parser whenever it is told the framework is VAPT. Without this
            # the worker defaulted to "vapt" for every technical scan and no PQC
            # finding could ever be produced.
            thread = threading.Thread(
                target=_run_fast_technical_vapt_bg,
                args=(bg_key, files_data, set(req.selected_sls), file_registry),
                kwargs={
                    "framework": report_framework,
                    "ai_recommendations": bool(req.ai_recommendations),
                    "ai_model": req.model_choice,
                    "retest": _vapt_retest,
                    "evidence_files": _evidence_meta,
                    # VAPT only (vapt/severities.py); None for every other run.
                    "severities": _vapt_sevs,
                    "add_round": _vapt_add_round,
                },
                daemon=True
            )
        else:
            thread = threading.Thread(
                target=_run_ollama_bg,
                args=(bg_key, files_data, set(req.selected_sls), req.model_choice),
                kwargs={
                    "session_id": req.session_id,
                    "audit_mode": req.audit_mode,
                    "file_registry": file_registry,
                    "custom_evidence": req.custom_evidence,
                    "custom_docs": req.custom_documents,
                    "scoping_mode": req.scoping_mode,
                    "username": auth_user.get("username") or req.username
                },
                daemon=True
            )
        _mode_label = "VAPT" if is_tech_only else req.audit_mode
        try:
            log_system_event("AUDIT_STARTED", "INFO", f"Audit started (mode: {_mode_label}, controls: {len(req.selected_sls)}, files: {len(files_data)})", session_id=req.session_id, actor=req.username or "Auditor")
        except Exception:
            pass
        thread.start()
        # Live, real slot busy-count from llama-server itself (not the static
        # session-count heuristics elsewhere) so the caller can show an honest
        # "all slots busy, you're queued" state immediately -- instead of only
        # finding out minutes into a run via the progress poll's warning field.
        # Best-effort/non-blocking: this never turns a successful start into a
        # failure, it just adds an informational field.
        try:
            from src.backend.ai.slots import port_pool_manager
            _llm_capacity = port_pool_manager.get_capacity_snapshot()
        except Exception:
            _llm_capacity = None
        # What this machine is rated for, and what would raise it. Sent on every
        # start so the auditor learns the number from the product rather than by
        # being refused later -- an appliance that has outgrown its hardware
        # should say so while there is still time to order more.
        try:
            _audit_capacity = {
                "limit": _effective_limit,
                "running": len(_bg_running),
                "advice": "" if _licensed else _hardware_advice,
            }
        except Exception:
            _audit_capacity = None
        return {
            "success": True,
            "status": "started",
            "message": "Background RAG scan initialized.",
            "llm_capacity": _llm_capacity,
            "audit_capacity": _audit_capacity,
        }
    except HTTPException:
        # Deliberate errors raised inside this try block (e.g. the zero-evidence
        # guard above) were being caught by the broad except below and rewrapped
        # into an opaque 500 -- losing both the real status code and the actual
        # message the caller needs (e.g. "upload evidence first" became "please
        # try again", which just tells the auditor to retry the exact same
        # no-evidence request).
        # Release the reservation made above the lock -- everything after
        # thread.start() is self-contained/best-effort and can't reach this
        # handler, so if we're here the thread never actually started and the
        # session must not be left stuck marked "running" forever.
        with _bg_lock:
            _bg_running.discard(bg_key)
            _auditor_sessions[auditor_id].discard(bg_key)
            _bg_store["progress"].pop(bg_key, None)
        raise
    except Exception as e:
        print(f"[START AUDIT ERROR] session={req.session_id} | {e}", flush=True)
        with _bg_lock:
            _bg_running.discard(bg_key)
            _auditor_sessions[auditor_id].discard(bg_key)
            _bg_store["progress"].pop(bg_key, None)
        raise HTTPException(status_code=500, detail="Failed to start audit scan. Please try again.")
    finally:
        if db is not None:
            try:
                db.close()
            except Exception:
                pass

@router.post("/stop/{session_id}")
def api_stop_audit(session_id: str, request: Request):
    """Signal the background audit thread to stop and unblock session execution."""
    auth_user = _require_auth(request)
    db = SessionLocal()
    try:
        with force_master():
            report = db.query(AuditReport).filter(AuditReport.session_id == session_id).first()
            if report:
                _assert_session_access(db, report, auth_user)
    finally:
        db.close()
    bg_key = f"bg_{session_id}"
    _bg_stop_flags[session_id] = True
    _bg_stop_flags[bg_key] = True
    with _bg_lock:
        _bg_running.discard(session_id)
        _bg_running.discard(bg_key)
        _bg_store["progress"].pop(session_id, None)
        _bg_store["progress"].pop(bg_key, None)
    log_system_event("AUDIT_STOPPED", "WARNING", "Audit manually stopped by user", session_id=session_id)
    return {"success": True, "message": "Scan stopped successfully."}


@router.get("/my-active-audits")
def api_get_my_active_audits(request: Request):
    """Returns the calling auditor's own currently-running audit session IDs.
    Used by the frontend to warn before starting a new session if this
    auditor already has one actively processing, and offer to stop it."""
    auth_user = _require_auth(request)
    auditor_id = auth_user.get("username")
    with _bg_lock:
        active = [s for s in _auditor_sessions.get(auditor_id, set()) if s in _bg_running]
    return {"success": True, "active_sessions": active}


@router.get("/status/{session_id}")
def api_get_status(session_id: str, request: Request):
    auth_user = _require_auth(request)
    db = SessionLocal()
    try:
        with force_master():
            report = db.query(AuditReport).filter(AuditReport.session_id == session_id).first()
            if report:
                _assert_session_access(db, report, auth_user)
    finally:
        db.close()
    with _bg_lock:
        is_running = session_id in _bg_running
        progress = _bg_store["progress"].get(session_id)
        result = _bg_results.get(session_id)
    # Within a step, the bar moves on toward the next milestone (running.set_progress).
    progress = progress_view(progress)
    
    # Check if complete or in progress in DB checkpoint
    checkpoint = get_resumable_checkpoint(session_id)
    checkpoint_data = None
    if checkpoint:
        # selected_sls exposed so the frontend can correct its OWN display of which
        # controls/scoping-mode this run is actually scoped to -- previously only
        # a client-side cache (localStorage) tracked that, which silently went
        # stale on a page reload, a different browser/tab, or a cache miss,
        # showing e.g. "AI Auto-Scoping 91/91" while the backend was correctly
        # running a 6-control Excel-scoped session the whole time.
        try:
            selected_sls = json.loads(checkpoint.selected_sls_json or "[]")
        except Exception:
            selected_sls = []
        checkpoint_data = {
            "completed_batches": checkpoint.completed_batches,
            # completed_batches only moves once every batch_size controls and is
            # never written by the per-control checkpoint path, so the UI banner
            # that keyed off it stayed hidden after a stop mid-batch. This is the
            # number the resume actually starts from.
            "completed_controls": checkpoint.completed_controls or 0,
            "total_controls": checkpoint.total_controls,
            "status": checkpoint.status,
            "selected_sls": selected_sls,
        }
        
    if is_running:
        # Live resource check on every poll — so the UI can show a WARNING banner
        # as pressure builds, not only once a control loop hits CRITICAL and stops.
        from src.backend.jobs.ram_check import check_memory_pressure
        _mem = check_memory_pressure()
        return {
            "status": "running",
            "progress": progress,
            "checkpoint": checkpoint_data,
            "resource_status": _mem["status"],
            "resource_message": _mem["reason"],
        }
    
    if result:
        with _bg_lock:
            _bg_results.pop(session_id, None)
            
        if result.get("error"):
            return {
                "status": "failed",
                "progress": progress,
                "checkpoint": checkpoint_data,
                "error": result["error"]
            }
            
        return {
            "status": "completed",
            "progress": progress,
            "checkpoint": checkpoint_data,
            "findings_count": len(result.get("findings", [])),
            # e.g. a written pentest report nothing could be read from, and why.
            "notice": result.get("notice") or "",
        }
        
    db = SessionLocal()
    try:
        with force_master():
            report = db.query(AuditReport).filter(AuditReport.session_id == session_id).first()
            if report:
                findings_cnt = db.query(Finding).filter(Finding.report_id == report.id).count()
                if findings_cnt > 0 or report.status in ("Pending Review", "Completed"):
                    return {
                        "status": "completed",
                        "progress": {"text": "Scan completed successfully", "percent": 100},
                        "checkpoint": checkpoint_data,
                        "findings_count": findings_cnt
                    }
    except Exception:
        pass
    finally:
        db.close()

    return {"status": "idle", "checkpoint": checkpoint_data}


@router.get("/progress")
def api_get_progress(session_id: str, request: Request):
    """
    Alias for /status/{session_id} using query parameter instead of path parameter.
    Frontend calls /api/audit/progress?session_id=... — this endpoint handles that.
    Previously returned 404 because only /status/{session_id} existed.
    """
    return api_get_status(session_id, request)

# Every image type a VAPT scan reads a finding from (vapt/snapshots.IMAGE_EXTS).
_SCAN_IMAGE_EXTS = (".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".tif", ".tiff")


def _vapt_image_evidence(db, report):
    """{file name: path} of the session's uploaded image files."""
    from src.backend.vapt import snapshots as _snap
    out = {}
    for ev in db.query(EvidenceFile).filter(EvidenceFile.report_id == report.id).all():
        if ev.filename and ev.file_path and ev.filename.strip().lower().endswith(_snap.IMAGE_EXTS):
            out[ev.filename.strip()] = ev.file_path
    return out


def _vapt_snapshot_entries(f, image_evidence):
    """A VAPT finding's screenshots, each with "path" (its file): the screenshot
    it was read from, when it was read from one, then the stored ones -- from
    its report, and added by the auditor (vapt/snapshots.py)."""
    from src.backend.vapt import snapshots as _snap
    out = []
    stored = _snap.load(getattr(f, "poc_snapshots", None))
    for name in (s.strip() for s in (f.source_files or "").split(",")):
        if name and name in image_evidence:
            out.append({"id": "source", "path": image_evidence[name],
                        "description": _snap.source_caption(stored), "source": "scan",
                        "source_file": name, "page": None, "added_by": "", "added_at": "", "round": None})
            break
    for e in stored:
        if _snap.is_caption_only(e):
            continue                    # the scan image's description, shown with it above
        out.append(dict(_snap.public(e), path=e.get("file") or ""))
    return out


def _vapt_source_caption(f):
    """The auditor's description of the scan image a finding was read from."""
    from src.backend.vapt import snapshots as _snap
    return _snap.source_caption(_snap.load(getattr(f, "poc_snapshots", None)))


def _is_vapt_only(report):
    fw = (getattr(report, "framework", "") or "").upper()
    return "VAPT" in fw and "PQC" not in fw


def _is_pqc(report):
    return "PQC" in (getattr(report, "framework", "") or "").upper()


def _has_versions(report):
    """A VAPT or PQC session: Audit Records as VAPT has them -- screenshots, runs by
    severity, Open / Closed (the owner, 2026-11-06), without Others, and an
    informational PQC finding is PQC-ready, so Compliant. Not PQC's: findings by
    hand, and scan versions and retests ("dont want v1 v2 versioning"): a PQC run
    only adds what the session does not hold yet (_is_vapt_only keeps those)."""
    return _is_vapt_only(report) or _is_pqc(report)


def _knowledge_loop_notes(db, findings, report):
    """{finding id: [notes]} -- this session's earlier rejections of each
    finding's control, newest first, at most three.

    Rejections are not put to the model (iso/feedback.py: on live audits they
    made it report the opposite of the evidence). A rerun that reaches the
    rejected result again is carried forward as rejected; a rerun that reaches
    a different result is shown here, with the earlier decision, so the auditor
    can check it. Only this session's decisions: the loop is per session.
    VAPT findings are left out: their control ids are categories, and a VAPT
    session keeps its own memory (vapt/dismissed.py). A thrown-out finding gets
    none: it is listed under Excluded / Rejected with its own reason, not shown
    as a card. The rows are not matched to findings by text -- a rerun of the
    same documents often words its finding exactly as the rejected one was.
    """
    try:
        from src.backend.shared.finding_status import is_thrown_out, REJECT_REASONS
        _sid = getattr(report, "session_id", None)
        if not findings or not _sid or _session_is_technical(getattr(report, "framework", "") or "", []):
            return {}
        cids = {f.control_id for f in findings if f.control_id}
        if not cids:
            return {}
        rows = (db.query(AuditorFeedback)
                .filter(AuditorFeedback.control_id.in_(cids),
                        AuditorFeedback.session_id == _sid,
                        AuditorFeedback.reject_reason.in_(REJECT_REASONS))
                .order_by(AuditorFeedback.created_at.desc()).all())
        out = {}
        for f in findings:
            if is_thrown_out(f.status):
                continue
            notes = [{"reason": r.reject_reason, "comment": r.auditor_comments or "",
                      "verdict": r.final_verdict or "",
                      "date": r.created_at.strftime("%d %b %Y") if r.created_at else ""}
                     for r in rows if r.control_id == f.control_id][:3]
            if notes:
                out[f.id] = notes
        return out
    except Exception as e:
        print(f"[FINDINGS API] Knowledge-loop notes not read: {e}", flush=True)
        return {}


@router.get("/findings")
def api_get_findings(request: Request, session_id: str, saved_only: bool = False, include_info: bool = False):
    auth_user = _require_auth(request)
    # Role for the auditee-isolation check below comes from the JWT, never the
    # client -- this used to accept a `role` query param and trust it directly,
    # which meant any caller could pass role=auditor (or omit it) to skip the
    # "only delivered findings, no raw drafts" filter regardless of their real,
    # server-verified role. Also stops role from being echoed into the URL (and
    # therefore access logs) on every poll, same reasoning as the username fix
    # in loadRecentSessions().
    role = auth_user.get("role")
    db = SessionLocal()
    try:
        from src.backend.iso.controls import USE_CASES
        control_catalog = {}
        for uc in USE_CASES:
            # Map by SL and control_id (e.g. "5.15" or "5.15 ACCESS CONTROL")
            u_case = uc.get("use_case", "")
            parts = u_case.split()
            cid = parts[0].upper() if parts else str(uc.get("sl"))
            # The number alone is not unique across frameworks (ISO 42001's 5.1 is
            # not ISO 27001's 5.1): the first holder keeps it, as it did before
            # ISO 42001 existed, and the full "5.1 Leadership and commitment"
            # names each control exactly.
            control_catalog.setdefault(cid, uc)
            if u_case:
                control_catalog[u_case.strip().upper()] = uc
            control_catalog[str(uc.get("sl"))] = uc

        with force_master():
            report = db.query(AuditReport).filter(AuditReport.session_id == session_id).first()
            if not report:
                raise HTTPException(status_code=404, detail="Audit session not found.")
            _assert_session_access(db, report, auth_user)

            query = db.query(Finding).filter(Finding.report_id == report.id)
            if role == "auditee":
                # Strict Auditee Isolation: Only return delivered findings saved to Shakthi DB (no raw auditor draft scans)
                query = query.filter((Finding.is_saved_to_shakthi == True) | (Finding.human_verified == True))
            elif saved_only:
                query = query.filter((Finding.is_saved_to_shakthi == True) | (Finding.human_verified == True))
                
            if not include_info:
                query = query.filter(
                    ~Finding.severity.ilike("%INFO%"),
                    ~Finding.status.ilike("%INFO%")
                )
                
            # A VAPT session's findings in the order they were saved: the raw
            # reports' own order (raw_order in the worker). Ordered by the
            # control id as text, VAPT-10 came before VAPT-3 and the cards
            # followed neither the report nor the severity. Other frameworks
            # keep the control order.
            _fw_order = (report.framework or "").upper()
            if "VAPT" in _fw_order and "PQC" not in _fw_order:
                findings = query.order_by(Finding.id).all()
            else:
                findings = query.order_by(Finding.control_id).all()

            # Query evidence file names as fallback source document location
            fallback_source = None
            try:
                ev_files = db.query(EvidenceFile).filter(EvidenceFile.report_id == report.id).all()
                ev_names = [ef.filename or (os.path.basename(ef.file_path) if getattr(ef, "file_path", None) else None) for ef in ev_files]
                ev_names_clean = [name for name in ev_names if name]
                if ev_names_clean:
                    fallback_source = ", ".join(ev_names_clean)
            except Exception:
                fallback_source = None
        
        result = []
        _fw_api = (report.framework or "").upper()
        _vapt_only_api = "VAPT" in _fw_api and "PQC" not in _fw_api
        _pqc_api = "PQC" in _fw_api
        _loop_notes = _knowledge_loop_notes(db, findings, report)
        _image_evidence = _vapt_image_evidence(db, report) if (_vapt_only_api or _pqc_api) else {}
        for f in findings:
            cid_clean = (f.control_id or "").strip().upper()
            uc_info = control_catalog.get(cid_clean) or control_catalog.get(cid_clean.split()[0]) or {}
            
            # final_result is the single source of truth set by validator.py
            # ("COMPLIANT" | "NON_COMPLIANT"). Fall back to status for older rows
            # that pre-date the final_result column.
            _fr = (f.final_result or f.status or "").strip().upper()
            is_comp = (_fr == "COMPLIANT")
            
            # Smart description fallback hierarchy
            if f.description and len(f.description.strip()) > 5:
                desc = f.description
            elif f.gap_detected and len(f.gap_detected.strip()) > 5:
                desc = f.gap_detected
            elif uc_info.get("expected"):
                desc = f"Control Requirements: {uc_info['expected']}"
            elif uc_info.get("finding"):
                desc = uc_info["finding"]
            else:
                desc = f.reasoning or "Evaluated against ISO 27001 / VAPT compliance standards."
                
            # Smart recommendation fallback hierarchy
            if f.recommendation and len(f.recommendation.strip()) > 5:
                recom = f.recommendation
            elif f.review_note and len(f.review_note.strip()) > 5:
                recom = f.review_note
            elif uc_info.get("recommendation"):
                recom = uc_info["recommendation"]
            else:
                recom = f"Maintain current documented policies and verification procedures for {f.control_id}." if is_comp else f"Establish, document, and implement procedures to satisfy {f.control_id}."

            # Safe control name — fallback to uc_info label or control_id
            ctrl_name = f.control_name
            if not ctrl_name or ctrl_name in ("null", "undefined", "None"):
                ctrl_name = uc_info.get("label") or uc_info.get("use_case") or f.control_id or ""

            # Safe severity fallback — N/A for COMPLIANT, NIST P-scale otherwise
            sev = f.severity
            if not sev or sev in ("null", "undefined", "None"):
                if is_comp:
                    sev = "N/A"
                else:
                    raw_sev = (uc_info.get("severity") or "MEDIUM").upper()
                    sev = {"CRITICAL": "P1 Critical", "HIGH": "P2 High", "MEDIUM": "P3 Medium", "LOW": "P4 Low"}.get(raw_sev, "N/A")

            # Resolve exact evidence document source location (Prioritize explicit evidence_location over all session source_files)
            loc_src = getattr(f, "evidence_location", None) or getattr(f, "evidence_source_file", None) or f.source_files
            if not loc_src or loc_src in ("null", "undefined", "None", ""):
                loc_src = fallback_source or "Uploaded Policy Document & Evidence Files"


            p_val = getattr(f, "policy_items_json", None) if hasattr(f, "policy_items_json") else (f.get("policy_items_json") if isinstance(f, dict) else None)
            e_val = getattr(f, "evidence_items_json", None) if hasattr(f, "evidence_items_json") else (f.get("evidence_items_json") if isinstance(f, dict) else None)
            if p_val is None: p_val = "[]"
            if e_val is None: e_val = "[]"

            # The assessed CVSS score. This field was absent from the findings
            # response entirely, so the UI had nothing to render and fell back to a
            # fixed number per severity band -- every High showed "CVSS 7.5"
            # regardless of what the scanner actually assessed. Emitted as a float,
            # or None when nothing was stored, so the client can tell "no score" from
            # a real 0.0 (informational).
            try:
                _sev_score = float(f.severity_score) if f.severity_score else None
            except (TypeError, ValueError):
                _sev_score = None

            result.append({
                "id": f.id,
                "control_id": f.control_id,
                "control_name": ctrl_name,
                # The control's catalogue name ("VAPT-5 Internal Network
                # Penetration Test"); a VAPT finding's control_name is the
                # vulnerability, so the card had only "VAPT-5" for the control.
                "control_full_name": uc_info.get("use_case") or "",
                # The auditor's own title for the finding, set in Modify. The card
                # and the dialog read it; without it here they kept the scanner's
                # name while the Word and PDF reports printed the auditor's.
                "custom_heading": getattr(f, "custom_heading", None) or "",
                # The fields the auditor added in Modify ("Add field").
                "custom_fields": _custom_fields_of(f),
                "severity": sev,
                "severity_score": _sev_score,
                "description": desc,
                "evidence_found": f.evidence_found,
                "evidence_snippet": f.evidence_snippet,
                "recommendation": recom,
                "reasoning": f.reasoning or f.description or "",
                "status": f.status,
                # source_files should be the actual, grounding-verified filename the evidence
                # came from (validator.py's grounding gates only ever write a real uploaded
                # filename here, or leave it empty -- never LLM prose). evidence_location is
                # deliberately more liberal (prioritizes the LLM's own free-text location
                # claim, e.g. "Various sections of the provided images") -- that's fine for a
                # human-readable location hint, but reusing the same value for source_files
                # meant an auditor clicking "source file" could be pointed at prose instead of
                # a real file. Fall back to loc_src/fallback_source only when the grounded
                # column truly has nothing.
                "source_files": (f.source_files or "").strip() or loc_src,
                "evidence_location": loc_src,
                "policy_present": f.policy_present,
                "evidence_present": f.evidence_present,
                "is_saved_to_shakthi": bool(f.is_saved_to_shakthi or f.human_verified),
                "human_verified": bool(f.human_verified),
                "verified_by": getattr(f, "verified_by", None) or "",
                "verified_date": f.verified_date.strftime("%d %b %Y") if getattr(f, "verified_date", None) else "",
                "review_note": f.review_note or "",
                "reject_reason": getattr(f, "reject_reason", None) or "",
                # What auditors decided about this control in earlier audits and
                # the model is not told: a gap the audit missed, out of scope.
                "loop_notes": _loop_notes.get(f.id, []),
                # VAPT: the screenshots proving it (vapt/snapshots.py); the card
                # fetches each from /findings/{id}/snapshots/{snap id}.
                "poc_snapshots": ([{k: v for k, v in e.items() if k != "path"}
                                   for e in _vapt_snapshot_entries(f, _image_evidence)]
                                  if (_vapt_only_api or _pqc_api) else []),
                # The validator can hold a finding -- most often because the quoted
                # value contradicts the evidence it was drawn from (Gate 4). That
                # decision was being made, stored, and then never sent, so the card
                # rendered a held finding as a confident verdict.
                "requires_human_review": bool(f.requires_human_review),
                # Policy vs Evidence split (RAG accuracy overhaul, Phase 5/6/7)
                "policy_status": f.policy_status,
                "policy_assessment": f.policy_assessment,
                "policy_name": f.policy_name,
                "policy_version": f.policy_version,
                "policy_clause": f.policy_clause,
                "policy_effective_date": f.policy_effective_date,
                "policy_review_date": f.policy_review_date,
                "policy_expiry_date": f.policy_expiry_date,
                "policy_validity": f.policy_validity,
                "policy_finding": f.policy_finding,
                "policy_gap": f.policy_gap,
                "evidence_status": f.evidence_status,
                "evidence_assessment": f.evidence_assessment,
                "evidence_date": f.evidence_date,
                "evidence_freshness": f.evidence_freshness,
                "evidence_finding": f.evidence_finding,
                "evidence_gap": f.evidence_gap,
                "evidence_relevance": f.evidence_relevance,
                "final_result": f.final_result,
                "final_reason": f.final_reason,
                "policy_items_json": p_val,
                "evidence_items_json": e_val,
                "requirement_question": getattr(f, "requirement_question", None) or "Requirement question not provided",
                "policy_required": bool(getattr(f, "policy_required", False)),
                # The narrative impact, for the card's IMPACT section. getattr for the
                # same reason as scoping_mode above: an unreconciled database must not
                # turn a display field into a 500 on the entire findings page.
                "business_impact": getattr(f, "business_impact", None) or "",
                # VAPT enrichment fields (src/backend/vapt/parsers/control_mapper.py) -- populated
                # for findings saved from a scanner-parsed VAPT session; empty for ISO
                # findings, which don't go through that enrichment pipeline.
                "category": f.category or "",
                "cia_impact": f.cia_impact or "",
                "is_pii_exposed": bool(f.is_pii_exposed or False),
                "remediation_actionable": f.remediation_actionable or "",
                # PQC (Post-Quantum Cryptography Readiness) enrichment fields --
                # populated for findings saved from a PQC-scanned session; empty
                # for ISO/VAPT findings, which don't go through that pipeline.
                "asset_name": f.asset_name or "",
                "asset_category": f.asset_category or "",
                "quantum_status": f.quantum_status or "",
                "ca_algorithm": f.ca_algorithm or "",
                "key_algorithm": f.key_algorithm or "",
                "protocol_version": f.protocol_version or "",
                "exposure_context": f.exposure_context or "",
                "port": f.port or "",
                "environment": f.environment or "",
                # PQC risk scoring / OEM readiness / migration-dependency fields --
                # same pattern as the PQC context fields above.
                "risk_score": f.risk_score,
                "risk_band": f.risk_band or "",
                "nist_80053_controls": f.nist_80053_controls or "",
                "business_priority": f.business_priority or "",
                "oem_product": f.oem_product or "",
                "oem_readiness_status": f.oem_readiness_status or "",
                "dependency_chain": f.dependency_chain or "",
                "migration_dependency_flag": bool(f.migration_dependency_flag or False),
            })
            if _vapt_only_api:
                # The card's OWASP chip was guessed from keywords in the browser
                # (a DNS interaction came out A01 on screen, A10 in the report);
                # this is the report's own answer, from the finding's CWE.
                try:
                    from src.backend.reports.export import _vapt_owasp, _vapt_strip_remediation_mark
                    _sf = _vapt_scanner_fields(f)
                    result[-1]["owasp_category"] = _vapt_owasp(
                        {"cve_list": _sf["cve_list"], "category": f.category or ""},
                        f.control_name or "", f.description or "")
                    # Its OWASP Top 10:2025 category and OWASP's sentence for
                    # it, as the report's Vulnerability Name cell shows them;
                    # none where nothing names its class (vapt/owasp2025.py).
                    from src.backend.vapt import owasp2025
                    _gen = owasp2025.classify(_sf["cve_list"], f.control_name or "")
                    result[-1]["owasp_2025"] = _gen["label"] if _gen else ""
                    result[-1]["owasp_2025_definition"] = _gen["definition"] if _gen else ""
                    result[-1]["confidence"] = _sf["confidence"]
                    # The scanner fields as stored, for the card and the Modify
                    # dialog. Raw: no file-name fallback for the target (the card
                    # reads the proof's "Target Host" line when there is none).
                    result[-1]["target"] = getattr(f, "target", None) or ""
                    result[-1]["source_tool"] = _sf["source_tool"]
                    result[-1]["cvss_vector"] = _sf["cvss_vector"]
                    result[-1]["cve_refs"] = ", ".join(_sf["cve_list"])
                    # The report's own advice, or nothing. The fallback above put
                    # the VAPT control's generic text, or ISO wording ("Establish,
                    # document, and implement procedures to satisfy VAPT-5"), on a
                    # card whose report said something else; the card now shows
                    # what the report shows (see vaptRemediationView in app.js),
                    # without the "[Remediation]" mark of an older Burp import.
                    result[-1]["recommendation"] = _vapt_strip_remediation_mark(f.recommendation or "")
                    # CVEs known to be exploited in the wild (CISA KEV), looked
                    # up from the saved CVEs so earlier scans are marked too.
                    from src.backend.vapt.parsers.control_mapper import known_exploited
                    result[-1]["known_exploited"] = known_exploited(_sf["cve_list"])
                    # The finding's own CVEs. The card fished them out of the
                    # proof text with a regex, which also caught a CVE merely
                    # mentioned in a description.
                    _own_cves = [c for c in _sf["cve_list"] if str(c).upper().startswith("CVE-")]
                    if _own_cves:
                        result[-1]["cve_list"] = _own_cves
                except Exception as _ow_err:
                    print(f"[FINDINGS API] OWASP category not derived: {_ow_err}", flush=True)
                # Retest: where the finding stood after the latest version, the
                # version it was first found in, and what each version said.
                from src.backend.vapt.retest import parse_history as _parse_history
                # Why the tool set its severity, or "" for the report's own
                # (vapt/severities.py): Audit Records' "Others". Never in a report.
                from src.backend.vapt.severities import severity_source_of as _severity_source_of
                result[-1]["severity_source"] = _severity_source_of(
                    getattr(f, "severity_source", None), getattr(f, "source_tool", None) or "",
                    getattr(f, "poc_screenshot_text", None) or "")
                result[-1]["retest_status"] = getattr(f, "retest_status", None) or ""
                result[-1]["first_round"] = getattr(f, "first_round", None) or 1
                result[-1]["retest_history"] = _parse_history(getattr(f, "retest_history", None))
            elif "PQC" in _fw_api and (f.quantum_status or ""):
                # A PQC finding's OWASP category is the same for every one of
                # them -- a cryptographic failure. The card guessed it from
                # words on the card: RSA on an SSH host came out A05
                # "Security Misconfiguration", the same RSA on nginx A02. And
                # the references it cites (CWE, NIST IR 8547, CNSA 2.0, SP
                # 800-53, ISO 27001 A.8.24) from cwe_nist_mappings.json.
                try:
                    from src.backend.vapt import pqc_refs as _pqc_refs
                    # A quantum-safe algorithm is no cryptographic failure: no OWASP failure class.
                    if str(f.quantum_status or "").upper() in ("VULNERABLE", "WEAK"):
                        _o25 = _pqc_refs.owasp_2025()
                        result[-1]["owasp_category"] = _pqc_refs.OWASP_2021
                        result[-1]["owasp_2025"] = _o25["label"]
                        result[-1]["owasp_2025_definition"] = _o25["definition"]
                    else:
                        result[-1].update(owasp_category="", owasp_2025="", owasp_2025_definition="")
                    result[-1]["pqc_standards"] = _pqc_refs.standards(dict(
                        result[-1], title=f.control_name or "", evidence_snippet=f.evidence_snippet or ""))
                except Exception as _pq_err:
                    print(f"[FINDINGS API] PQC references not derived: {_pq_err}", flush=True)
            if _pqc_api:
                # What the card and the Modify dialog read, as in a VAPT session.
                # No severity_source: a PQC session has no "Others"; and no versions.
                result[-1].update(
                    target=getattr(f, "target", None) or "",
                    source_tool=getattr(f, "source_tool", None) or "",
                    confidence=getattr(f, "confidence", None) or "",
                    cvss_vector=getattr(f, "cvss_vector", None) or "",
                    cve_refs=getattr(f, "cve_refs", None) or "",
                    severity_source="")
        # A PQC session: each control PQC-1 to PQC-12 with the knowledge file's
        # two questions answered from the findings (vapt/pqc_refs.coverage).
        _pqc_coverage = []
        if "PQC" in _fw_api and any(r.get("quantum_status") for r in result):
            try:
                from src.backend.vapt import pqc_refs as _pqc_refs
                _pqc_coverage = _pqc_refs.coverage([dict(r, title=r.get("control_name") or "") for r in result])
            except Exception as _cv_err:
                print(f"[FINDINGS API] PQC control coverage not derived: {_cv_err}", flush=True)
        # A VAPT session's scan versions (v1, v2 ...): the Audit Records page
        # shows the retest comparison when there are two or more.
        _rounds_payload = []
        if _vapt_only_api:
            try:
                with force_master():
                    _rounds_payload = _vapt_rounds(db, report)
            except Exception as _rd_err:
                print(f"[FINDINGS API] Scan versions not read: {_rd_err}", flush=True)
        return {
            "success": True,
            "findings": result,
            "vapt_rounds": _rounds_payload,
            "pqc_coverage": _pqc_coverage,
            "session_title": report.session_title,
            "session_status": report.status,
            # Lets the Audit Records page treat a VAPT session's informational
            # findings as the report does (listed, filterable) without guessing
            # the session type from control ids.
            "framework": report.framework or "",
            # The scope mode the run was started in. The UI renders a Customize run
            # as questions and answers -- no control id, no policy badges -- and
            # every other mode exactly as before.
            #
            # getattr, not attribute access: this field was added to AuditReport
            # after the fact, and a database that has not been reconciled yet (or a
            # rolled-back deployment) turns a plain report.scoping_mode into an
            # AttributeError -- which is a 500 on the findings endpoint, i.e. the
            # entire Audit Records page failing to load over a display hint.
            "scoping_mode": getattr(report, "scoping_mode", None) or ""
        }
    finally:
        db.close()


# Each uploaded file's reader, worked out once: {(evidence id, size, mtime): status}.
_VAPT_READER_CACHE = {}


@router.get("/vapt/readers")
def api_vapt_readers(request: Request, session_id: str):
    """Which reader will read each file attached to a VAPT session
    (vapt/readers.py), for the Scan Workspace to say right after the upload --
    above all "No reader for this file's tool yet", before the scan is run.
    {"vapt": false} for any other session."""
    auth_user = _require_auth(request)
    db = SessionLocal()
    try:
        with force_master():
            report = db.query(AuditReport).filter(AuditReport.session_id == session_id).first()
            if not report:
                return {"vapt": False}
            _assert_session_access(db, report, auth_user)
            fw = (report.framework or "").upper()
            if "VAPT" not in fw and "PQC" not in fw:
                return {"vapt": False}
            _pqc = "PQC" in fw
            ev_files = db.query(EvidenceFile).filter(
                EvidenceFile.report_id == report.id,
                (EvidenceFile.is_deleted == False) | (EvidenceFile.is_deleted.is_(None))  # noqa: E712
            ).order_by(EvidenceFile.id).all()
            files = [(ev.id, ev.filename, ev.file_path) for ev in ev_files]
            # The files a retest would scan: those no version has scanned yet.
            has_findings = db.query(Finding.id).filter(Finding.report_id == report.id).first() is not None
            new_ids = {ev.id for ev in _vapt_unscanned_files(db, report, ev_files)} if has_findings else None
    finally:
        db.close()
    from src.backend.vapt.readers import pqc_reader_status, reader_status, session_counts
    _status_of = pqc_reader_status if _pqc else reader_status
    out = []
    for fid, name, path in files:
        try:
            st = os.stat(path)
            key = (fid, st.st_size, int(st.st_mtime), _pqc)
            status = _VAPT_READER_CACHE.get(key)
            if status is None:
                with open(path, "rb") as fh:
                    status = _status_of(name or "", fh.read())
                _VAPT_READER_CACHE[key] = status
        except Exception as e:
            print(f"[VAPT READERS] '{name}' not checked: {type(e).__name__}: {e}", flush=True)
            status = {"kind": "unknown", "reader": "", "warning": "", "parts": [], "counts": None,
                      "kept": [], "ocr": True}
        out.append(dict(status, id=fid, name=name))
    # Their findings by severity, before the scan: for each file and, one of
    # each across them, for the session -- the severity pop-up shows them by
    # its ticks; a retest's, of the files it scans ("new"). Files OCR reads
    # ("ocr") are counted during the scan.
    new = [f for f in out if new_ids is not None and f["id"] in new_ids]
    files_out = [{k: v for k, v in f.items() if k != "kept"} for f in out]
    return {"vapt": True, "pqc": _pqc, "files": files_out, "counts": session_counts(out), "ocr": any(f.get("ocr") for f in out),
            "new": {"counts": session_counts(new), "ocr": any(f.get("ocr") for f in new),
                    "files": [f["name"] for f in new]}}


@router.get("/vapt/retest-info")
def api_vapt_retest_info(request: Request, session_id: str):
    """What a retest of this VAPT session would do, for the Scan Workspace.

    {"vapt": false} for any session that is not a VAPT scanner session -- the
    page then shows nothing new. Otherwise the versions so far, the number the
    retest would get, and the attached files no version has scanned yet.
    """
    auth_user = _require_auth(request)
    db = SessionLocal()
    try:
        with force_master():
            report = db.query(AuditReport).filter(AuditReport.session_id == session_id).first()
            if not report:
                # A session opened but never saved has no report yet, and no
                # versions: nothing to offer (this answered 404, an error in the
                # browser console for every new session).
                return {"vapt": False}
            _assert_session_access(db, report, auth_user)
            fw = (report.framework or "").upper()
            if "VAPT" not in fw and "PQC" not in fw:
                return {"vapt": False}
            has_findings = db.query(Finding.id).filter(Finding.report_id == report.id).first() is not None
            if "PQC" in fw:
                # No versions (the owner, 2026-11-06): each run only adds what the session does not
                # hold yet. Asked by the page for the Run pop-up and the note about adding.
                return {"vapt": True, "pqc": True, "has_findings": has_findings, "rounds": [], "next_round": 1,
                        "new_files": [], "held": [], "unsaved": 0}
            rounds = _vapt_rounds(db, report) if has_findings else []
            ev_files = db.query(EvidenceFile).filter(
                EvidenceFile.report_id == report.id,
                (EvidenceFile.is_deleted == False) | (EvidenceFile.is_deleted.is_(None))
            ).all()
            new_files = _vapt_unscanned_files(db, report, ev_files) if has_findings else []
            # The severities a run can add to the latest version: those every
            # one of its files holds already are shown as held (vapt/severities.py).
            from src.backend.vapt import severities as _sv
            _latest = max(rounds, key=lambda r: int(r["round"])) if rounds else None
            if _latest and int(_latest["round"]) >= 2:
                _ids = {int(x) for x in (_latest.get("file_ids") or []) if str(x).isdigit()}
                _scope = [ev for ev in ev_files if ev.id in _ids or (not _ids and (ev.filename or "") in set(_latest.get("files") or []))]
            else:
                _new_ids = {ev.id for ev in new_files}
                _scope = [ev for ev in ev_files if ev.id not in _new_ids]
            _held = (_sv.held_by_all(_sv.with_ids(_sv.covered_of(_latest), [(ev.id, ev.filename) for ev in _scope]),
                                     [_sv.file_key(ev.id, ev.filename) for ev in _scope])
                     if (_latest and _scope) else [])
            return {
                "vapt": True,
                "has_findings": has_findings,
                "rounds": [dict({k: r.get(k) for k in ("round", "date", "files", "found", "counts")},
                                severities=r.get("severities") or _sv.round_severities(r)) for r in rounds],
                "next_round": (max(int(r["round"]) for r in rounds) + 1) if rounds else 1,
                "new_files": [ev.filename for ev in new_files],
                # The latest version's severities every one of its files holds.
                "held": _held,
                # A retest waits until these are saved to Shakthi DB (api_start_audit).
                "unsaved": db.query(Finding.id).filter(
                    Finding.report_id == report.id,
                    (Finding.is_saved_to_shakthi.is_(None)) | (Finding.is_saved_to_shakthi == False)  # noqa: E712
                ).count() if has_findings else 0,
            }
    finally:
        db.close()


# ── VAPT: screenshots as proof of concept, and vulnerabilities added by hand ──

def _vapt_text(value, name, max_len, required=False):
    """clean_safe_text for these fields, its refusal as a 400. Markup is
    allowed: a proof of a stored XSS is "<script>", and the page escapes it."""
    try:
        return _clean_safe_text(value, name, max_len, required=required, allow_markup=True)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


def _vapt_finding_for(db, finding_id, auth_user):
    finding = db.query(Finding).filter(Finding.id == finding_id).first()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found.")
    report = db.query(AuditReport).filter(AuditReport.id == finding.report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="Audit session not found.")
    _assert_session_access(db, report, auth_user)
    if not _has_versions(report):
        raise HTTPException(status_code=400, detail="Screenshots are kept for VAPT and PQC findings.")
    return finding, report


@router.get("/findings/{finding_id}/snapshots/{snap_id}")
def api_finding_snapshot(finding_id: int, snap_id: str, request: Request):
    """One screenshot of a VAPT finding, for the card (fetched with the token)."""
    import mimetypes
    from fastapi.responses import FileResponse
    auth_user = _require_auth(request)
    db = SessionLocal()
    try:
        with force_master():
            finding, report = _vapt_finding_for(db, finding_id, auth_user)
            entry = next((e for e in _vapt_snapshot_entries(finding, _vapt_image_evidence(db, report))
                          if e["id"] == snap_id), None)
        if not entry or not entry.get("path") or not os.path.exists(entry["path"]):
            raise HTTPException(status_code=404, detail="Screenshot not found.")
        if not entry["path"].lower().endswith((".png", ".jpg", ".jpeg", ".gif")):
            # A scan image uploaded as TIFF (which no browser shows), WEBP or
            # BMP: sent as PNG, as the stored screenshots are.
            from fastapi.responses import Response
            from src.backend.vapt import snapshots as _snap
            with open(entry["path"], "rb") as fh:
                converted = _snap.as_png_or_jpeg(fh.read())
            if converted:
                return Response(converted[0], media_type="image/png" if converted[1] == "png" else "image/jpeg",
                                headers={"Cache-Control": "private, max-age=3600"})
        return FileResponse(entry["path"], media_type=mimetypes.guess_type(entry["path"])[0] or "image/png",
                            headers={"Cache-Control": "private, max-age=3600"})
    finally:
        db.close()


@router.post("/findings/{finding_id}/snapshots")
async def api_add_finding_snapshot(finding_id: int, request: Request, file: UploadFile = File(...),
                                   description: str = Form("")):
    """The auditor adds a screenshot, with a description, to a VAPT finding's
    proof of concept. Any image format; stored as PNG or JPEG for the reports."""
    from src.backend.vapt import snapshots as _snap
    auth_user = _require_auth(request)
    data = await file.read()
    if len(data) > _snap.MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="The screenshot is larger than 10 MB.")
    converted = _snap.as_png_or_jpeg(data)
    if not converted:
        raise HTTPException(status_code=400, detail="That file is not an image.")
    db = SessionLocal()
    try:
        with force_master():
            finding, report = _vapt_finding_for(db, finding_id, auth_user)
            entries = _snap.load(finding.poc_snapshots)
            if len([e for e in entries if not _snap.is_caption_only(e)]) >= 30:
                raise HTTPException(status_code=400, detail="A finding keeps at most 30 screenshots.")
            entry = _snap.store(report.id, finding.id, converted[0], converted[1],
                                _vapt_text(description, "Description", 500),
                                source="auditor", source_file=os.path.basename(file.filename or ""),
                                added_by=(auth_user or {}).get("username", ""))
            entries.append(entry)
            finding.poc_snapshots = _snap.dump(entries)
            db.commit()
            return {"success": True, "snapshot": _snap.public(entry)}
    finally:
        db.close()


class SnapshotDescriptionRequest(BaseModel):
    description: str = ""


@router.put("/findings/{finding_id}/snapshots/{snap_id}")
def api_describe_finding_snapshot(finding_id: int, snap_id: str, req: SnapshotDescriptionRequest, request: Request):
    """The auditor edits a screenshot's description -- the "Figure n:" line
    under it on the card and in both reports. Optional: empty clears it. The
    scan image a finding was read from ("source") can be described too."""
    from src.backend.vapt import snapshots as _snap
    auth_user = _require_auth(request)
    description = _vapt_text(req.description or "", "Description", 500)
    db = SessionLocal()
    try:
        with force_master():
            finding, report = _vapt_finding_for(db, finding_id, auth_user)
            if snap_id == "source" and not any(
                    e["id"] == "source" for e in _vapt_snapshot_entries(finding, _vapt_image_evidence(db, report))):
                raise HTTPException(status_code=404, detail="Screenshot not found.")
            entries = _snap.with_description(_snap.load(finding.poc_snapshots), snap_id, description)
            if entries is None:
                raise HTTPException(status_code=404, detail="Screenshot not found.")
            finding.poc_snapshots = _snap.dump(entries)
            db.commit()
            return {"success": True, "id": snap_id, "description": description}
    finally:
        db.close()


@router.delete("/findings/{finding_id}/snapshots/{snap_id}")
def api_delete_finding_snapshot(finding_id: int, snap_id: str, request: Request):
    """Removes a stored screenshot. The scan image a finding was read from is
    its source file, not a stored copy, and is not removed here."""
    from src.backend.vapt import snapshots as _snap
    auth_user = _require_auth(request)
    if snap_id == "source":
        raise HTTPException(status_code=400, detail="This screenshot is the scan file the finding was read from.")
    db = SessionLocal()
    try:
        with force_master():
            finding, report = _vapt_finding_for(db, finding_id, auth_user)
            entries = _snap.load(finding.poc_snapshots)
            gone = [e for e in entries if e.get("id") == snap_id]
            if not gone:
                raise HTTPException(status_code=404, detail="Screenshot not found.")
            finding.poc_snapshots = _snap.dump([e for e in entries if e.get("id") != snap_id])
            db.commit()
        folder = os.path.abspath(_snap.snapshots_dir(report.id))
        for e in gone:
            path = os.path.abspath(e.get("file") or "")
            if path.startswith(folder) and os.path.exists(path):
                try:
                    os.remove(path)
                except OSError:
                    pass
        return {"success": True}
    finally:
        db.close()


def _manual_vapt_row(report, pf, user, source_files, fill_description=True):
    """A Finding row for a vulnerability the auditor found by hand -- from the
    Add vulnerability form or their own report (Import manual findings) -- on
    the same template as a scanned one. It belongs to the latest version: an
    older version's view (the version picker) left one added after a retest in
    v1 as well. An imported one keeps an empty description empty
    (fill_description=False): the report's words are not added to."""
    refs = [str(r).strip().upper() for r in (pf.cve_list or []) if re.match(r"^(CVE|CWE)-\d", str(r).strip(), re.I)]
    target = "" if str(pf.target or "").strip() in ("", "Not recorded") else str(pf.target).strip()
    title = pf.title
    score = pf.severity_score
    if not score and pf.cvss_vector:
        from src.backend.vapt.parsers.finding_schema import _calculate_cvss_score
        score = _calculate_cvss_score(pf.cvss_vector) or None
    poc_lines = []
    if target:
        poc_lines.append(f"Target Host: {target}")
    if [r for r in refs if r.startswith("CVE-")]:
        poc_lines.append(f"CVE(s):      {', '.join(r for r in refs if r.startswith('CVE-'))}")
    if [r for r in refs if r.startswith("CWE-")]:
        poc_lines.append(f"CWE(s):      {', '.join(r for r in refs if r.startswith('CWE-'))}")
    poc_lines.append("Scanner:     Manual entry (auditor)")
    if pf.evidence:
        poc_lines.append(f"Plugin Output:\n{pf.evidence}")
    closed = str(getattr(pf, "report_status", "") or "").strip().lower() == "closed"
    is_info = pf.severity == "INFO"
    key_title = re.sub(r"\s+", " ", title.lower())
    from src.backend.vapt import retest as _rt
    latest = max((int(r["round"]) for r in _rt.load_rounds(getattr(report, "vapt_rounds_json", None))), default=1)
    description = pf.description or (title if fill_description else "")
    return Finding(
        report_id=report.id, control_id=pf.control_id, control_name=title,
        severity=pf.severity, severity_score=score or 0.0,
        evidence_found=str(score or 0.0),
        description=description, gap_detected=description,
        evidence_snippet="\n".join(poc_lines),
        recommendation=pf.remediation or "", reasoning="",
        status="Closed" if closed else ("Informational" if is_info else "Non-Compliant"),
        final_result="CLOSED" if closed else None,
        source_files=source_files, category=pf.category or "", cia_impact=pf.cia_impact or "",
        is_pii_exposed=bool(pf.is_pii_exposed), remediation_actionable=pf.remediation_actionable or "",
        dedup_key=f"manual:{key_title}|target:{target.lower()}",
        target=target or None, source_tool="Manual entry", confidence="Certain",
        cvss_vector=pf.cvss_vector or None, cve_refs=", ".join(refs) or None,
        # The auditor's or their report's severity -- or, for a report's row
        # with only a CVSS score, the tool's ("Others", vapt/severities.py).
        severity_source=getattr(pf, "severity_source", "") or "",
        first_round=latest if latest > 1 else None,
        human_verified=True, verified_by=(user or "")[:100] or None,
        verified_date=datetime.now(timezone.utc).replace(tzinfo=None),
    )


# The manual-findings template: the columns the upload and the import read.
MANUAL_TEMPLATE_COLUMNS = [
    ("Vulnerability", "Required. The issue's name, e.g. Stored XSS in the comment field."),
    ("Severity", "Required. Critical, High, Medium, Low or Informational."),
    ("CVSS Score", "Optional. 0.0 to 10.0, e.g. 7.5."),
    ("CVSS Vector", "Optional. e.g. CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N (sets the score if that is empty)."),
    ("Host / URL", "The affected host, IP or URL, e.g. https://portal.example.com/blog or 10.0.0.5."),
    ("Port", "Optional. e.g. 443 -- added to the host."),
    ("CVE / CWE", "Optional. e.g. CVE-2016-2183, CWE-79."),
    ("Description", "What the vulnerability is and why it matters."),
    ("Proof of Concept", "How it was found or reproduced: the request, payload or steps."),
    ("Recommendation", "How to fix it."),
    ("Status", "Open or Closed (Closed = already fixed). Empty means Open."),
]


@router.get("/vapt/manual-template")
def api_manual_vulnerability_template(request: Request):
    """An Excel template for vulnerabilities found by hand in a pentest: fill one
    row per vulnerability, then upload it with the scan files (Scan Workspace)
    or import it on the review page."""
    _require_auth(request)
    from io import BytesIO
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.worksheet.datavalidation import DataValidation
    from fastapi.responses import Response
    wb = Workbook()
    ws = wb.active
    ws.title = "Vulnerabilities"
    ws.append([c for c, _ in MANUAL_TEMPLATE_COLUMNS])
    for cell in ws[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="1F4E79")
    for col, width in zip("ABCDEFGHIJK", (38, 14, 11, 44, 34, 8, 22, 50, 50, 50, 10)):
        ws.column_dimensions[col].width = width
    ws.freeze_panes = "A2"
    sev = DataValidation(type="list", formula1='"Critical,High,Medium,Low,Informational"', allow_blank=False)
    status = DataValidation(type="list", formula1='"Open,Closed"', allow_blank=True)
    ws.add_data_validation(sev)
    ws.add_data_validation(status)
    sev.add("B2:B500")
    status.add("K2:K500")
    how = wb.create_sheet("How to fill")
    how.append(["Column", "What to write"])
    for cell in how[1]:
        cell.font = Font(bold=True)
    for name, note in MANUAL_TEMPLATE_COLUMNS:
        how.append([name, note])
    how.append(["", ""])
    how.append(["Then", "One row per vulnerability on the Vulnerabilities sheet. On the Audit Records page, use "
                        "Import manual findings: check what was read, then merge it into the session."])
    how.column_dimensions["A"].width = 18
    how.column_dimensions["B"].width = 110
    for row in how.iter_rows(min_row=2):
        row[1].alignment = Alignment(wrap_text=True)
    buf = BytesIO()
    wb.save(buf)
    return Response(content=buf.getvalue(),
                    media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": 'attachment; filename="AISecurityAuditOps_manual_vulnerabilities_template.xlsx"'})


# ── Import manual findings: the auditor's own pentest report ─────────────────
# Read (vapt/manual_report.py) and shown first; only what the auditor then
# ticks is merged. Between the two the read findings and their screenshots wait
# beside the session's evidence, under a one-time token.
_MANUAL_IMPORT_TOKEN_RE = re.compile(r"^[0-9a-f]{32}$")
_MANUAL_IMPORT_TTL_SEC = 24 * 3600


def _manual_imports_dir(report_id):
    return os.path.join(os.getcwd(), "data", "evidence", str(report_id), "manual_imports")


def _manual_import_session(db, session_id, auth_user, running_check=True):
    report = db.query(AuditReport).filter(AuditReport.session_id == session_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="Audit session not found.")
    _assert_session_access(db, report, auth_user)
    if not _is_vapt_only(report):
        raise HTTPException(status_code=400, detail="Vulnerabilities are added to VAPT sessions.")
    if running_check:
        _assert_session_not_running(session_id, "add vulnerabilities")
    return report


def _session_finding_keys(db, report):
    """What the session already holds: {"keys": Counter of (name, place),
    "texts": {((name, place), description)}}."""
    from collections import Counter
    from src.backend.vapt.manual_report import finding_key
    held = {"keys": Counter(), "texts": set()}
    for title, target, description in db.query(Finding.control_name, Finding.target, Finding.description).filter(
            Finding.report_id == report.id).all():
        _hold(held, finding_key(title or "", target or ""), description)
    return held


def _file_instances(findings):
    """How many different findings an import lists under each name and place."""
    from collections import Counter
    from src.backend.vapt.manual_report import finding_key
    return Counter(finding_key(f["title"], f["target"]) for f in
                   {(f["title"], f["target"], f.get("instance") or ""): f for f in findings}.values())


def _hold(held, key, description):
    held["keys"][key] += 1
    held["texts"].add((key, " ".join(str(description or "").split())))


def _already_held(held, key, finding, file_instances):
    """Whether an imported finding is one the session holds already: a
    report's finding by its name and place. A scanner's issues can share both
    (Burp's 7.1 and 7.2, two DOM open redirections on one page), so one of
    those is held when a finding of that name and place says the same, or when
    the session holds as many of that name and place as the file lists."""
    if not finding.get("instance"):
        return held["keys"][key] > 0
    return ((key, " ".join(str(finding.get("description") or "").split())) in held["texts"]
            or held["keys"][key] >= file_instances.get(key, 1))


def _drop_stale_summary(report, round_no):
    """A version's AI-written executive summary, once a vulnerability found by
    hand is added to it, no longer describes it: written from the scan alone, it
    said "moderate risk ... the most significant finding is SWEET32" on a report
    that now lists a Critical SQL injection. The version's summary is dropped, so
    the report prints its standard wording (a retest with AI recommendations
    writes one again, from every finding). Returns whether there was one."""
    if _load_report_narrative(report, latest_version=round_no) is None:
        return False
    from src.backend.jobs.runner import _save_report_narrative
    _save_report_narrative(report.session_id, None, round_no)
    return True


def _drop_manual_import(folder, token):
    try:
        for name in os.listdir(folder):
            if name.startswith(token):
                os.remove(os.path.join(folder, name))
    except OSError:
        pass


@router.post("/findings/manual-import/preview")
async def api_manual_import_preview(request: Request, session_id: str = Form(...), file: UploadFile = File(...)):
    """Reads the auditor's own pentest report -- Word, PDF, PowerPoint, HTML,
    Excel or CSV -- and returns the vulnerabilities in it, as written, for the
    auditor to check. Nothing is added to the session here (see
    /findings/manual-import/merge)."""
    import time as _time
    from fastapi.concurrency import run_in_threadpool
    from src.backend.vapt import manual_report as _mr
    auth_user = _require_auth(request)
    name = os.path.basename(file.filename or "")
    low = name.lower()
    if low.endswith(".doc"):
        raise HTTPException(status_code=400, detail="A .doc file (Word 97-2003) cannot be read: open it in Word and save it as .docx.")
    if low.endswith(".ppt"):
        raise HTTPException(status_code=400, detail="A .ppt file (PowerPoint 97-2003) cannot be read: open it in PowerPoint and save it as .pptx.")
    if not low.endswith(_mr.ACCEPTED_EXTS):
        raise HTTPException(status_code=400, detail=f"Import {_mr.ACCEPTED_TEXT}.")
    data = await file.read(_mr.MAX_BYTES + 1)
    if len(data) > _mr.MAX_BYTES:
        raise HTTPException(status_code=400, detail=f"The file is over {_mr.MAX_BYTES // (1024 * 1024)} MB.")
    if not data:
        raise HTTPException(status_code=400, detail="The file is empty.")
    # The checks every evidence upload passes (file type against its content,
    # macros, an archive that expands out of all proportion) before it is opened.
    from src.backend.security.upload_check import scan_document
    is_clean, reason = scan_document(name, data, "")
    if not is_clean:
        raise HTTPException(status_code=400, detail=f"File rejected by security scan: {reason}")
    db = SessionLocal()
    try:
        with force_master():
            report = _manual_import_session(db, session_id, auth_user)
            report_id = report.id
            existing = _session_finding_keys(db, report)
    finally:
        db.close()
    try:
        result = await run_in_threadpool(_mr.read_report, name, data)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if not result["findings"] and result.get("empty_tables"):
        # The template downloaded and imported as it came: its header, no rows.
        raise HTTPException(status_code=400, detail=(
            "This file has the vulnerability table's column names but no vulnerabilities under them. "
            "Fill in one row per vulnerability -- at least its name and severity -- save the file, then import it."))
    if not result["findings"]:
        detail = ("No vulnerabilities were read from this file. Each one needs its name and a severity (or a CVSS "
                  "score): a table with Vulnerability and Severity columns, a table per vulnerability, or a "
                  "'Severity: High' line under each vulnerability's name. The template shows the simplest form.")
        if result["notes"]:
            detail += " Not read: " + "; ".join(result["notes"][:3]) + (" ..." if len(result["notes"]) > 3 else "")
        raise HTTPException(status_code=400, detail=detail)
    folder = _manual_imports_dir(report_id)
    os.makedirs(folder, exist_ok=True)
    now = _time.time()
    for old in os.listdir(folder):                         # imports never merged nor cancelled
        try:
            if now - os.path.getmtime(os.path.join(folder, old)) > _MANUAL_IMPORT_TTL_SEC:
                os.remove(os.path.join(folder, old))
        except OSError:
            pass
    token = uuid.uuid4().hex
    seen, kept = set(), []
    file_instances = _file_instances(result["findings"])
    for i, f in enumerate(result["findings"]):
        key = _mr.finding_key(f["title"], f["target"])
        mine = (key, f.get("instance") or "")
        f["duplicate"] = ("already in this session" if _already_held(existing, key, f, file_instances)
                          else "listed twice in this file" if mine in seen else "")
        seen.add(mine)
        shots = []
        for k, img in enumerate(f.pop("images")):
            fname = f"{token}_{i}_{k}.{img['ext']}"
            with open(os.path.join(folder, fname), "wb") as fh:
                fh.write(img["data"])
            shots.append({"file": fname, "ext": img["ext"], "description": img["description"]})
        f["screenshots"] = shots
        kept.append(f)
    user = (auth_user or {}).get("username", "")
    with open(os.path.join(folder, f"{token}.json"), "w", encoding="utf-8") as fh:
        json.dump({"token": token, "session_id": session_id, "report_id": report_id, "file": name,
                   "by": user, "at": now, "findings": kept}, fh)
    return {
        "success": True, "token": token, "file": name, "layouts": result["layouts"],
        "scanned": result["scanned"], "scanner": result.get("scanner") or "",
        "notes": result["notes"][:50], "notes_total": len(result["notes"]),
        "findings": [{
            "index": i, "title": f["title"], "severity": f["severity"], "severity_text": f["severity_text"],
            "score": f["score"], "vector": f["vector"], "target": f["target"], "refs": f["refs"],
            "description": f["description"], "poc": f["poc"], "recommendation": f["recommendation"],
            "status": f["status"], "status_text": f["status_text"], "origin": f["origin"],
            "screenshots": [s["description"] for s in f["screenshots"]], "duplicate": f["duplicate"],
        } for i, f in enumerate(kept)],
    }


class ManualImportMergeRequest(BaseModel):
    session_id: str
    token: str
    include: List[int]


@router.post("/findings/manual-import/merge")
def api_manual_import_merge(req: ManualImportMergeRequest, request: Request):
    """Adds the ticked vulnerabilities of a previewed import to the session's
    latest version, each as its own finding marked Manual entry, with its
    screenshots, on the same template as the scanner's findings. Their text is
    the report's: no developer steps or other words are generated for them."""
    from src.backend.vapt import manual_report as _mr
    from src.backend.vapt import snapshots as _snap
    from src.backend.vapt import retest as _rt
    from src.backend.vapt.parsers.control_mapper import (
        evaluate_cia_and_pii_impact, map_finding_to_control, map_finding_to_risk_category)
    from src.backend.vapt.parsers.finding_schema import Finding as ParsedFinding
    auth_user = _require_auth(request)
    if not _MANUAL_IMPORT_TOKEN_RE.match(req.token or ""):
        raise HTTPException(status_code=400, detail="Unknown import.")
    db = SessionLocal()
    try:
        with force_master():
            report = _manual_import_session(db, req.session_id, auth_user)
            folder = _manual_imports_dir(report.id)
            path = os.path.join(folder, f"{req.token}.json")
            if not os.path.exists(path):
                raise HTTPException(status_code=404, detail="This import was already merged or has expired: import the file again.")
            with open(path, encoding="utf-8") as fh:
                pending = json.load(fh)
            if pending.get("session_id") != req.session_id:
                raise HTTPException(status_code=400, detail="This import belongs to another session.")
            found = pending.get("findings") or []
            include = sorted({i for i in (req.include or []) if isinstance(i, int) and 0 <= i < len(found)})
            if not include:
                raise HTTPException(status_code=400, detail="Tick at least one vulnerability to merge.")
            user = (auth_user or {}).get("username", "")
            existing = _session_finding_keys(db, report)
            latest = max((int(r["round"]) for r in _rt.load_rounds(getattr(report, "vapt_rounds_json", None))), default=1)
            added, skipped, shots = [], 0, 0
            file_instances = _file_instances(found)
            for i in include:
                f = found[i]
                key = _mr.finding_key(f["title"], f["target"])
                if _already_held(existing, key, f, file_instances):
                    skipped += 1
                    continue
                _hold(existing, key, f.get("description"))
                pf = ParsedFinding(
                    title=f["title"], severity=f["severity"], severity_score=f.get("score"),
                    cvss_vector=f.get("vector") or None, cve_list=list(f.get("refs") or []),
                    target=f.get("target") or "", description=f.get("description") or "",
                    remediation=f.get("recommendation") or "", evidence=f.get("poc") or "",
                    source_tool="Manual entry", report_status="Closed" if f.get("status") == "Closed" else "",
                    severity_source=f.get("severity_source") or "")
                # Classified as a scanned finding is (control, risk category,
                # CIA impact), for the template's own fields; no text is added.
                pf.control_id = map_finding_to_control(pf)
                pf.category = map_finding_to_risk_category(pf)
                pf.cia_impact, pf.is_pii_exposed = evaluate_cia_and_pii_impact(pf)
                row = _manual_vapt_row(report, pf, user, f"Manual entry ({pending.get('file') or 'report'})",
                                       fill_description=False)
                db.add(row)
                db.flush()
                entries = []
                for s in f.get("screenshots") or []:
                    src = os.path.join(folder, os.path.basename(s.get("file") or ""))
                    if not os.path.exists(src):
                        continue
                    with open(src, "rb") as fh:
                        entries.append(_snap.store(report.id, row.id, fh.read(), s.get("ext") or "png",
                                                   s.get("description") or "", source="report",
                                                   source_file=pending.get("file") or "", added_by=user,
                                                   round_no=latest))
                if entries:
                    row.poc_snapshots = _snap.dump(entries)
                    shots += len(entries)
                added.append(row.control_name)
            if added:
                report.status = "Pending Review"
            db.commit()
            _drop_manual_import(folder, req.token)
            summary_dropped = bool(added) and _drop_stale_summary(report, latest)
            log_system_event("FINDINGS_IMPORTED", "INFO",
                             f"{len(added)} manual vulnerabilit{'y' if len(added) == 1 else 'ies'} merged from "
                             f"{pending.get('file')} ({skipped} already in the session)",
                             session_id=req.session_id, actor=user or "Auditor")
            return {"success": True, "added": len(added), "skipped": skipped, "screenshots": shots,
                    "summary_dropped": summary_dropped}
    finally:
        db.close()


@router.delete("/findings/manual-import/{token}")
def api_manual_import_discard(token: str, request: Request, session_id: str = Query(...)):
    """Forgets a previewed import the auditor closed without merging."""
    auth_user = _require_auth(request)
    if not _MANUAL_IMPORT_TOKEN_RE.match(token or ""):
        raise HTTPException(status_code=400, detail="Unknown import.")
    db = SessionLocal()
    try:
        with force_master():
            report = _manual_import_session(db, session_id, auth_user, running_check=False)
            _drop_manual_import(_manual_imports_dir(report.id), token)
            return {"success": True}
    finally:
        db.close()


class ManualVulnerabilityRequest(BaseModel):
    session_id: str
    title: str
    severity: str
    target: str = ""
    severity_score: Optional[float] = None
    cvss_vector: str = ""
    cve_refs: str = ""
    description: str = ""
    proof_of_concept: str = ""
    recommendation: str = ""
    remediation_actionable: str = ""


@router.post("/findings/manual")
def api_add_manual_vulnerability(req: ManualVulnerabilityRequest, request: Request):
    """A vulnerability the auditor adds by hand to a VAPT session, on the same
    template as a scanned one: control, risk category and CIA impact are
    derived from what is written, exactly as for a scanner's finding."""
    from src.backend.vapt.parsers.control_mapper import map_findings_list
    from src.backend.vapt.parsers.finding_schema import Finding as ParsedFinding
    auth_user = _require_auth(request)
    title = _vapt_text(req.title, "Title", 300)
    if len(title) < 3:
        raise HTTPException(status_code=400, detail="Give the vulnerability a title.")
    if str(req.severity or "").strip().upper() not in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "INFORMATIONAL"):
        raise HTTPException(status_code=400, detail="Severity is Critical, High, Medium, Low or Informational.")
    score = req.severity_score
    if score is not None and not (0.0 <= float(score) <= 10.0):
        raise HTTPException(status_code=400, detail="A CVSS score is between 0.0 and 10.0.")
    refs = [r.strip().upper() for r in re.split(r"[,;\s]+", req.cve_refs or "") if re.match(r"^(CVE|CWE)-\d", r.strip(), re.I)]
    target = _vapt_text(req.target, "Target host", 500)
    db = SessionLocal()
    try:
        with force_master():
            report = db.query(AuditReport).filter(AuditReport.session_id == req.session_id).first()
            if not report:
                raise HTTPException(status_code=404, detail="Audit session not found.")
            _assert_session_access(db, report, auth_user)
            if not _is_vapt_only(report):
                raise HTTPException(status_code=400, detail="Vulnerabilities are added to VAPT sessions.")
            pf = ParsedFinding(title=title, severity=req.severity, severity_score=score,
                               cvss_vector=(req.cvss_vector or "").strip() or None, cve_list=refs, target=target,
                               description=_vapt_text(req.description, "Description", 8000),
                               remediation=_vapt_text(req.recommendation, "Recommendation", 8000),
                               evidence=_vapt_text(req.proof_of_concept, "Proof of concept", 20000),
                               source_tool="Manual entry",
                               remediation_actionable=_vapt_text(req.remediation_actionable, "Developer steps", 8000))
            map_findings_list([pf])
            user = (auth_user or {}).get("username", "")
            row = _manual_vapt_row(report, pf, user, "Manual entry")
            db.add(row)
            report.status = "Pending Review"
            db.commit()
            from src.backend.vapt import retest as _rt
            latest = max((int(r["round"]) for r in _rt.load_rounds(getattr(report, "vapt_rounds_json", None))), default=1)
            summary_dropped = _drop_stale_summary(report, latest)
            log_system_event("FINDING_ADDED", "INFO", f"Vulnerability added by hand: {title}",
                             session_id=req.session_id, actor=user or "Auditor")
            return {"success": True, "finding_id": row.id, "control_id": row.control_id,
                    "summary_dropped": summary_dropped}
    finally:
        db.close()


class RestoreToLatestRequest(BaseModel):
    from_round: int
    status: str


@router.post("/findings/{finding_id}/restore-to-latest")
def api_restore_finding_to_latest(finding_id: int, req: RestoreToLatestRequest, request: Request):
    """Undo, from an older VAPT version, a rejection the later versions kept.

    An older version is shown read only, and a finding rejected there and found
    again unchanged stays out of every later version (vapt/retest.compare, step
    4) -- there was no way back from the version where the decision was made.
    This puts the finding back into the latest version, open for review and
    marked with where it came from, and lifts the session's memory of the
    rejection (the normal update path) so later versions do not keep it out.

    The older versions keep showing it as rejected then, with the reason, the
    comment and who decided: those live on the finding and the update clears
    them, so they are copied into the earlier versions' history first.
    """
    from src.backend.shared.finding_status import is_thrown_out as _thrown_out
    from src.backend.vapt import retest as _rt
    auth_user = _require_auth(request)
    if _thrown_out(req.status):
        raise HTTPException(status_code=400, detail="Restore needs the status the finding returns to, not a rejection.")

    def _history(row):
        try:
            h = json.loads(row.retest_history or "[]")
        except (TypeError, ValueError):
            h = []
        return [e for e in h if isinstance(e, dict)] if isinstance(h, list) else []

    db = SessionLocal()
    try:
        with force_master():
            finding = db.query(Finding).filter(Finding.id == finding_id).first()
            if not finding:
                raise HTTPException(status_code=404, detail="Finding not found.")
            report = db.query(AuditReport).filter(AuditReport.id == finding.report_id).first()
            if not report:
                raise HTTPException(status_code=404, detail="Session not found.")
            _assert_session_access(db, report, auth_user)
            _assert_session_not_running(report.session_id, "restore a finding")
            rounds = _rt.load_rounds(getattr(report, "vapt_rounds_json", None))
            latest = max((int(r["round"]) for r in rounds), default=1)
            k = int(req.from_round)
            if not 1 <= k < latest:
                raise HTTPException(status_code=400, detail=(
                    f"v{k} is not an earlier version of this session (the latest is v{latest})."))
            if not _thrown_out(finding.status):
                raise HTTPException(status_code=409, detail=(
                    f"This finding is not rejected any more: it is already in v{latest}."))
            decision = {"status": finding.status, "reason": finding.reject_reason or "",
                        "comment": finding.review_note or "", "by": finding.verified_by or "",
                        "on": finding.verified_date.strftime("%d %b %Y") if finding.verified_date else ""}

            # The earlier versions keep the decision as it was.
            history = _history(finding)
            if not any(int(e.get("round") or 0) < latest for e in history):
                history.insert(0, {"round": int(finding.first_round or 1), "state": _rt.FOUND,
                                   "status": finding.status, "date": ""})
            for e in history:
                if int(e.get("round") or 0) < latest and _thrown_out(e.get("status")) and not e.get("decision"):
                    e["decision"] = decision
            finding.retest_history = json.dumps(history)
            db.commit()
            session_id = report.session_id
    finally:
        db.close()

    # The status change itself, exactly as Restore in the latest version makes
    # it: the reason and comment cleared, who and when recorded, the knowledge
    # loop told, and the session's memory of the rejection lifted.
    api_update_finding(finding_id, UpdateFindingRequest(status=req.status), request)

    db = SessionLocal()
    try:
        with force_master():
            finding = db.query(Finding).filter(Finding.id == finding_id).first()
            history = _history(finding)
            entry = next((e for e in history if int(e.get("round") or 0) == latest), None)
            if entry is None:
                entry = {"round": latest, "state": "restored", "date": _rt.today()}
                history.append(entry)
            entry["status"] = req.status
            entry["restored_from"] = dict(decision, round=k,
                                          restored_by=(auth_user or {}).get("username") or "",
                                          restored_on=datetime.now(timezone.utc).strftime("%d %b %Y"))
            finding.retest_history = json.dumps(history)
            # Back in the latest version for the auditor to look at again.
            finding.requires_human_review = True
            db.commit()
        log_system_event("FINDING_RESTORED", "INFO",
                         f"Finding #{finding_id} rejected in v{k} restored into v{latest} as {req.status}",
                         session_id=session_id, actor=(auth_user or {}).get("username"))
        return {"success": True, "latest": latest, "status": req.status}
    finally:
        db.close()


@router.put("/findings/{finding_id}")
def api_update_finding(finding_id: int, req: UpdateFindingRequest, request: Request):
    """Updates a finding's status/content. finding_id is a small sequential
    integer, not a random UUID -- trivially enumerable -- so ownership must be
    checked explicitly here, unlike session_id-keyed endpoints where the ID
    itself is at least unguessable.
    """
    auth_user = _require_auth(request)
    db = SessionLocal()
    try:
        with force_master():
            finding = db.query(Finding).filter(Finding.id == finding_id).first()
            if not finding:
                raise HTTPException(status_code=404, detail="Finding not found.")
            report = db.query(AuditReport).filter(AuditReport.id == finding.report_id).first()
            if report:
                _assert_session_access(db, report, auth_user)

            _previous_final_result = finding.final_result
            _previous_status = finding.status
            # Why it was thrown out, from the Reject window -- or nothing, once the
            # finding is anything but thrown out (restored, accepted, edited).
            from src.backend.shared.finding_status import is_thrown_out as _thrown_out, normalise_reject_reason
            try:
                _reject_reason = normalise_reject_reason(req.reject_reason)
            except ValueError as _rr_err:
                raise HTTPException(status_code=400, detail=str(_rr_err))
            finding.status = req.status
            if _thrown_out(req.status):
                if _reject_reason:
                    finding.reject_reason = _reject_reason
            else:
                finding.reject_reason = None
            # Derive final_result from the incoming status so the DB stays in sync
            # with what the auditor chose in the UI.  validator.py uses the exact
            # values "COMPLIANT" and "NON_COMPLIANT" — mirror that here.
            derived_final_result = _derive_final_result(req.status, _previous_final_result)
            finding.final_result = derived_final_result

            # NIST Severity rule (single source of truth = final_result):
            #   COMPLIANT  → severity = "N/A"  (no actionable risk)
            #   NON_COMPLIANT → keep the P-scale severity sent by the auditor
            if derived_final_result == "COMPLIANT":
                finding.severity = "N/A"
            elif req.severity is not None:
                # BUG-05 FIX: use `is not None` so auditor can clear a field by sending ""
                # (previously `if req.field:` treated "" as falsy and silently kept old value)
                from src.backend.vapt.severities import normalise as _sev_band
                if _sev_band(req.severity) != _sev_band(finding.severity):
                    # The auditor's severity now, not the tool's: out of "Others".
                    finding.severity_source = ""
                finding.severity = req.severity
            if req.description is not None: finding.description = req.description
            if req.evidence_snippet is not None: finding.evidence_snippet = req.evidence_snippet
            if req.recommendation is not None: finding.recommendation = req.recommendation
            if req.reasoning is not None: finding.reasoning = req.reasoning
            if req.business_impact is not None: finding.business_impact = req.business_impact
            if req.policy_present is not None: finding.policy_present = req.policy_present
            if req.evidence_present is not None: finding.evidence_present = req.evidence_present
            if req.source_files is not None: finding.source_files = req.source_files

            # Policy vs Evidence split (RAG accuracy overhaul, Phase 5/6/7) -- manual overrides.
            # Same BUG-05 FIX pattern as severity above, applied to these 8 sibling
            # fields: `if req.field:` treated "" as falsy and silently kept the old
            # value, so an auditor could never clear these to empty. final_result
            # in particular can still deliberately diverge from the status-derived
            # derived_final_result set earlier in this function when the auditor
            # explicitly sends a value (including "" to clear it back).
            if req.policy_status is not None: finding.policy_status = req.policy_status
            if req.policy_assessment is not None: finding.policy_assessment = req.policy_assessment
            if req.policy_name is not None: finding.policy_name = req.policy_name
            if req.policy_version is not None: finding.policy_version = req.policy_version
            if req.policy_clause is not None: finding.policy_clause = req.policy_clause
            if req.policy_effective_date is not None: finding.policy_effective_date = req.policy_effective_date
            if req.policy_review_date is not None: finding.policy_review_date = req.policy_review_date
            if req.policy_expiry_date is not None: finding.policy_expiry_date = req.policy_expiry_date
            if req.policy_validity is not None: finding.policy_validity = req.policy_validity
            if req.policy_finding is not None: finding.policy_finding = req.policy_finding
            if req.policy_gap is not None: finding.policy_gap = req.policy_gap
            if req.evidence_status is not None: finding.evidence_status = req.evidence_status
            if req.evidence_assessment is not None: finding.evidence_assessment = req.evidence_assessment
            if req.evidence_date is not None: finding.evidence_date = req.evidence_date
            if req.evidence_freshness is not None: finding.evidence_freshness = req.evidence_freshness
            if req.evidence_finding is not None: finding.evidence_finding = req.evidence_finding
            if req.evidence_gap is not None: finding.evidence_gap = req.evidence_gap
            if req.evidence_relevance is not None: finding.evidence_relevance = req.evidence_relevance
            if req.final_result is not None: finding.final_result = req.final_result
            if req.final_reason is not None: finding.final_reason = req.final_reason
            # Custom heading override (VAPT + ISO): auditor-set title for UI and exported reports
            if req.custom_heading is not None: finding.custom_heading = req.custom_heading
            # The fields the auditor added (Modify -> Add field); [] removes them.
            if req.custom_fields is not None:
                finding.custom_fields = json.dumps(req.custom_fields) if req.custom_fields else None
            # VAPT scanner fields, as the auditor corrected them. "" clears one.
            for _col in ("target", "source_tool", "confidence", "cvss_vector", "cve_refs",
                         "category", "cia_impact", "remediation_actionable"):
                _val = getattr(req, _col)
                if _val is not None:
                    setattr(finding, _col, _val or None)
            if req.severity_score is not None:
                _score = float(req.severity_score) if req.severity_score else 0.0
                # A vector with no score: the score is the vector's (FIRST's
                # formula), as the parsers compute it.
                if not _score and finding.cvss_vector:
                    from src.backend.vapt.parsers.finding_schema import _calculate_cvss_score
                    _score = _calculate_cvss_score(finding.cvss_vector) or 0.0
                finding.severity_score = _score

            # A PQC finding's quantum status and risk follow the auditor's call: a
            # Compliant finding is not counted as vulnerable by the reports, and a
            # risk score is its severity times its impact.
            if report and _is_pqc(report) and (finding.quantum_status or ""):
                from src.backend.vapt.parsers.control_mapper import compute_pqc_risk_score
                from src.backend.shared.finding_status import normalise_status as _norm_status
                _new_status = _norm_status(req.status)
                if _new_status == "INFORMATIONAL":
                    finding.quantum_status = "SAFE"
                    finding.risk_score, finding.risk_band = None, ""
                elif _new_status in ("NON_COMPLIANT", "NON COMPLIANT"):
                    if str(finding.quantum_status).upper() == "SAFE":
                        finding.quantum_status = "VULNERABLE"
                    finding.risk_score, finding.risk_band = compute_pqc_risk_score(finding)

            # Explicitly mark as reviewed and saved to Shakthi DB
            finding.is_saved_to_shakthi = True
            finding.human_verified = True
            # Who made this decision and when -- shown with a rejection, and
            # with the version a later scan compares against.
            finding.verified_by = ((auth_user or {}).get("username") or "")[:100] or None
            finding.verified_date = datetime.now(timezone.utc).replace(tzinfo=None)
            
            # Record auditor comments in database if comment is updated
            if req.comment is not None:
                finding.review_note = req.comment
            elif _thrown_out(_previous_status) and not _thrown_out(req.status):
                # The note was the rejection's comment (or a carried-forward
                # decision); restoring the finding takes it away too, so it is not
                # recorded as the comment of whatever the auditor does next.
                finding.review_note = None
                
            # Log to AuditorFeedback to prevent false positives from recurring.
            # get_auditor_feedback_few_shot() later injects evidence_snippet/finding/
            # auditor_comments verbatim into OTHER auditors' generation prompts (see
            # src/backend/iso/feedback.py) -- redact known PII patterns (email/IP/phone)
            # before it's ever written, not just at report-export time. This is a
            # partial mitigation: it won't catch names or account numbers (that needs
            # real NER, not regex), but it closes the structured-PII leak now.
            _redacted_evidence = redact_pii(finding.evidence_snippet, ip_style="redact")
            _redacted_finding = redact_pii(finding.description, ip_style="redact")
            _redacted_comment = redact_pii(req.comment or finding.review_note or "", ip_style="redact")
            # The feedback row is written inside its own SAVEPOINT. It is the
            # knowledge loop's record of this decision, and it shared the finding
            # update's transaction -- so any failure writing it (a schema that has
            # not been migrated yet, a constraint, a driver error) rolled back the
            # auditor's actual edit along with it, and the save answered 500. The
            # learning log is secondary to the thing the auditor asked for; it may
            # be lost, the edit may not.
            try:
                with db.begin_nested():
                    # Restore undoes a rejection, and with it what the loop learned
                    # from it: a rejection made by mistake would otherwise go on
                    # steering every later audit of this control. Undoing teaches
                    # nothing new either, so nothing is written for it.
                    _undoing_reject = _thrown_out(_previous_status) and not _thrown_out(req.status)
                    _fb_session = (report.session_id if report else None) or None
                    if _undoing_reject:
                        _undo = db.query(AuditorFeedback).filter(
                            AuditorFeedback.control_id == finding.control_id,
                            AuditorFeedback.session_id == _fb_session)
                        # A framework audit has one finding per control, so the
                        # rejection undone is the control's -- also when a rerun
                        # carried it forward onto a finding worded differently.
                        # A VAPT control holds many findings: match the finding.
                        if not report or _session_is_technical(report.framework, []):
                            _undo = _undo.filter(AuditorFeedback.finding == _redacted_finding)
                        for _old in _undo.all():
                            if _thrown_out(_old.corrected_status):
                                db.delete(_old)
                    dup = _undoing_reject or db.query(AuditorFeedback).filter(
                        AuditorFeedback.control_id == finding.control_id,
                        AuditorFeedback.session_id == _fb_session,
                        AuditorFeedback.evidence_snippet == _redacted_evidence,
                        AuditorFeedback.corrected_status == req.status,
                        AuditorFeedback.finding == _redacted_finding,
                        AuditorFeedback.reject_reason == (finding.reject_reason if _thrown_out(req.status) else None),
                        AuditorFeedback.auditor_comments == _redacted_comment
                    ).first()
                    if not dup:
                        db.add(AuditorFeedback(
                            control_id=finding.control_id,
                            evidence_snippet=_redacted_evidence,
                            corrected_status=req.status,
                            # The verdict the action resolved to. "Accepted"
                            # affirms the verdict rather than naming one, so
                            # without this the loop cannot tell a confirmed pass
                            # from a confirmed failure.
                            final_verdict=derived_final_result,
                            finding=_redacted_finding,
                            recommendation=finding.recommendation,
                            auditor_comments=_redacted_comment,
                            # Why it was rejected, shown on the card of a later
                            # result of this control in the session.
                            reject_reason=finding.reject_reason if _thrown_out(req.status) else None,
                            # The loop is per session: used by this session only.
                            session_id=_fb_session
                        ))
                        db.flush()   # surface an INSERT error inside the savepoint
            except Exception as _fb_err:
                print(f"[UPDATE FINDING] Finding #{finding_id} saved; its knowledge-loop "
                      f"feedback row was not: {_fb_err}", flush=True)

            # The session's memory: remember a thrown-out finding for the
            # session's later runs -- a VAPT session's rescans and retest
            # versions, an ISO / NIST / SOC 2 session's reruns -- or forget it
            # when the auditor restores or changes it. Same savepoint reasoning
            # as the feedback row: this is a memory aid, never a reason to lose
            # the edit. See src/backend/vapt/dismissed.py.
            if report and report.session_id:
                try:
                    from src.backend.vapt import dismissed as _supp
                    _technical = _session_is_technical(report.framework, [])
                    _mem_key = (finding.dedup_key if _technical else
                                _supp.control_key(finding.control_id, finding.final_result, finding.control_name))
                    if _mem_key:
                        with db.begin_nested():
                            if _supp.is_thrown_out(req.status):
                                _supp.record(db, _mem_key, req.status,
                                             title=finding.control_name or "",
                                             decided_by=(auth_user or {}).get("username", ""),
                                             source_session=report.session_id,
                                             reason=finding.reject_reason or "",
                                             comment=finding.review_note or "")
                            elif _technical:
                                _supp.clear(db, _mem_key, report.session_id)
                            else:
                                _supp.clear_control(db, finding.control_id, report.session_id)
                            db.flush()
                except Exception as _supp_err:
                    print(f"[UPDATE FINDING] Finding #{finding_id} saved; the session's "
                          f"memory of it was not updated: {_supp_err}", flush=True)

            db.commit()
            log_system_event("FINDING_UPDATED", "INFO", f"Finding #{finding_id} updated to '{req.status}' (control: {finding.control_id})", session_id=str(finding.report_id))
            return {"success": True, "message": "Finding successfully updated and saved to Shakthi DB."}
    except HTTPException:
        raise
    except Exception as e:
        print(f"[UPDATE FINDING ERROR] finding_id={finding_id} | {e}", flush=True)
        raise HTTPException(status_code=500, detail="Database update failed. Please try again.")
    finally:
        db.close()

@router.put("/findings/commit-session/{session_id}")
def api_commit_session_findings(session_id: str, request: Request, force: bool = False, auditor_user: str = "Lead Auditor"):
    """Commits and finalizes all findings for a session into Shakthi DB, with unreviewed controls warning & admin logging."""
    auth_user = _require_auth(request)
    db = SessionLocal()
    is_force = bool(force) or str(force).lower() in ('true', '1')
    try:
        from src.database.db import AdminAuditLog
        with force_master():
            report = get_or_create_audit_report(db, session_id, username=auditor_user)
            _assert_session_access(db, report, auth_user)

            all_findings = db.query(Finding).filter(Finding.report_id == report.id).all()
            # Exclude INFO severity items so count matches the 258 actionable findings in UI
            findings = [f for f in all_findings if 'INFO' not in str(f.severity).upper() and 'INFO' not in str(f.status).upper()]
            if not findings:
                findings = all_findings

            # Per finding, from the flags the finding-edit endpoint sets when an
            # auditor acts on it (Accept / Modify / Reject all mark it
            # human_verified and is_saved_to_shakthi).
            #
            # There used to be a second line here: if nothing came out unreviewed
            # AND report.status was not yet "Reviewed & Finalized", it replaced
            # the empty list with EVERY finding. report.status only becomes
            # "Reviewed & Finalized" at the end of this very function, so on the
            # first commit of a session it was never set -- which made the
            # warning unavoidable no matter how carefully the auditor had
            # reviewed. An auditor who accepted every control was still told
            # none had been reviewed, and the only way past it was "Force Accept
            # & Save All", which writes a FORCE_ACCEPT_UNREVIEWED_CONTROLS entry
            # into the Admin Audit Log against them. The flags are the record of
            # review; the report status is the result of committing, not a
            # precondition for it.
            unreviewed = [f for f in findings if not bool(f.human_verified) or not bool(f.is_saved_to_shakthi)]

            # If there are unreviewed controls and auditor hasn't forced acceptance, trigger warning response!
            if unreviewed and not is_force:
                # An ISO control_id already carries the control name ("8.17 Clock
                # Synchronization — ..."), so joining the two printed it twice.
                unreviewed_controls = [_finding_label(f) for f in unreviewed]
                return {
                    "success": False,
                    "requires_confirmation": True,
                    "unreviewed_count": len(unreviewed),
                    "unreviewed_controls": unreviewed_controls,
                    "message": f"Warning: {len(unreviewed)} control(s) have not been reviewed/saved to Shakthi DB yet."
                }
                
            # If auditor forces acceptance of unreviewed controls, log to Admin Audit Log!
            if is_force and (unreviewed or report.status != "Reviewed & Finalized"):
                unreviewed_control_ids = [f.control_id for f in (unreviewed if unreviewed else findings)]
                db.add(AdminAuditLog(
                    auditor_user=auditor_user,
                    session_id=session_id,
                    action="FORCE_ACCEPT_UNREVIEWED_CONTROLS",
                    unreviewed_controls=json.dumps(unreviewed_control_ids[:50]),
                    details=f"Auditor forcibly accepted and committed session {session_id[:8]} with {len(unreviewed_control_ids)} unreviewed control(s): {', '.join(unreviewed_control_ids[:10])}"
                ))

                
            # Mark all findings (including info) as saved and verified in Shakthi DB
            for f in all_findings:
                f.is_saved_to_shakthi = True
                f.human_verified = True
                
            report.status = "Reviewed & Finalized"
            
            # Recalculate Compliance Score
            total_ctrls = len(findings)
            # The recorded verdict, not the auditor's action. This counted
            # "ACCEPTED" as a pass -- the same mistake as the finding card's
            # counter -- so accepting a non-compliance raised the session's
            # stored compliance score. src/backend/shared/finding_status.py owns this
            # vocabulary; final_result is what it resolves to.
            compliant_count = sum(
                1 for f in findings
                if (str(f.final_result or "").strip().upper() or
                    _derive_final_result(f.status, None)) == "COMPLIANT")
            score_pct = int((compliant_count / total_ctrls) * 100) if total_ctrls > 0 else 0
            
            score_row = db.query(ComplianceScore).filter(ComplianceScore.report_id == report.id).first()
            if score_row:
                score_row.score_percent = score_pct
            else:
                db.add(ComplianceScore(
                    report_id=report.id,
                    framework=report.framework or "ISO 27001",
                    score_percent=score_pct
                ))

            # A scan has no compliance score: "Compliance Score: 0%" read as a
            # failed audit. It is reported by what is still open.
            _fw_u = str(report.framework or "").upper()
            if "PQC" in _fw_u:
                # A PQC scan grades each algorithm, as its report does: every one it
                # holds (its quantum-safe ones are not in `findings`, which leaves INFO
                # out), and a closed one is not a current risk.
                from src.backend.reports.export import _vapt_is_closed, _excluded_from_report
                _held = [f for f in all_findings if not _excluded_from_report({"status": f.status})]
                _closed_q = [f for f in _held if _vapt_is_closed({"status": f.status, "final_result": f.final_result})]
                _qs = [str(f.quantum_status or "").strip().upper() for f in _held if f not in _closed_q]
                _commit_msg = (f"Successfully committed {len(_held)} finding(s) to Shakthi DB "
                               f"({_qs.count('VULNERABLE')} quantum-vulnerable, {_qs.count('WEAK')} weak, "
                               f"{_qs.count('SAFE')} compliant"
                               + (f", {len(_closed_q)} closed" if _closed_q else "") + ").")
            elif "VAPT" in _fw_u:
                from src.backend.reports.export import _vapt_is_closed
                _closed_n = sum(1 for f in findings if _vapt_is_closed({"status": f.status, "final_result": f.final_result}))
                _commit_msg = (f"Successfully committed {total_ctrls} finding(s) to Shakthi DB "
                               f"({total_ctrls - _closed_n} open, {_closed_n} closed).")
            else:
                _commit_msg = f"Successfully committed {total_ctrls} audit record(s) to Shakthi DB (Compliance Score: {score_pct}%)."
            # A scan's logs say it the same way: the admin log showed "Compliance
            # Score: 0%" for every scan too. Every other framework's are unchanged.
            if "PQC" in _fw_u or "VAPT" in _fw_u:
                _summary = _commit_msg[len("Successfully committed "):].rstrip(".")
                _log_details = f"Committed {_summary}."
                _event_txt = f"{'Force-committed' if is_force else 'Committed'} {_summary}, Unreviewed: {len(unreviewed)}"
            else:
                _log_details = f"Committed {total_ctrls} audit record(s) to Shakthi DB (Compliance Score: {score_pct}%)."
                _event_txt = (f"{'Force-committed' if is_force else 'Committed'} {total_ctrls} findings to Shakthi DB "
                              f"(Compliance: {score_pct}%, Unreviewed: {len(unreviewed)})")
            # Record entry in AdminAuditLog for Privacy-Safe System Log Trail
            db.add(AdminAuditLog(
                auditor_user=auditor_user or "Auditor",
                session_id=session_id,
                action="FORCE_COMMIT" if is_force else "COMMIT_SHAKTHI_DB",
                unreviewed_controls=str(len(unreviewed)) if is_force else "0",
                details=_log_details
            ))

            db.commit()
            _action = "FORCE_COMMIT_SHAKTHI" if is_force else "COMMIT_SHAKTHI"
            _sev = "WARNING" if is_force else "INFO"
            log_system_event(
                _action, _sev,
                _event_txt,
                session_id=session_id, actor=auditor_user
            )
            return {
                "success": True, 
                "message": _commit_msg,
                "status": report.status,
                "score_percent": score_pct,
                "unreviewed_count": len(unreviewed) if not is_force else 0  # BUG-06 FIX: use is_force (resolved bool), not raw `force` param
            }
    except HTTPException:
        raise
    except Exception as e:
        import traceback
        print(f"[COMMIT SESSION EXCEPTION ERROR] {e}\n{traceback.format_exc()}", flush=True)
        raise HTTPException(status_code=500, detail="Commit to Shakthi DB failed. Please try again.")
    finally:
        db.close()

@router.get("/settings/upload-limits")
def api_get_upload_limit_settings(request: Request):
    """Returns the current admin-editable upload limits and system settings. Admin only."""
    user = _require_auth(request)
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Access denied. Admin only.")
    from src.backend.shared.settings import get_all_upload_settings, UPLOAD_SETTINGS, get_effective_device
    values = get_all_upload_settings()
    
    cuda_available = False
    gpu_name = "None"
    try:
        import torch
        cuda_available = torch.cuda.is_available()
        if cuda_available:
            gpu_name = torch.cuda.get_device_name(0)
    except Exception:
        pass

    return {
        "success": True,
        "settings": {
            key: {"value": values[key], "min": bounds[1], "max": bounds[2], "default": bounds[0]}
            for key, bounds in UPLOAD_SETTINGS.items()
        },
        "cuda_info": {
            "cuda_available": cuda_available,
            "gpu_device_name": gpu_name,
            "effective_device": get_effective_device()
        }
    }


@router.put("/settings/upload-limits")
def api_update_upload_limit_settings(request: Request, updates: dict):
    """Updates system settings. Admin only."""
    user = _require_auth(request)
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Access denied. Admin only.")
    from src.backend.shared.settings import set_setting, get_all_upload_settings, UPLOAD_SETTINGS, get_effective_device

    unknown = [k for k in updates if k not in UPLOAD_SETTINGS]
    if unknown:
        raise HTTPException(status_code=400, detail=f"Unknown setting(s): {', '.join(unknown)}")

    try:
        for key, value in updates.items():
            set_setting(key, value, updated_by=user.get("username"))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    log_system_event(
        "SETTINGS_UPDATED", "INFO",
        f"System settings updated: {updates}",
        actor=user.get("username")
    )
    
    cuda_available = False
    gpu_name = "None"
    try:
        import torch
        cuda_available = torch.cuda.is_available()
        if cuda_available:
            gpu_name = torch.cuda.get_device_name(0)
    except Exception:
        pass

    return {
        "success": True,
        "settings": get_all_upload_settings(),
        "cuda_info": {
            "cuda_available": cuda_available,
            "gpu_device_name": gpu_name,
            "effective_device": get_effective_device()
        }
    }


@router.get("/admin-logs")
def api_get_admin_logs(request: Request):
    """Retrieves unified admin audit logs: overrides, auditor feedback/rejections, and system events/errors."""
    user = _require_auth(request)
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Access denied. Admin only.")
    db = SessionLocal()
    try:
        from src.database.db import AdminAuditLog, AuditorFeedback, SystemEvent
        result = []

        # 1. Admin Overrides & Force Commits
        override_logs = db.query(AdminAuditLog).order_by(AdminAuditLog.id.desc()).limit(50).all()
        for l in override_logs:
            result.append({
                "id": f"override-{l.id}",
                "timestamp": l.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC") if l.timestamp else "",
                "auditor_user": l.auditor_user or "Admin",
                "session_id": l.session_id or "N/A",
                "action": l.action or "OVERRIDE",
                "unreviewed_controls": l.unreviewed_controls or "N/A",
                "details": l.details or ""
            })

        # 2. Auditor Feedback & Document Rejections ([✕ Reject])
        feedback_logs = db.query(AuditorFeedback).order_by(AuditorFeedback.id.desc()).limit(50).all()
        for fb in feedback_logs:
            result.append({
                "id": f"feedback-{fb.id}",
                "timestamp": fb.created_at.strftime("%Y-%m-%d %H:%M:%S UTC") if fb.created_at else "",
                "auditor_user": "Auditor",
                "session_id": f"Control {fb.control_id}",
                "action": fb.corrected_status or "FEEDBACK",
                "unreviewed_controls": fb.control_id or "N/A",
                "details": f"{fb.finding or ''} | Comments: {fb.auditor_comments or ''}"
            })

        # 3. System Events, Warnings & Errors
        system_logs = db.query(SystemEvent).order_by(SystemEvent.id.desc()).limit(50).all()
        for se in system_logs:
            result.append({
                "id": f"sys-{se.id}",
                "timestamp": se.created_at.strftime("%Y-%m-%d %H:%M:%S UTC") if se.created_at else "",
                "auditor_user": se.actor or "SYSTEM",
                "session_id": se.session_id or "System",
                "action": f"[{se.severity}] {se.event_type}",
                "unreviewed_controls": se.framework or "N/A",
                "details": se.meta or ""
            })

        # Sort all combined log entries by timestamp descending
        result.sort(key=lambda x: str(x.get("timestamp", "")), reverse=True)
        return {"success": True, "logs": result}
    finally:
        db.close()


@router.get("/benchmark/sessions")
def api_get_benchmark_sessions(request: Request):
    """Retrieves real auditor session telemetry logs recorded during audits.

    Admin-only: this is cross-session telemetry (token usage, file names,
    compliance counts) spanning every auditor's work, not scoped to the
    caller -- previously any authenticated user, including an auditee,
    could read it with a bare _require_auth() check.
    """
    auth_user = _require_auth(request)
    if auth_user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Access denied. Admin only.")
    try:
        from src.backend.ai.tokens import get_all_benchmark_records
        records = get_all_benchmark_records()
        db = SessionLocal()
        try:
            with force_master():
                for r in records:
                    sid = r.get("session_id")
                    if sid and not r.get("auditor_username"):
                        rep = db.query(AuditReport).filter(AuditReport.session_id == sid).first()
                        if rep and rep.created_by:
                            r["auditor_username"] = rep.created_by
                        else:
                            r["auditor_username"] = r.get("folder_name") or "Auditor"
        finally:
            db.close()
        return {"success": True, "count": len(records), "sessions": records}
    except Exception as e:
        return {"success": False, "error": str(e), "sessions": []}


class AggregateSessionsRequest(BaseModel):
    session_ids: Optional[List[str]] = None


@router.post("/benchmark/aggregate")
def api_aggregate_benchmark_sessions(request: Request, body: AggregateSessionsRequest = None):
    """Combines and aggregates metrics across selected real auditor sessions. Admin-only -- see api_get_benchmark_sessions."""
    auth_user = _require_auth(request)
    if auth_user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Access denied. Admin only.")
    try:
        from src.backend.ai.tokens import aggregate_audit_sessions
        sids = body.session_ids if body and body.session_ids else None
        res = aggregate_audit_sessions(sids)
        return {"success": True, "aggregated": res}
    except Exception as e:
        return {"success": False, "error": str(e)}


@router.get("/benchmark/export")
def api_export_benchmark_excel(request: Request):
    """Downloads styled executive Excel benchmark report. Admin-only -- see api_get_benchmark_sessions."""
    auth_user = _require_auth(request)
    if auth_user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Access denied. Admin only.")
    try:
        from fastapi.responses import FileResponse
        from src.backend.ai.tokens import BENCHMARK_EXCEL_PATH, get_all_benchmark_records, generate_excel_benchmark_report
        records = get_all_benchmark_records()
        if records:
            generate_excel_benchmark_report(records, BENCHMARK_EXCEL_PATH)
        if os.path.exists(BENCHMARK_EXCEL_PATH):
            return FileResponse(
                BENCHMARK_EXCEL_PATH,
                filename="Executive_Audit_Token_Benchmark_Report.xlsx",
                media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
            )
        raise HTTPException(status_code=404, detail="Benchmark report not found")
    except Exception:
        raise HTTPException(status_code=500, detail="Failed to generate report. Please try again.")


@router.get("/benchmark/export-pdf")
def api_export_benchmark_pdf(request: Request):
    """Downloads styled executive PDF benchmark report. Admin-only."""
    auth_user = _require_auth(request)
    if auth_user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Access denied. Admin only.")
    try:
        from fastapi.responses import FileResponse
        from src.backend.ai.tokens import get_all_benchmark_records, generate_pdf_benchmark_report
        records = get_all_benchmark_records()
        if not records:
            raise HTTPException(status_code=404, detail="No benchmark data found.")
        pdf_path = "data/audit_token_benchmark.pdf"
        generate_pdf_benchmark_report(records, pdf_path)
        if os.path.exists(pdf_path):
            return FileResponse(
                pdf_path,
                filename="Executive_Audit_Telemetry_Report.pdf",
                media_type="application/pdf"
            )
        raise HTTPException(status_code=404, detail="PDF report generation failed.")
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to generate PDF report: {str(e)}")



# NOTE: Excel scope parsing is handled by /controls/parse-scope-excel (controls.py).
# That is the endpoint the frontend calls. Do NOT add a duplicate here.


@router.post("/deliver")
def api_deliver_report(
    request: Request,
    session_id: str = Form(...),
    auditee_id: str = Form(...),
    username: str = Form("admin")
):
    """Delivers report session to specified auditee account."""
    auth_user = _require_auth(request)
    if auth_user.get("role") not in ("admin", "auditor"):
        raise HTTPException(status_code=403, detail="Access denied. Only auditors/admins can deliver reports.")
    if username != auth_user.get("username") and auth_user.get("role") != "admin":
        username = auth_user.get("username")
    db = SessionLocal()
    try:
        with force_master():
            report = db.query(AuditReport).filter(AuditReport.session_id == session_id).first()
            if not report:
                raise HTTPException(status_code=404, detail="Session not found.")

            auditor_user = db.query(User).filter(User.username == username).first()
            auditor_id = auditor_user.id if auditor_user else None

            # Parse target auditee user safely. Reading this on the master (not a
            # possibly-lagging read replica) matters here specifically -- a newly
            # registered auditee account delivered to immediately afterward could
            # otherwise silently resolve to no user, leaving auditee_id unset while
            # the API still reports success.
            target_user = None
            raw_target = str(auditee_id).strip()
            if raw_target.startswith("auditee:"):
                uname = raw_target.replace("auditee:", "")
                target_user = db.query(User).filter(User.username == uname).first()
            elif raw_target.isdigit():
                target_user = db.query(User).filter(User.id == int(raw_target)).first()
            else:
                target_user = db.query(User).filter(User.username == raw_target).first()

            target_uid = target_user.id if target_user else None

            db.add(AuditRecord(
                report_id=report.id,
                auditor_id=auditor_id,
                status="Sent to Auditee",
                comments=f"Report published to auditee '{target_user.username if target_user else raw_target}'"
            ))
            report.status = "Sent to Auditee"
            if target_uid:
                report.auditee_id = target_uid
            db.commit()
            
        log_system_event("REPORT_DELIVERED", "INFO", f"Report delivered to auditee '{target_user.username if target_user else raw_target}'", session_id=session_id, actor=username)
        return {"success": True, "message": f"Report successfully delivered to auditee '{target_user.username if target_user else raw_target}'."}
    except HTTPException:
        raise
    except Exception as e:
        print(f"[DELIVER ERROR] session={session_id} | {e}", flush=True)
        raise HTTPException(status_code=500, detail="Operation failed. Please try again.")
    finally:
        db.close()

class ResetSessionFindingsRequest(BaseModel):
    session_id: str

@router.post("/reset-session-findings")
def api_reset_session_findings(req: ResetSessionFindingsRequest, request: Request):
    """Purges all unverified draft findings for the given session ID, preserving human-verified / saved findings."""
    auth_user = _require_auth(request)
    db = SessionLocal()
    try:
        with force_master():
            report = db.query(AuditReport).filter(AuditReport.session_id == req.session_id).first()
            if not report:
                raise HTTPException(status_code=404, detail="Session not found.")
            _assert_session_access(db, report, auth_user)

            deleted_count = db.query(Finding).filter(
                Finding.report_id == report.id,
                (Finding.human_verified != True) | (Finding.human_verified.is_(None)),
                (Finding.is_saved_to_shakthi != True) | (Finding.is_saved_to_shakthi.is_(None))
            ).delete(synchronize_session=False)

            db.query(AuditCheckpoint).filter(AuditCheckpoint.session_id == req.session_id).delete(synchronize_session=False)
            db.commit()

            log_system_event("SESSION_FINDINGS_RESET", "INFO", f"Purged {deleted_count} unverified draft finding(s) for session {req.session_id}", session_id=req.session_id)
            return {"success": True, "message": f"Cleared {deleted_count} draft finding(s).", "deleted_count": deleted_count}
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail="Operation failed. Please try again.")
    finally:
        db.close()

@router.delete("/clear-records")
def api_clear_all_records(request: Request):
    """Clears all audit reports, findings, chats, checkpoints, chunks, and logs from database. Admin only."""
    # ── Admin-only protection ──────────────────────────────────────────────────
    from src.backend.api.login import _require_auth
    user = _require_auth(request)
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Access denied. Only admin can wipe all records.")
    # ──────────────────────────────────────────────────────────────────────────
    db = SessionLocal()
    try:
        from src.database.db import AuditorFeedback
        with force_master():
            db.query(Finding).delete()
            db.query(AuditorFeedback).delete()
            db.query(AuditReport).delete()
            db.query(EvidenceFile).delete()
            db.query(AuditRecord).delete()
            db.query(ComplianceScore).delete()
            db.query(ChatMessage).delete()
            db.query(DocumentChunk).delete()
            db.query(AuditCheckpoint).delete()
            db.commit()
        return {"success": True, "message": "All database audit records cleared successfully."}
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail="Wipe failed. Please try again.")
    finally:
        db.close()

@router.get("/feedback/export")
def api_export_feedback(request: Request):
    """Exports all AuditorFeedback records to JSON safely."""
    user = _require_auth(request)
    if user.get("role") not in ("admin", "auditor"):
        raise HTTPException(status_code=403, detail="Access denied. Admin or auditor only.")
    with force_master():
        db = SessionLocal()
        try:
            from src.database.db import AuditorFeedback
            feedbacks = db.query(AuditorFeedback).all()
            data = []
            for fb in feedbacks:
                data.append({
                    "control_id": getattr(fb, "control_id", ""),
                    "evidence_snippet": getattr(fb, "evidence_snippet", ""),
                    "corrected_status": getattr(fb, "corrected_status", ""),
                    "finding": getattr(fb, "finding", ""),
                    "recommendation": getattr(fb, "recommendation", ""),
                    "auditor_comments": getattr(fb, "auditor_comments", ""),
                    # The verdict an action resolved to, and why a finding was
                    # rejected: without them a restored backup teaches less.
                    "final_verdict": getattr(fb, "final_verdict", None) or "",
                    "reject_reason": getattr(fb, "reject_reason", None) or "",
                    # The session the decision was made in: the knowledge loop
                    # uses a record only in its own session.
                    "session_id": getattr(fb, "session_id", None) or ""
                })
            return {"success": True, "feedback": data}
        except Exception as e:
            print(f"[FEEDBACK EXPORT ERROR] {e}", flush=True)
            return {"success": False, "feedback": [], "error": "Failed to export feedback records."}
        finally:
            db.close()

@router.post("/feedback/import")
def api_import_feedback(request: Request, file: UploadFile = File(...)):
    """Imports AuditorFeedback records from an uploaded JSON file.

    These records get quoted verbatim into the generation prompt for every
    future audit of a matching control (see get_auditor_feedback_few_shot in
    src/backend/iso/feedback.py) -- an import file is untrusted input from
    outside this deployment, so without validation a crafted "finding" value
    is a stored prompt-injection vector that persists in the DB and re-injects
    into every real audit from then on. Type/length-checked and PII-redacted
    the same way a live auditor correction is, before it's ever written.
    """
    user = _require_auth(request)
    if user.get("role") not in ("admin", "auditor"):
        raise HTTPException(status_code=403, detail="Access denied. Admin or auditor only.")

    MAX_ITEMS = 500
    MAX_FIELD_LEN = 4000

    def _clean_str(v, max_len):
        if not isinstance(v, str):
            return None
        v = v.strip()
        if not v:
            return None
        return v[:max_len]

    with force_master():
        db = SessionLocal()
        try:
            import json
            MAX_IMPORT_BYTES = 20_000_000  # 500 records x ~4000-char fields is nowhere near this; guards against a memory-exhaustion DoS via a giant upload before json.loads() even runs
            file_bytes = file.file.read(MAX_IMPORT_BYTES + 1)
            if len(file_bytes) > MAX_IMPORT_BYTES:
                raise HTTPException(status_code=400, detail=f"Import file too large (max {MAX_IMPORT_BYTES // 1_000_000}MB).")
            feedbacks_data = json.loads(file_bytes)
            if not isinstance(feedbacks_data, list):
                feedbacks_data = feedbacks_data.get("feedback", [])
            if not isinstance(feedbacks_data, list):
                raise HTTPException(status_code=400, detail="Expected a JSON array of feedback records (or an object with a 'feedback' array).")
            if len(feedbacks_data) > MAX_ITEMS:
                raise HTTPException(status_code=400, detail=f"Too many records in one import ({len(feedbacks_data)}). Please import at most {MAX_ITEMS} at a time.")

            from src.database.db import AuditorFeedback
            imported_count = 0
            skipped_count = 0
            linked_count = 0
            for item in feedbacks_data:
                if not isinstance(item, dict):
                    skipped_count += 1
                    continue

                control_id = _clean_str(item.get("control_id"), 100)
                finding = _clean_str(item.get("finding"), MAX_FIELD_LEN)
                # control_id and finding are the two fields actually injected into
                # future prompts (see knowledge_loop.py) -- required, everything else
                # is supplementary.
                if not control_id or not finding:
                    skipped_count += 1
                    continue

                corrected_status = _clean_str(item.get("corrected_status"), 50) or ""
                evidence_snippet = redact_pii(_clean_str(item.get("evidence_snippet"), MAX_FIELD_LEN) or "", ip_style="redact")
                finding = redact_pii(finding, ip_style="redact")
                recommendation = _clean_str(item.get("recommendation"), MAX_FIELD_LEN) or ""
                auditor_comments = redact_pii(_clean_str(item.get("auditor_comments"), MAX_FIELD_LEN) or "", ip_style="redact")
                final_verdict = (_clean_str(item.get("final_verdict"), 50) or "").upper()
                if final_verdict not in ("COMPLIANT", "NON_COMPLIANT", "CLOSED"):
                    final_verdict = None
                try:
                    from src.backend.shared.finding_status import normalise_reject_reason
                    reject_reason = normalise_reject_reason(_clean_str(item.get("reject_reason"), 50)) or None
                except ValueError:
                    reject_reason = None

                # The knowledge loop is per session: a record teaches only the
                # session it was made in. The backup used to drop the session, so
                # every restored record had none and was never used again. It is
                # relinked when that session exists here, and kept as a record
                # without one when it does not (another appliance's backup).
                session_id = _clean_str(item.get("session_id"), 100)
                if session_id and not db.query(AuditReport.id).filter(AuditReport.session_id == session_id).first():
                    session_id = None

                # Prevent duplication
                dup = db.query(AuditorFeedback).filter(
                    AuditorFeedback.control_id == control_id,
                    AuditorFeedback.evidence_snippet == evidence_snippet,
                    AuditorFeedback.corrected_status == corrected_status,
                    AuditorFeedback.finding == finding,
                    AuditorFeedback.session_id == session_id
                ).first()
                if not dup:
                    db.add(AuditorFeedback(
                        control_id=control_id,
                        evidence_snippet=evidence_snippet,
                        corrected_status=corrected_status,
                        finding=finding,
                        recommendation=recommendation,
                        auditor_comments=auditor_comments,
                        final_verdict=final_verdict,
                        reject_reason=reject_reason,
                        session_id=session_id
                    ))
                    imported_count += 1
                    linked_count += 1 if session_id else 0
                else:
                    skipped_count += 1
            db.commit()
            return {
                "success": True,
                "message": (f"Successfully imported {imported_count} auditor feedback record(s) into knowledge memory "
                            f"({skipped_count} skipped as invalid or duplicate)."
                            + (f" {linked_count} of them belong to a session on this appliance and teach that "
                               f"session again; {imported_count - linked_count} are kept as records only "
                               f"(their session is not here)." if imported_count else "")),
                "linked": linked_count
            }

        except HTTPException:
            raise
        except Exception as e:
            print(f"[FEEDBACK IMPORT ERROR] {e}", flush=True)
            return {"success": False, "detail": "Import failed. Please check the file is valid JSON in the expected format."}
        finally:
            db.close()

@router.get("/chats/sessions")
def api_get_chat_sessions(request: Request, username: Optional[str] = None):
    """Retrieves list of active compliance sessions strictly scoped to the logged-in user.
    `role` used to be accepted here too but was never actually read anywhere in this
    function -- dropped, it was just an unused param echoing the caller's role into
    the URL/access logs for no reason. `username` defaults to the caller's own JWT
    identity when omitted -- the frontend's only call site always passed its own
    username anyway, so there's no need for a normal request to put it in the URL;
    the explicit-override path stays for a caller (e.g. admin tooling) that
    genuinely needs to look up a different user's sessions."""
    auth_user = _require_auth(request)
    if not username or not username.strip():
        username = auth_user.get("username")
    if not username or not username.strip():
        return {"success": True, "sessions": []}
    if username != auth_user.get("username") and auth_user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Access denied.")

    db = SessionLocal()
    try:
        sessions_dict = {}
        user = db.query(User).filter(User.username == username).first()
        user_id = user.id if user else None

        if user_id:
            reports = db.query(AuditReport).filter(
                (AuditReport.created_by == username) | (AuditReport.auditee_id == user_id)
            ).all()
        else:
            reports = db.query(AuditReport).filter(AuditReport.created_by == username).all()

        for r in reports:
            sessions_dict[r.session_id] = {
                "session_id": r.session_id,
                "session_title": r.session_title,
                "created_at": str(r.created_at)
            }
            
        # 2. ChatMessages — scope to the requesting user only, fall back if username column missing
        try:
            if username:
                chats = db.query(ChatMessage).filter(
                    ChatMessage.username == username
                ).order_by(ChatMessage.created_at.desc()).all()
            else:
                chats = []
        except Exception:
            # Fallback: username column may not exist in older DB — query without filter
            try:
                chats = db.query(ChatMessage).order_by(ChatMessage.created_at.desc()).limit(50).all()
            except Exception:
                chats = []

        for c in chats:
            if c.session_id not in sessions_dict:
                sessions_dict[c.session_id] = {
                    "session_id": c.session_id,
                    "session_title": getattr(c, "session_title", None) or "AI Chat Session",
                    "created_at": str(c.created_at)
                }
                    
        # Sort
        sorted_sessions = list(sessions_dict.values())
        sorted_sessions.sort(key=lambda x: x["created_at"], reverse=True)
        return {"success": True, "sessions": sorted_sessions[:12]}
    except Exception as e:
        return {"success": True, "sessions": [], "error": str(e)}
    finally:
        db.close()


@router.get("/chats/history")
def api_get_chat_history(session_id: str, request: Request, username: Optional[str] = None):
    """Retrieves messages for specified chat session — filtered to the requesting user."""
    auth_user = _require_auth(request)
    if username and username != auth_user.get("username") and auth_user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Access denied.")
    db = SessionLocal()
    try:
        with force_master():
            report = db.query(AuditReport).filter(AuditReport.session_id == session_id).first()
        if report:
            _assert_session_access(db, report, auth_user)
        query = db.query(ChatMessage).filter(ChatMessage.session_id == session_id)
        if username:
            # Only show messages that belong to this user OR have no username (legacy rows)
            from sqlalchemy import or_
            query = query.filter(or_(ChatMessage.username == username, ChatMessage.username == None))
        messages = query.order_by(ChatMessage.created_at.asc()).all()
        res = []
        for m in messages:
            res.append({
                "role": m.role,
                "content": _strip_model_thought(m.content) if m.role == "assistant" else m.content,
                "created_at": str(m.created_at)
            })
        return {"success": True, "messages": res}
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=500, detail="Export failed. Please try again.")
    finally:
        db.close()

@router.post("/chats/clear")
def api_clear_chat_session(request: Request, session_id: str = Form(...), username: Optional[str] = Form(None)):
    """Clears only the current user's messages for a session."""
    auth_user = _require_auth(request)
    if username and username != auth_user.get("username") and auth_user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Access denied.")
    db = SessionLocal()
    try:
        with force_master():
            report = db.query(AuditReport).filter(AuditReport.session_id == session_id).first()
            if report:
                _assert_session_access(db, report, auth_user)
            q = db.query(ChatMessage).filter(ChatMessage.session_id == session_id)
            if username:
                from sqlalchemy import or_
                q = q.filter(or_(ChatMessage.username == username, ChatMessage.username == None))
            q.delete(synchronize_session=False)
            db.query(AuditCheckpoint).filter(AuditCheckpoint.session_id == session_id).delete()
            db.commit()
        return {"success": True, "message": "Chat history cleared successfully."}
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=500, detail="Chat clear failed. Please try again.")
    finally:
        db.close()  # BUG-10 FIX: was missing — every chat clear left a DB connection open
# ── COMPANY LOGO MANAGEMENT ENDPOINTS ──────────────────────────────────────

# The ISO report template carries two distinct logo slots -- the auditee's (the
# audited organization, top of the cover page and the running header) and the
# auditor's own firm mark (header, and every non-ISO export). They are uploaded
# and reset independently; "auditor" is the default so the original single-logo
# callers keep working unchanged.
_LOGO_KINDS = {"auditor": "custom_company_logo.png", "auditee": "custom_auditee_logo.png"}


def _logo_asset_path(kind: str) -> str:
    filename = _LOGO_KINDS.get((kind or "auditor").strip().lower())
    if not filename:
        raise HTTPException(status_code=400, detail="Invalid logo kind. Allowed: auditor, auditee")
    assets_dir = _paths.ASSETS_DIR
    os.makedirs(assets_dir, exist_ok=True)
    return os.path.join(assets_dir, filename)


@router.get("/upload-logo")
def api_get_company_logo(request: Request, kind: str = "auditor"):
    """The saved auditor or auditee logo, for the Report Metadata window.

    The window drew its preview only from a file just picked, so after a reload it
    showed the placeholder and no Reset button while every report kept using the
    saved logo: the auditor could neither see the logo in use nor remove it.
    204 (no content) when none is saved; the reports then use the default.
    """
    user = _require_auth(request)
    if user.get("role") not in ("admin", "auditor"):
        raise HTTPException(status_code=403, detail="Access denied. Auditors and admins only.")
    logo_path = _logo_asset_path(kind)
    if not os.path.exists(logo_path):
        # No logo saved is an answer, not a failure: a 404 here showed up as an
        # error in the browser console every time the window opened.
        from fastapi import Response
        return Response(status_code=204)
    from fastapi.responses import FileResponse
    with open(logo_path, "rb") as fh:
        head = fh.read(12)
    # Saved under a .png name whatever was uploaded (PNG, JPG or WEBP).
    media = ("image/jpeg" if head[:3] == b"\xff\xd8\xff"
             else "image/webp" if head[:4] == b"RIFF" and head[8:12] == b"WEBP"
             else "image/png")
    return FileResponse(logo_path, media_type=media, headers={"Cache-Control": "no-store"})


@router.post("/upload-logo")
def api_upload_company_logo(request: Request, file: UploadFile = File(...), kind: str = "auditor"):
    """Saves a custom auditor or auditee logo for PDF/Word report exports."""
    user = _require_auth(request)
    # Auditors own the report, so they own its branding. This was admin-only while
    # the Report Metadata form that drives it is shown to auditors -- so an auditor
    # uploading a logo got a 403 they never saw (the preview is rendered locally by
    # FileReader and updates regardless), and the export silently kept the default
    # logo. Auditees are still excluded: they upload evidence, they do not brand
    # the auditor's report.
    if user.get("role") not in ("admin", "auditor"):
        raise HTTPException(status_code=403, detail="Access denied. Auditors and admins only.")
    try:
        ext = os.path.splitext(file.filename)[1].lower() or ".png"
        # SVG intentionally excluded: it's XML and can embed <script>/event-handler
        # payloads -- a stored-script risk if this file is ever served or opened
        # directly rather than always rendered inside a sandboxing <img> tag.
        if ext not in (".png", ".jpg", ".jpeg", ".webp"):
            raise HTTPException(status_code=400, detail="Invalid image format. Allowed: PNG, JPG, WEBP")

        raw_bytes = file.file.read()

        # This path previously wrote the upload straight to disk with no scan at
        # all -- run the same structural check (magic bytes / embedded dangerous
        # content) used for evidence uploads before it's ever saved as an asset.
        from src.backend.security.upload_check import scan_document
        is_clean, reason = scan_document(file.filename, raw_bytes, "")
        if not is_clean:
            raise HTTPException(status_code=400, detail=f"File rejected by security scan: {reason}")

        logo_path = _logo_asset_path(kind)

        with open(logo_path, "wb") as f:
            f.write(raw_bytes)

        return {"success": True, "message": f"{kind.title()} logo uploaded successfully", "logo_path": logo_path}
    except HTTPException:
        raise
    except Exception as e:
        print(f"[LOGO UPLOAD ERROR] {e}", flush=True)
        raise HTTPException(status_code=500, detail="Logo upload failed. Please try again.")

@router.delete("/upload-logo")
def api_reset_company_logo(request: Request, kind: str = "auditor"):
    """Resets the auditor or auditee logo back to the default template logo."""
    user = _require_auth(request)
    # Matches the upload gate above -- an auditor who can set the logo must be able
    # to clear it, or the Reset button in the Report Metadata form is dead for them.
    if user.get("role") not in ("admin", "auditor"):
        raise HTTPException(status_code=403, detail="Access denied. Auditors and admins only.")
    try:
        logo_path = _logo_asset_path(kind)
        if os.path.exists(logo_path):
            os.remove(logo_path)
        return {"success": True, "message": "Reset to default template logo"}
    except HTTPException:
        # An unknown logo kind is a 400 from _logo_asset_path -- without this it
        # would be swallowed and reported as a server error.
        raise
    except Exception:
        raise HTTPException(status_code=500, detail="Reset logo failed. Please try again.")


_REPORT_BRANDING_FIELDS = (
    "brand_firm", "brand_auditor", "brand_reviewer", "brand_approver", "brand_docid", "brand_client",
    "auditor_firm", "auditor_lead", "auditor_reviewer", "auditor_approver", "document_id", "client_contact",
    # Address/phone/mobile/report-date/order-reference: the DOCX master
    # template (report_exporter.py's _export_iso_template_docx) bakes in one
    # real past customer's real office address and phone numbers on its cover
    # page, and never substituted them -- every exported report shipped that
    # firm's real contact details regardless of which auditor name was set
    # above them. These let an auditor override that block the same way the
    # firm/auditor/document-ID fields already work.
    "brand_address", "brand_phone", "brand_mobile", "brand_report_date", "brand_order_ref",
    # The Report Metadata form has always had an Email box, but the frontend sent it
    # as "client_email" -- a name no endpoint declared, so FastAPI dropped it silently
    # and the value never reached the report.
    "brand_email",
    # "Dates of Audit" on the cover / "Audit dates" in the Details of Auditor
    # table -- previously stamped with the export date, which is not when the
    # audit actually ran.
    "brand_audit_dates",
    # The people the audit was conducted with ("Auditee Representatives" in
    # the report). Previously the auditee ORGANIZATION name was reused for
    # this row, so the report named a company where it should name people.
    "brand_auditee_reps",
    # VAPT "Tools Used" as the auditor names them ("Burp Suite Professional,
    # sslscan, nmap"): a manual finding names no tool of its own.
    "brand_tools_used",
)

def _validate_report_branding(values: dict) -> dict:
    """Validates the optional report-branding query params (firm/auditor/reviewer/
    approver names, doc ID, client name) embedded into exported DOCX/PDF reports
    by report_exporter.py. These are inserted as literal text by python-docx/
    reportlab, not HTML, so this isn't an XSS vector today -- but keeps them
    consistent with every other free-text field in the app (src/backend/
    security/clean_text.py) and stops garbled/oversized input from reaching report
    generation.
    """
    cleaned = {}
    for name in _REPORT_BRANDING_FIELDS:
        value = values.get(name)
        if value is None:
            cleaned[name] = None
            continue
        try:
            cleaned[name] = _clean_safe_text(value, name.replace("_", " ").title(), 150)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
    return cleaned

@router.get("/export/docx")
def api_export_docx(
    request: Request,
    session_id: str,
    saved_only: bool = False,
    auditor_logo_path: Optional[str] = None,
    brand_firm: Optional[str] = None,
    brand_auditor: Optional[str] = None,
    brand_reviewer: Optional[str] = None,
    brand_approver: Optional[str] = None,
    brand_docid: Optional[str] = None,
    brand_client: Optional[str] = None,
    auditor_firm: Optional[str] = None,
    auditor_lead: Optional[str] = None,
    auditor_reviewer: Optional[str] = None,
    auditor_approver: Optional[str] = None,
    document_id: Optional[str] = None,
    client_contact: Optional[str] = None,
    brand_address: Optional[str] = None,
    brand_phone: Optional[str] = None,
    brand_mobile: Optional[str] = None,
    brand_report_date: Optional[str] = None,
    brand_order_ref: Optional[str] = None,
    brand_email: Optional[str] = None,
    brand_audit_dates: Optional[str] = None,
    brand_auditee_reps: Optional[str] = None,
    brand_tools_used: Optional[str] = None,
    # VAPT: the scan version to export (default the latest) and whether the
    # report carries its Retest summary. Ignored for every other framework.
    version: Optional[int] = None,
    retest_summary: bool = True
):
    """Exports findings report as DOCX using custom layout templates."""
    auth_user = _require_auth(request)
    _rb = _validate_report_branding(dict(
        brand_firm=brand_firm, brand_auditor=brand_auditor, brand_reviewer=brand_reviewer,
        brand_approver=brand_approver, brand_docid=brand_docid, brand_client=brand_client,
        auditor_firm=auditor_firm, auditor_lead=auditor_lead, auditor_reviewer=auditor_reviewer,
        auditor_approver=auditor_approver, document_id=document_id, client_contact=client_contact,
        brand_address=brand_address, brand_phone=brand_phone, brand_mobile=brand_mobile,
        brand_report_date=brand_report_date, brand_order_ref=brand_order_ref,
        brand_email=brand_email, brand_audit_dates=brand_audit_dates,
        brand_auditee_reps=brand_auditee_reps, brand_tools_used=brand_tools_used,
    ))
    (brand_firm, brand_auditor, brand_reviewer, brand_approver, brand_docid, brand_client,
     auditor_firm, auditor_lead, auditor_reviewer, auditor_approver, document_id, client_contact,
     brand_address, brand_phone, brand_mobile, brand_report_date, brand_order_ref,
     brand_email, brand_audit_dates, brand_auditee_reps, brand_tools_used) = (
        _rb[k] for k in _REPORT_BRANDING_FIELDS
    )
    db = SessionLocal()
    try:
        from fastapi.responses import StreamingResponse
        from src.database.db import Finding, AuditReport
        from src.backend.reports.export import export_docx_report
        
        with force_master():
            report = db.query(AuditReport).filter(AuditReport.session_id == session_id).first()
            if not report:
                raise HTTPException(status_code=404, detail="Session not found.")
            _assert_session_access(db, report, auth_user)

            query = db.query(Finding).filter(Finding.report_id == report.id)
            if saved_only or report.status == "Reviewed & Finalized":
                query = query.filter((Finding.is_saved_to_shakthi == True) | (Finding.human_verified == True))
            # VAPT: in the raw reports' order, which the report keeps within
            # each severity (no order here was the database's choice).
            _fw_q_docx = (report.framework or "").upper()
            if "VAPT" in _fw_q_docx and "PQC" not in _fw_q_docx:
                query = query.order_by(Finding.id)
            db_findings = query.all()

            # Build a fast filename→full_path lookup from EvidenceFile for VAPT POC embedding
            _ev_path_lookup = {}
            _is_vapt_session = ("VAPT" in (report.framework or "").upper()
                                 or "PQC" in (report.framework or "").upper())
            if _is_vapt_session:
                _ev_files = db.query(EvidenceFile).filter(EvidenceFile.report_id == report.id).all()
                for _ev in _ev_files:
                    if _ev.filename and _ev.file_path:
                        _ev_path_lookup[_ev.filename.strip()] = _ev.file_path

            _fw_up_docx = (report.framework or "").upper()
            _vapt_only_docx = "VAPT" in _fw_up_docx and "PQC" not in _fw_up_docx
            findings_mapped = []
            resolved_list = []
            for f in db_findings:
                sev = f.severity or "Medium"
                # Prefer the score the scanner/parser actually assessed. The band
                # estimate below is a fallback for legacy rows saved before the score
                # was persisted -- it must never override a real value, or an SSRF
                # assessed at 8.6 is reported as a flat 8.0 purely because it fell in
                # the "High" band.
                _stored_score = 0.0
                try:
                    _stored_score = float(f.severity_score or 0.0)
                except (TypeError, ValueError):
                    _stored_score = 0.0
                if _stored_score > 0:
                    sev_score = _stored_score
                elif "Critical" in sev or "1" in sev:
                    sev_score = 9.5
                elif "High" in sev:
                    sev_score = 8.0
                elif "Medium" in sev or "2" in sev:
                    sev_score = 5.0
                else:
                    sev_score = 2.5
                    
                # CIA impact / risk category / developer-actionable remediation: read the
                # real saved columns first (populated for anything scanned since the VAPT
                # enrichment persistence fix); fall back to computing them for legacy rows
                # saved before that fix. See api_export_pdf's identical block for why the
                # fallback needs a real src.backend.vapt.parsers.finding_schema.Finding adapter.
                _desc_str = f.description or f.gap_detected or ""
                _c_impact = f.cia_impact or None
                _risk_cat = f.category or None
                _is_pii = bool(f.is_pii_exposed or False)
                _remed_actionable = f.remediation_actionable or None
                if not _c_impact or not _risk_cat or not _remed_actionable:
                    try:
                        from src.backend.vapt.parsers.finding_schema import Finding as _ParserFinding
                        from src.backend.vapt.parsers.control_mapper import (
                            evaluate_cia_and_pii_impact, map_finding_to_risk_category, get_actionable_remediation,
                        )
                        _pf = _ParserFinding(
                            title=f.control_name or f.control_id or "",
                            severity=f.severity or "MEDIUM",
                            description=_desc_str,
                            remediation=f.recommendation or "",
                            evidence=f.evidence_snippet or "",
                        )
                        if not _c_impact:
                            _c_impact, _is_pii = evaluate_cia_and_pii_impact(_pf)
                        if not _risk_cat:
                            _risk_cat = map_finding_to_risk_category(_pf)
                        if not _remed_actionable:
                            _remed_actionable = get_actionable_remediation(_pf)
                    except Exception as _enrich_err:
                        print(f"[DOCX EXPORT] CIA/risk-category fallback computation failed: {_enrich_err}", flush=True)

                findings_mapped.append({
                    "control_id": f.control_id,
                    "control_name": f.control_name or f.control_id,
                    "control": f.control_name or f.control_id,
                    # Present only for question-based audits (Excel / Customize
                    # scoping). The exporters show it as the control point, since
                    # rows under one control differ only by their question -- it
                    # was never sent, so the reports could not show the question.
                    "requirement_question": f.requirement_question,
                    "clause": "ISO 27001 Annex A",
                    "finding": f.description or f.gap_detected or "",
                    "description": f.description or f.gap_detected or "",
                    "status": f.status or "Non-Compliant",
                    # The verdict. "Accepted" in status only confirms it; without
                    # this the report read every accepted finding as a pass.
                    "final_result": f.final_result,
                    "severity": f.severity or "Medium",
                    "severity_score": sev_score,
                    # The impact the audit stored, not `reasoning` -- that is the
                    # observation, and sent here it printed twice in the report.
                    "business_impact": getattr(f, "business_impact", None) or "",
                    "recommendation": f.recommendation or "",
                    "evidence_snippet": f.evidence_snippet or "",
                    "evidence_quote": f.evidence_snippet or "",
                    "source_files": f.source_files or "",
                    "reasoning": f.reasoning or "",
                    "gap_description": f.description or f.gap_detected or "",
                    "category": _risk_cat or "",
                    "cia_impact": _c_impact or "",
                    "is_pii_exposed": _is_pii,
                    "remediation_actionable": _remed_actionable or "",
                    # PQC (Post-Quantum Cryptography Readiness) enrichment fields --
                    # empty for ISO/VAPT findings, which don't go through that pipeline.
                    "asset_name": f.asset_name or "",
                    "asset_category": f.asset_category or "",
                    "quantum_status": f.quantum_status or "",
                    "ca_algorithm": f.ca_algorithm or "",
                    "key_algorithm": f.key_algorithm or "",
                    "protocol_version": f.protocol_version or "",
                    "exposure_context": f.exposure_context or "",
                    "port": f.port or "",
                    "environment": f.environment or "",
                    # PQC risk scoring / OEM readiness / migration-dependency fields --
                    # same pattern as the PQC context fields above.
                    "risk_score": f.risk_score,
                    "risk_band": f.risk_band or "",
                    "nist_80053_controls": f.nist_80053_controls or "",
                    "business_priority": f.business_priority or "",
                    "oem_product": f.oem_product or "",
                    "oem_readiness_status": f.oem_readiness_status or "",
                    "dependency_chain": f.dependency_chain or "",
                    "migration_dependency_flag": bool(f.migration_dependency_flag or False),
                    # Custom auditor heading (VAPT + ISO)
                    "custom_heading": f.custom_heading or "",
                    "custom_fields": _custom_fields_of(f),
                    # VAPT only: resolved full path of the first uploaded image in source_files
                    # (any image type a scan reads: a .webp or .tif scan image was left out)
                    "poc_image": next(
                        (_ev_path_lookup[fn] for fn in (f.source_files or "").split(",")
                         if fn.strip() in _ev_path_lookup and fn.strip().lower().endswith(_SCAN_IMAGE_EXTS)),
                        None
                    ) if _is_vapt_session else None,
                    # VAPT: the stored screenshots, each with its description
                    # (the scan image itself is poc_image above).
                    "poc_snapshots": ([{"path": e["path"], "description": e.get("description") or ""}
                                       for e in _vapt_snapshot_entries(f, {}) if e.get("path")]
                                      if _has_versions(report) else []),
                    # The auditor's description of the scan image (poc_image).
                    "poc_source_caption": _vapt_source_caption(f) if _has_versions(report) else "",
                    # Policy vs Evidence split (RAG accuracy overhaul, Phase 5/6/7)
                    "policy_status": f.policy_status,
                    "policy_assessment": f.policy_assessment,
                    "policy_validity": f.policy_validity,
                    "policy_gap": f.policy_gap,
                    "evidence_status": f.evidence_status,
                    "evidence_assessment": f.evidence_assessment,
                    "evidence_freshness": f.evidence_freshness,
                    "evidence_gap": f.evidence_gap,
                    "evidence_relevance": f.evidence_relevance,
                    "policy_items_json": getattr(f, "policy_items_json", None) if getattr(f, "policy_items_json", None) is not None else "[]",
                    "evidence_items_json": getattr(f, "evidence_items_json", None) if getattr(f, "evidence_items_json", None) is not None else "[]",
                    "requirement_question": getattr(f, "requirement_question", None) or "Requirement question not provided",
                    "policy_required": bool(getattr(f, "policy_required", False)),
                })
                if _vapt_only_docx:
                    findings_mapped[-1].update(_vapt_scanner_fields(f))
                    findings_mapped[-1].update(_vapt_retest_fields(f))
                    if "INFO" in str(f.severity or "").upper():
                        findings_mapped[-1]["severity"] = "INFO"
                from src.backend.shared.finding_status import is_compliant_verdict
                if is_compliant_verdict(f.status, f.final_result):
                    resolved_list.append(f.control_id)

            fw_name = (report.framework or "Audit_Report").replace(" ", "_").replace("/", "_")
            # VAPT: the version exported and the versions its Retest summary lists.
            _vr_rounds, _vr_version = [], None
            if _vapt_only_docx:
                _vr_rounds, _vr_version = _vapt_export_version(db, report, findings_mapped, version, retest_summary)
            is_vapt = _session_is_technical(
                report.framework,
                (f.get("control_id") or f.get("control") for f in findings_mapped),
            )

            meta_dict = {
                "brand_firm": brand_firm or auditor_firm,
                "brand_auditor": brand_auditor or auditor_lead,
                "brand_reviewer": brand_reviewer or auditor_reviewer,
                "brand_approver": brand_approver or auditor_approver,
                "brand_docid": brand_docid or document_id,
                "brand_client": brand_client or client_contact,
                "brand_address": brand_address,
                "brand_phone": brand_phone,
                "brand_mobile": brand_mobile,
                "brand_report_date": brand_report_date,
                "brand_order_ref": brand_order_ref,
                "brand_email": brand_email,
                "brand_audit_dates": brand_audit_dates,
                "brand_auditee_reps": brand_auditee_reps,
                "brand_tools_used": brand_tools_used,
                # Actual audited standard (e.g. "NIST CSF 2.0"), so report_exporter.py can
                # replace its ISO 27001-branded reference text/clause labels accordingly.
                "framework": report.framework or "ISO 27001",
                # ISO 42001: the auditor's reasons for Annex A controls left out
                # (Statement of Applicability, reports/soa.py).
                "soa_exclusions": _soa.load_exclusions(getattr(report, "soa_json", None)),
                # Scan-specific executive summary / tactical recommendations, when the
                # auditor opted into AI recommendations. Absent -> the exporters keep
                # their standard wording, so this can only ever add specificity.
                # (VAPT: the exported version's own summary, or none -- see
                # _load_report_narrative.)
                "report_narrative": _load_report_narrative(
                    report, _vr_version, _vapt_latest_round(db, report) if _vapt_only_docx else None),
                # VAPT retest: the versions for the report's Retest summary (none
                # for a session scanned once) and the version this report is.
                "vapt_rounds": _vr_rounds,
                "vapt_report_round": _vr_version,
            }

            # Determine DOCX template type: PQC gets its own template, not VAPT
            _is_pqc_docx = "PQC" in (report.framework or "").upper()
            # The cover title is the AUDIT's name, not the standard it was run
            # against. This passed report.framework, so every ISO report -- whatever
            # the auditor called the session, whichever client it was for -- opened
            # with the words "ISO 27001" and nothing identifying it. The standard is
            # already stated in the Document Control table and throughout the body.
            # Falls back to the framework only when a session was never named.
            docx_bytes = export_docx_report(
                session_title=(report.session_title or report.framework or "Audit Report"),
                findings=findings_mapped,
                resolved_list=resolved_list,
                status=report.status or "Draft",
                comments="Lead auditor generated report",
                # "iso" rather than None: with the title now carrying auditor-typed
                # text, leaving this unset would let a session named e.g. "VAPT
                # follow-up for ISO scope" re-infer itself into the VAPT template.
                audit_type=("pqc" if _is_pqc_docx else "vapt" if is_vapt else "iso"),
                metadata=meta_dict
            )
            
            log_system_event("REPORT_EXPORT_DOCX", "INFO", f"DOCX report generated ({len(findings_mapped)} findings)", session_id=session_id)
            import io
            return StreamingResponse(
                io.BytesIO(docx_bytes),
                media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                headers={"Content-Disposition": f"attachment; filename={fw_name}_Report.docx"}
            )
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=500, detail="Operation failed. Please try again.")
    finally:
        db.close()

# Gemma opens a reply with a thinking channel -- "<|channel>thought ... <channel|>"
# -- before the answer. The assistant showed it to the auditor verbatim.
_THOUGHT_BLOCK_RE = re.compile(r"<\|channel>thought.*?<channel\|>", re.S)
_CHANNEL_MARKER_RE = re.compile(r"<\|[^<>]*>|<[^<>]*\|>")


def _strip_model_thought(text):
    """The model's answer without its thinking channel or stray channel markers."""
    if not text:
        return text
    cleaned = _THOUGHT_BLOCK_RE.sub("", str(text))
    return _CHANNEL_MARKER_RE.sub("", cleaned).strip()


# A control number in a chat question: ISO 27001 ("8.13", "A.8.13"), SOC 2
# ("CC6.1"), NIST CSF ("PR.AA"), and this appliance's own ("VAPT-5", "DPDP-3",
# "BCMS-2", "XBOM-7", "PQC-4"). Only numbers the catalogue holds are used.
_CHAT_CONTROL_RE = re.compile(
    r"\b(?:A\.)?([5-8]\.\d{1,2})\b"
    r"|\b(CC\d\.\d{1,2})\b"
    r"|\b((?:GV|ID|PR|DE|RS|RC)\.[A-Z]{2})\b"
    r"|\b(VAPT|DPDP|BCMS|X-?BOM|PQC)[ -]?(\d{1,2})\b",
    re.I)


def _chat_control_reference(message, limit=6):
    """The controls a chat question names, as this appliance's catalogue has them.

    Asked what ISO 27001 8.13 requires, the assistant answered "management of
    security logs" one time and "access restricted by least privilege" the next:
    the model was left to recall what a control number covers, and recalled it
    wrong. 8.13 is Information Backup. The catalogue the audits themselves run on
    is the authority, so the controls a question names are looked up there and
    handed to the model with the question. Returns one line per control named,
    including one for a control number the catalogue does not hold, or [].
    """
    from src.backend.iso.controls import USE_CASES
    catalogue = {}
    for uc in USE_CASES:
        cid = str(uc.get("use_case") or "").split(" ")[0].upper()
        # First holder keeps a number: "8.2" in a chat question stays ISO 27001's,
        # not ISO 42001's clause 8.2, which came later.
        if cid and cid not in catalogue:
            expected = str(uc.get("expected") or "").strip()
            catalogue[cid] = (f"{uc['use_case']} ({uc.get('standard') or 'catalogue'})"
                              + (f". Evidence an auditor looks for: {expected}" if expected else ""))
    customs = []
    try:
        from src.database.db import get_all_custom_controls
        customs = get_all_custom_controls(active_only=True) or []
    except Exception:
        pass
    for row in customs:
        cid = str(row.get("control_id") or "").strip()
        if cid and cid.upper() not in catalogue:
            desc = str(row.get("description") or "").strip()
            catalogue[cid.upper()] = (f"{cid} {row.get('control_name') or ''} "
                                      f"({row.get('framework') or 'ISO 27001'}, a custom control added on this appliance)"
                                      + (f". Description: {desc}" if desc else ""))

    text = message or ""
    named = []        # (id, whether a number the catalogue lacks is clearly meant as a control)
    for m in _CHAT_CONTROL_RE.finditer(text):
        if m.group(1):
            cid = m.group(1)
            # A bare "5.0" may be a version number. It is a control number when
            # written "A.5.0", or with "control", "clause", "annex" or "ISO" before it.
            before = text[max(0, m.start() - 30):m.start()].lower()
            meant = m.group(0).upper().startswith("A.") or any(
                w in before for w in ("control", "clause", "annex", "iso"))
        elif m.group(2) or m.group(3):
            cid, meant = m.group(2) or m.group(3), True
        else:
            cid, meant = f"{m.group(4).replace('-', '')}-{int(m.group(5))}", True
        named.append((cid.upper(), meant))
    for row in customs:                                  # custom ids in any shape
        cid = str(row.get("control_id") or "").strip()
        if cid and re.search(r"(?<![\w.])" + re.escape(cid) + r"(?![\w])", text, re.I):
            named.append((cid.upper(), True))

    # A number the catalogue lacks is said outright: told only "do not guess",
    # the model described an ISO 27001 control 8.99 that does not exist.
    lines, seen = [], set()
    for cid, meant in named:
        if cid in seen:
            continue
        if cid in catalogue:
            seen.add(cid)
            lines.append(f"- {catalogue[cid]}")
        elif meant:
            seen.add(cid)
            lines.append(f"- {cid}: this appliance's catalogue has no control with this number.")
    return lines[:limit]


def _chat_session_summary(findings, is_scan):
    """The counts and lists a question about the session needs, worked out
    here rather than left to the model: asked which vulnerabilities came from
    the auditor's report, it named three of the five the context listed."""
    if not findings:
        return ""
    from collections import Counter, OrderedDict
    from src.backend.shared.finding_status import is_thrown_out
    lines = []
    if is_scan:
        from src.backend.reports.export import _vapt_is_closed
        kept = [f for f in findings if not is_thrown_out(f.status)]
        thrown = [f for f in findings if is_thrown_out(f.status)]
        opened = [f for f in kept if not _vapt_is_closed({"status": f.status, "final_result": f.final_result})]
        order = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        sev = Counter(str(f.severity or "N/A").upper() for f in opened)
        sev_txt = ", ".join(f"{k.title()} {sev[k]}" for k in order if sev.get(k)) or "none"
        lines.append(f"Open vulnerabilities: {len(opened)} ({sev_txt}); closed: {len(kept) - len(opened)}; "
                     f"rejected by the auditor: {len(thrown)}.")
        is_manual = [str(getattr(f, "source_tool", "") or "").strip().lower() == "manual entry" for f in findings]
        manual = [_finding_label(f) for f, m in zip(findings, is_manual) if m]
        lines.append(f"Added by the auditor (Found by=Manual entry), {len(manual)}: "
                     + ("; ".join(manual) if manual else "none") + ".")
        tools = OrderedDict()
        for f, m in zip(findings, is_manual):
            if not m:
                tools.setdefault(str(getattr(f, "source_tool", "") or "scanner").strip() or "scanner", []).append(
                    _finding_label(f))
        for tool, labels in tools.items():
            lines.append(f"Found by {tool}, {len(labels)}: " + "; ".join(labels) + ".")
    else:
        verdicts = [(f, str(f.final_result or "").strip().upper() or _derive_final_result(f.status, None)) for f in findings]
        counts = Counter(v for _f, v in verdicts)
        lines.append("Verdicts: " + ", ".join(f"{k} {v}" for k, v in counts.most_common()) + ".")
        nc = [_finding_label(f) for f, v in verdicts if v == "NON_COMPLIANT"]
        lines.append(f"Non-compliant, {len(nc)}: " + ("; ".join(nc) if nc else "none") + ".")
    return "Session summary (counted from the findings below):\n" + "\n".join("- " + ln for ln in lines)


def _chat_finding_source(f):
    """Where a scan finding came from, as the assistant is told: asked which
    vulnerabilities came from the auditor's own report, it could only say it
    did not know."""
    tool = str(getattr(f, "source_tool", "") or "").strip()
    files = str(getattr(f, "source_files", "") or "").strip()
    if tool.lower() == "manual entry":
        m = re.match(r"(?i)^manual entry \((.+)\)$", files)
        return (f"Manual entry (imported from the auditor's report {m.group(1)})" if m
                else "Manual entry (added by hand)")
    return f"{tool or 'scanner'}" + (f" ({files})" if files else "")


# The assistant's prompt and its app guide are in src/backend/prompts/assistant.py,
# with every other prompt the app sends.
from src.backend.prompts.assistant import APP_GUIDE as _APP_GUIDE, ASSISTANT_PROMPT  # noqa: E402


def _chat_finding_line(f, is_scan):
    """One finding as the assistant is told about it.

    The verdict is final_result. This used to send `status`, which after the
    auditor clicks Accept is "Accepted" -- and with Policy=Compliant and
    Evidence=Compliant beside it, the model told an auditor that a session with
    a NON_COMPLIANT control (its policy past its review date) had no
    non-compliant controls at all. Why a control failed is said in words.
    """
    from src.backend.shared.finding_status import normalise_status, AFFIRMING_STATUSES, WORKFLOW_ONLY_STATUSES
    label = _finding_label(f)
    norm = normalise_status(f.status)
    if norm in AFFIRMING_STATUSES or norm in WORKFLOW_ONLY_STATUSES:
        review = str(f.status)
    else:
        review = "saved" if f.is_saved_to_shakthi else "not yet reviewed by the auditor"
    detail = f.description or f.reasoning or "No details"
    if is_scan:
        from src.backend.reports.export import _vapt_is_closed
        qs = str(getattr(f, "quantum_status", "") or "").strip().upper()
        if qs:   # a PQC finding grades an algorithm; it is not open or closed
            state = {"VULNERABLE": "Quantum-vulnerable algorithm", "WEAK": "Classically weak algorithm",
                     "SAFE": "Quantum-safe algorithm"}.get(qs, f"Quantum status {qs}")
        else:
            state = ("Closed" if _vapt_is_closed({"status": f.status, "final_result": f.final_result})
                     else "Open") + " vulnerability"
        # Its score, CVE/CWE ids and CIA impact, as the card and the reports show
        # them. Without them the assistant answered "CVE-2016-2183 is not present
        # in this session" about a session whose SWEET32 finding carries it.
        try:
            _score = float(getattr(f, "severity_score", None) or 0)
        except (TypeError, ValueError):
            _score = 0.0
        _facts = (f"CVSS={_score:.1f}" if _score > 0 else "CVSS=none assigned") \
            + f", CVE/CWE={getattr(f, 'cve_refs', None) or 'none'}"
        if getattr(f, "cia_impact", None):
            _facts += f", CIA impact={f.cia_impact}"
        # What its screenshot says. The card and the reports show the picture,
        # which the assistant cannot see: it is told the words read from it.
        _shot = " / ".join(ln.strip() for ln in str(getattr(f, "poc_screenshot_text", None) or "").splitlines()
                           if ln.strip())
        _shot = (f" Screenshot text (read by OCR, may hold misreadings): {_shot[:700]}"
                 + ("..." if len(_shot) > 700 else "")) if _shot else ""
        return (f"• [{label}]: {state}, Severity={f.severity or 'N/A'}, {_facts}, "
                f"Target={f.target or 'N/A'}, Found by={_chat_finding_source(f)}, "
                f"Auditor review={review}. Description: {detail}{_shot}")
    verdict = str(f.final_result or "").strip().upper() or _derive_final_result(f.status, None)
    why = []
    pv = str(f.policy_validity or "").upper()
    if pv in ("EXPIRED", "REVIEW_OVERDUE"):
        when = f.policy_expiry_date if pv == "EXPIRED" else f.policy_review_date
        why.append(f"policy {pv.replace('_', ' ').lower()}" + (f" (date stated: {when})" if when else ""))
    ef = str(f.evidence_freshness or "").upper()
    if ef in ("STALE", "EXPIRED"):
        why.append(f"evidence {ef.lower()}")
    why_txt = f" because {', '.join(why)}" if why and verdict == "NON_COMPLIANT" else ""
    return (f"• [{label}]: Verdict={verdict}{why_txt}, Severity={f.severity or 'N/A'}, "
            f"Policy={f.policy_present}, Evidence={f.evidence_present}, Auditor review={review}. "
            f"Finding: {detail}")


@router.post("/chats/send")
def api_send_chat_message(req: ChatSendRequest, request: Request):
    """
    Real-time AI Compliance Assistant chat endpoint.
    Retrieves real-time session audit findings, evidence policies, and control gaps
    to answer questions in real-time.
    """
    auth_user = _require_auth(request)
    db = SessionLocal()
    try:
        session_id = req.session_id
        user_message = req.message
        username = req.username or "auditor"
        # Identity check (same pattern as api_create_session): a non-admin caller
        # can't attribute chat messages to an arbitrary username -- previously
        # req.username was written straight into ChatMessage.username with no
        # ownership check at all.
        if username != auth_user.get("username") and auth_user.get("role") != "admin":
            username = auth_user.get("username") or "auditor"

        # Ownership check BEFORE touching this session at all -- otherwise another
        # user's session_id would both leak their findings into the AI prompt below
        # and get a message written into their chat log, just by guessing the UUID.
        with force_master():
            _report_check = db.query(AuditReport).filter(AuditReport.session_id == session_id).first()
        if _report_check:
            _assert_session_access(db, _report_check, auth_user)

        # 1. Save user message to database
        with force_master():
            u_msg = ChatMessage(
                session_id=session_id,
                role="user",
                content=user_message,
                username=username
            )
            db.add(u_msg)
            db.commit()

        # 2. Gather real-time context from active session findings in DB
        findings_summary = []
        _is_scan_session = False
        _counted = ""
        report = db.query(AuditReport).filter(AuditReport.session_id == session_id).first()
        # The session as the auditor knows it: its title, not the internal id the
        # replies quoted ("For your current session (a5fcb9d63cd9...)").
        session_name = (report.session_title or session_id) if report else session_id
        if report:
            findings = db.query(Finding).filter(Finding.report_id == report.id).all()
            _is_scan_session = any(k in str(report.framework or "").upper() for k in ("VAPT", "PQC"))
            for f in findings:
                findings_summary.append(_chat_finding_line(f, _is_scan_session))
            try:
                _counted = _chat_session_summary(findings, _is_scan_session)
            except Exception:
                _counted = ""

        session_context_str = "\n".join(findings_summary) if findings_summary else "No active audit findings recorded yet for this session."
        if _counted:
            session_context_str = _counted + "\n\nThe findings:\n" + session_context_str

        control_refs = _chat_control_reference(user_message)
        control_ref_str = ("\nControl reference -- the controls named in the question, as this appliance's "
                           "catalogue defines them:\n" + "\n".join(control_refs) + "\n") if control_refs else ""

        # 3. Formulate prompt & invoke AI assistant
        prompt_with_context = ASSISTANT_PROMPT.format(
            session_id=session_name, finding_count=len(findings_summary),
            session_context=session_context_str, control_reference=control_ref_str,
            app_guide=_APP_GUIDE, user_message=user_message)

        assistant_reply = ""
        try:
            from src.backend.ai.client import query_llm
            # timeout was 10s, which is shorter than a single generation takes on any
            # real deployment -- measured at ~21s here for a one-line question. So the
            # call raised ReadTimeout on essentially every message and the except below
            # swallowed it, silently serving the canned Knowledge Engine replies further
            # down instead of an actual answer. The assistant looked like it worked and
            # was never reaching the model at all. None lets llm_client apply the same
            # adaptive timeout every other call in the system uses.
            assistant_reply = query_llm(
                prompt_with_context,
                model=req.model_choice or "Gemma 4 (e4b)",
                timeout=None,
                stop=["<end_of_turn>", "<eos>", "<|im_end|>", "</s>"],
            )

        except Exception:
            try:
                from src.backend.iso.prompts import run_ad_hoc_chat
                assistant_reply = run_ad_hoc_chat(prompt_with_context, model_choice=req.model_choice)
            except Exception:
                pass
        assistant_reply = _strip_model_thought(assistant_reply)

        if not assistant_reply or len(assistant_reply.strip()) < 5:
            # Intelligent Personal Assistant Knowledge Engine
            msg_lower = user_message.lower().strip()
            
            if control_refs:
                # No model reply, but the question names catalogue controls: say
                # what the catalogue says rather than a generic canned answer.
                assistant_reply = "From this appliance's control catalogue:\n" + "\n".join(control_refs)
            elif any(q in msg_lower for q in ["what is audit", "define audit", "meaning of audit", "what is an audit"]):
                assistant_reply = (
                    "An **Information Security & Compliance Audit** is a systematic, evidence-based evaluation "
                    "of an organization's security controls, policies, and technical architecture against formal standards "
                    "such as **ISO/IEC 27001:2022**, **SOC 2 Type II**, or **DPDP/GDPR**.\n\n"
                    "Its primary goal is to identify compliance gaps, verify evidence, and ensure data protection."
                )
            elif any(q in msg_lower for q in ["manual pentest", "manual report", "manual finding", "import manual",
                                              "my own report", "found by hand", "manual vulnerab"]):
                assistant_reply = (
                    "In the **Audit Records & Findings** tab of a VAPT session, click **Import manual findings** and "
                    "choose your report (Word, PDF, PowerPoint, HTML, Excel or CSV). The vulnerabilities read from it "
                    "are shown as written; tick the ones to keep and click **Merge into this session**. They are added "
                    "beside the scanner's findings, marked Manual entry, with their screenshots. A report uploaded with "
                    "the scan files is read the same way by **Run Scan**. **Template (.xlsx)** downloads a template, "
                    "and **+ Add vulnerability** adds one at a time."
                )
            elif any(q in msg_lower for q in ["how to upload", "upload evidence", "how to scan", "where to upload", "how to start"]):
                # The page's own names: this sent the auditor to a "Step 3 ... RAG Scan" button the page does not have.
                assistant_reply = (
                    "Here is how to upload evidence and run an audit in your workspace:\n\n"
                    "1. **Scan Workspace** tab: drag and drop your evidence (PDF, DOCX, XLSX, CSV, logs) into the upload box.\n"
                    "2. Choose the mode -- **Scanner** for VAPT / PQC scan files, **Quick Audit** or **Deep Audit** for ISO 27001 "
                    "and the other frameworks -- and click **Run Audit Scan**.\n"
                    "3. **Audit Records & Findings** tab: review the findings and click **Save to Shakthi DB**."
                )
            elif any(q in msg_lower for q in ["how do i", "how to ", "where do i", "where is the", "where can i"]):
                assistant_reply = "The model is not answering right now. From the app guide:\n\n" + _APP_GUIDE.split("\n", 1)[1]
            elif any(q in msg_lower for q in ["iso 27001", "iso27001", "what is iso"]):
                assistant_reply = (
                    "**ISO/IEC 27001:2022** is the global standard for Information Security Management Systems (ISMS).\n\n"
                    "It comprises **93 security controls** categorized under 4 themes:\n"
                    "• **Organizational Controls** (A.5: 37 controls)\n"
                    "• **People Controls** (A.6: 8 controls)\n"
                    "• **Physical Controls** (A.7: 14 controls)\n"
                    "• **Technological Controls** (A.8: 34 controls)"
                )
            elif any(q in msg_lower for q in ["gap", "summarize", "non-compliant", "finding", "findings", "result"]):
                if _is_scan_session:
                    # A scan's findings are open or closed vulnerabilities, not
                    # compliant controls: none read as "NON_COMPLIANT", so a
                    # session of open vulnerabilities was called all COMPLIANT.
                    opened = [f for f in findings_summary if "Open vulnerability" in f]
                    assistant_reply = (f"Session '{session_name}' has {len(opened)} open vulnerabilit"
                                       f"{'y' if len(opened) == 1 else 'ies'} of {len(findings_summary)} finding(s)"
                                       + (":\n\n" + "\n".join(opened[:8]) if opened else ".")) if findings_summary else (
                        f"No findings have been recorded yet for session '{session_name}'.")
                    gaps = None
                else:
                    gaps = [f for f in findings_summary if "NON_COMPLIANT" in f or "Non-Compliant" in f]
                if gaps is None:
                    pass
                elif gaps:
                    assistant_reply = f"Here is the real-time summary of non-compliant gaps for session '{session_name}' ({len(gaps)} total):\n\n" + "\n".join(gaps[:5])
                elif findings_summary:
                    assistant_reply = f"All {len(findings_summary)} evaluated controls for session '{session_name}' are currently **COMPLIANT**!"
                else:
                    assistant_reply = f"No audit findings have been recorded yet for session '{session_name}'. Upload evidence files in the **Scan Workspace** tab to begin evaluation."
            elif any(q in msg_lower for q in ["hi", "hello", "hey", "help", "who are you"]):
                assistant_reply = (
                    f"Hello! I am your **AI Personal Compliance Assistant** for session '{session_name}'.\n\n"
                    "I am ready to help you with:\n"
                    "• Explaining compliance standards (ISO 27001, SOC 2, VAPT, DPDP)\n"
                    "• Guiding you on uploading evidence and running audit scans\n"
                    "• Answering questions about real-time audit findings in your active workspace\n\n"
                    "How can I assist you today?"
                )
            else:
                if findings_summary:
                    assistant_reply = (
                        f"Active Session: '{session_name}'\n"
                        f"• Total Findings Evaluated: {len(findings_summary)}\n\n"
                        f"Latest Finding Context:\n{findings_summary[0]}\n\n"
                        "Feel free to ask me any specific question about your audit evidence, policies, or compliance standards!"
                    )
                else:
                    assistant_reply = (
                        f"I am your AI Personal Compliance Assistant for active session '{session_name}'.\n\n"
                        "Currently, no evidence documents have been scanned for this session yet. "
                        "You can upload policy documents under the **Scan Workspace** tab or ask me any question about ISO 27001, SOC 2, VAPT, or audit procedures!"
                    )

        # 4. Save AI assistant reply to database
        with force_master():
            a_msg = ChatMessage(
                session_id=session_id,
                role="assistant",
                content=assistant_reply,
                username=username
            )
            db.add(a_msg)
            db.commit()

        return {
            "success": True,
            "reply": assistant_reply,
            "response": assistant_reply
        }
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=500, detail="Export failed. Please try again.")
    finally:
        db.close()

@router.get("/export/pdf")
def api_export_pdf(
    request: Request,
    session_id: str,
    saved_only: bool = False,
    auditor_logo_path: Optional[str] = None,
    brand_firm: Optional[str] = None,
    brand_auditor: Optional[str] = None,
    brand_reviewer: Optional[str] = None,
    brand_approver: Optional[str] = None,
    brand_docid: Optional[str] = None,
    brand_client: Optional[str] = None,
    auditor_firm: Optional[str] = None,
    auditor_lead: Optional[str] = None,
    auditor_reviewer: Optional[str] = None,
    auditor_approver: Optional[str] = None,
    document_id: Optional[str] = None,
    client_contact: Optional[str] = None,
    brand_address: Optional[str] = None,
    brand_phone: Optional[str] = None,
    brand_mobile: Optional[str] = None,
    brand_report_date: Optional[str] = None,
    brand_order_ref: Optional[str] = None,
    brand_email: Optional[str] = None,
    brand_audit_dates: Optional[str] = None,
    brand_auditee_reps: Optional[str] = None,
    brand_tools_used: Optional[str] = None,
    # VAPT: the scan version to export (default the latest) and whether the
    # report carries its Retest summary. Ignored for every other framework.
    version: Optional[int] = None,
    retest_summary: bool = True
):
    """Exports findings report as PDF using custom layout templates."""
    auth_user = _require_auth(request)
    _rb = _validate_report_branding(dict(
        brand_firm=brand_firm, brand_auditor=brand_auditor, brand_reviewer=brand_reviewer,
        brand_approver=brand_approver, brand_docid=brand_docid, brand_client=brand_client,
        auditor_firm=auditor_firm, auditor_lead=auditor_lead, auditor_reviewer=auditor_reviewer,
        auditor_approver=auditor_approver, document_id=document_id, client_contact=client_contact,
        brand_address=brand_address, brand_phone=brand_phone, brand_mobile=brand_mobile,
        brand_report_date=brand_report_date, brand_order_ref=brand_order_ref,
        brand_email=brand_email, brand_audit_dates=brand_audit_dates,
        brand_auditee_reps=brand_auditee_reps, brand_tools_used=brand_tools_used,
    ))
    (brand_firm, brand_auditor, brand_reviewer, brand_approver, brand_docid, brand_client,
     auditor_firm, auditor_lead, auditor_reviewer, auditor_approver, document_id, client_contact,
     brand_address, brand_phone, brand_mobile, brand_report_date, brand_order_ref,
     brand_email, brand_audit_dates, brand_auditee_reps, brand_tools_used) = (
        _rb[k] for k in _REPORT_BRANDING_FIELDS
    )
    db = SessionLocal()
    try:
        from fastapi.responses import StreamingResponse
        from src.database.db import Finding, AuditReport
        
        with force_master():
            report = db.query(AuditReport).filter(AuditReport.session_id == session_id).first()
            if not report:
                raise HTTPException(status_code=404, detail="Session not found.")
            _assert_session_access(db, report, auth_user)

            # A VAPT report keeps the scanner's informational findings: a client
            # found all 18 of Burp's dropped from a delivered report, among them
            # prototype pollution and request URL override, both worth reporting.
            # A PQC report keeps them too: its quantum-safe findings are filed
            # INFO, and without them the summary told a client running
            # X25519MLKEM768 and ML-DSA-65 it had "0 quantum-safe" algorithms
            # while the Word report listed them. ISO reports keep excluding
            # them, as before.
            _fw_up = (report.framework or "").upper()
            _vapt_only_pdf = "VAPT" in _fw_up and "PQC" not in _fw_up
            query = db.query(Finding).filter(Finding.report_id == report.id)
            if not (_vapt_only_pdf or "PQC" in _fw_up):
                query = query.filter(
                    ~Finding.severity.ilike("%INFO%"),
                    ~Finding.status.ilike("%INFO%")
                )
            if saved_only or report.status == "Reviewed & Finalized":
                query = query.filter((Finding.is_saved_to_shakthi == True) | (Finding.human_verified == True))
            # VAPT: in the raw reports' order, which the report keeps within
            # each severity (no order here was the database's choice).
            if _vapt_only_pdf:
                query = query.order_by(Finding.id)
            db_findings = query.all()

            # Build a fast filename→full_path lookup from EvidenceFile for VAPT POC screenshot embedding
            _ev_path_lookup_pdf = {}
            _is_vapt_session_pdf = ("VAPT" in (report.framework or "").upper()
                                     or "PQC" in (report.framework or "").upper())
            if _is_vapt_session_pdf:
                _ev_files_pdf = db.query(EvidenceFile).filter(EvidenceFile.report_id == report.id).all()
                for _ev in _ev_files_pdf:
                    if _ev.filename and _ev.file_path:
                        _ev_path_lookup_pdf[_ev.filename.strip()] = _ev.file_path

            findings_mapped = []
            resolved_list = []
            for f in db_findings:
                raw_sev = str(f.severity or "").upper()
                if "CRIT" in raw_sev or "P1" in raw_sev:
                    c_sev, sev_score = "CRITICAL", 9.8
                elif "HIGH" in raw_sev or "P2" in raw_sev:
                    c_sev, sev_score = "HIGH", 8.0
                elif "MED" in raw_sev or "P3" in raw_sev:
                    c_sev, sev_score = "MEDIUM", 5.5
                elif "LOW" in raw_sev or "P4" in raw_sev:
                    c_sev, sev_score = "LOW", 2.5
                elif "PQC" in _fw_up and "INFO" in raw_sev:
                    # A PQC report's quantum-safe algorithms are INFO. Falling
                    # through to MEDIUM, the PDF's severity table counted every
                    # AES-256 and ML-KEM as a MEDIUM finding (the Word report,
                    # which keeps the stored severity, did not).
                    c_sev, sev_score = "INFO", 0.0
                else:
                    c_sev, sev_score = "MEDIUM", 5.5

                # A question-based (Customize) row has its policy fields deliberately
                # BLANKED by post_process, so the card draws no policy badge -- the
                # auditor scoped a question and evidence, and no policy document.
                # Falling back on the empty string undid exactly that: a COMPLIANT
                # row came out "Policy Found: Compliant" beside a panel reading NO
                # DOCUMENTED POLICY IDENTIFIED, because "" is falsy and the fallback
                # could not tell "cleared on purpose" from "never populated".
                # policy_status is blank only on those rows, so it is the signal.
                _policy_cleared = not str(f.policy_status or "").strip()
                pol_pres = f.policy_present or ("" if _policy_cleared else (
                    "Compliant" if (f.final_result or f.status or "").upper() == "COMPLIANT" else "No"))
                ev_pres = f.evidence_present or ("Compliant" if (f.final_result or f.status or "").upper() == "COMPLIANT" else "No")
                # final_result is the single source of truth for COMPLIANT vs NON_COMPLIANT
                is_comp = (f.final_result or f.status or "").strip().upper() == "COMPLIANT"

                # CIA impact / risk category / developer-actionable remediation: read the
                # real saved columns first (populated for anything scanned since the VAPT
                # enrichment persistence fix). Bug fixed here: the fallback used to call
                # evaluate_cia_and_pii_impact(str, str, str) -- a 3-string-arg call against
                # a function that takes one Finding object -- and imported a function,
                # _determine_owasp_category, that doesn't exist in control_mapper.py at
                # all. Both raised immediately and were swallowed by the bare except, so
                # EVERY finding silently fell through to the hardcoded defaults below --
                # every VAPT finding in every exported PDF showed risk category "Injection"
                # and "Confidential (PII Data Present)" regardless of what it actually was.
                _desc_str = f.description or f.gap_detected or ""
                _c_impact = f.cia_impact or None
                _risk_cat = f.category or None
                _is_pii = bool(f.is_pii_exposed or False)
                _remed_actionable = f.remediation_actionable or None

                if not _c_impact or not _risk_cat or not _remed_actionable:
                    try:
                        from src.backend.vapt.parsers.finding_schema import Finding as _ParserFinding
                        from src.backend.vapt.parsers.control_mapper import (
                            evaluate_cia_and_pii_impact, map_finding_to_risk_category, get_actionable_remediation,
                        )
                        _pf = _ParserFinding(
                            title=f.control_name or f.control_id or "",
                            severity=f.severity or "MEDIUM",
                            description=_desc_str,
                            remediation=f.recommendation or "",
                            evidence=f.evidence_snippet or "",
                        )
                        if not _c_impact:
                            _c_impact, _is_pii = evaluate_cia_and_pii_impact(_pf)
                        if not _risk_cat:
                            _risk_cat = map_finding_to_risk_category(_pf)
                        if not _remed_actionable:
                            _remed_actionable = get_actionable_remediation(_pf)
                    except Exception as _enrich_err:
                        print(f"[PDF EXPORT] CIA/risk-category fallback computation failed: {_enrich_err}", flush=True)

                findings_mapped.append({
                    "control_id": f.control_id,
                    "control_name": f.control_name or f.control_id,
                    "title": f.control_name or f.control_id,
                    "finding": f.control_name or f.description or "",
                    "control": f.control_name or f.control_id,
                    # Present only for question-based audits (Excel / Customize
                    # scoping). The exporters show it as the control point, since
                    # rows under one control differ only by their question -- it
                    # was never sent, so the reports could not show the question.
                    "requirement_question": f.requirement_question,
                    "clause": "ISO 27001 Annex A",
                    "description": _desc_str,
                    "status": "Compliant" if is_comp else (f.status or "Non-Compliant"),
                    "final_result": f.final_result,
                    "policy_present": pol_pres,
                    "evidence_present": ev_pres,
                    "severity": "N/A" if is_comp else c_sev,
                    "severity_score": 0.0 if is_comp else sev_score,
                    "target": f.source_files or "Scoped Target Systems",
                    # The impact the audit stored, not `reasoning` -- that is the
                    # observation, and sent here it printed twice in the report.
                    "business_impact": getattr(f, "business_impact", None) or "",
                    "recommendation": f.recommendation or "",
                    "evidence_snippet": f.evidence_snippet or "",
                    "evidence_quote": f.evidence_snippet or "",
                    "source_files": f.source_files or "",
                    "reasoning": f.reasoning or "",
                    "gap_description": _desc_str,
                    "category": _risk_cat or "",
                    "cia_impact": _c_impact or "",
                    "is_pii_exposed": _is_pii,
                    "remediation_actionable": _remed_actionable or "",
                    # PQC (Post-Quantum Cryptography Readiness) enrichment fields --
                    # empty for ISO/VAPT findings, which don't go through that pipeline.
                    "asset_name": f.asset_name or "",
                    "asset_category": f.asset_category or "",
                    "quantum_status": f.quantum_status or "",
                    "ca_algorithm": f.ca_algorithm or "",
                    "key_algorithm": f.key_algorithm or "",
                    "protocol_version": f.protocol_version or "",
                    "exposure_context": f.exposure_context or "",
                    "port": f.port or "",
                    "environment": f.environment or "",
                    # PQC risk scoring / OEM readiness / migration-dependency fields --
                    # same pattern as the PQC context fields above.
                    "risk_score": f.risk_score,
                    "risk_band": f.risk_band or "",
                    "nist_80053_controls": f.nist_80053_controls or "",
                    "business_priority": f.business_priority or "",
                    "oem_product": f.oem_product or "",
                    "oem_readiness_status": f.oem_readiness_status or "",
                    "dependency_chain": f.dependency_chain or "",
                    "migration_dependency_flag": bool(f.migration_dependency_flag or False),
                    # Custom auditor heading (VAPT + ISO)
                    "custom_heading": f.custom_heading or "",
                    "custom_fields": _custom_fields_of(f),
                    # VAPT only: resolved full path of the first uploaded image in source_files
                    # (any image type a scan reads: a .webp or .tif scan image was left out)
                    "poc_image": next(
                        (_ev_path_lookup_pdf[fn] for fn in (f.source_files or "").split(",")
                         if fn.strip() in _ev_path_lookup_pdf and fn.strip().lower().endswith(_SCAN_IMAGE_EXTS)),
                        None
                    ) if _is_vapt_session_pdf else None,
                    # VAPT: the stored screenshots, each with its description
                    # (the scan image itself is poc_image above).
                    "poc_snapshots": ([{"path": e["path"], "description": e.get("description") or ""}
                                       for e in _vapt_snapshot_entries(f, {}) if e.get("path")]
                                      if _has_versions(report) else []),
                    # The auditor's description of the scan image (poc_image).
                    "poc_source_caption": _vapt_source_caption(f) if _has_versions(report) else "",
                    # Policy vs Evidence split (RAG accuracy overhaul, Phase 5/6/7)
                    "policy_status": f.policy_status,
                    "policy_assessment": f.policy_assessment,
                    "policy_validity": f.policy_validity,
                    "policy_gap": f.policy_gap,
                    "evidence_status": f.evidence_status,
                    "evidence_assessment": f.evidence_assessment,
                    "evidence_freshness": f.evidence_freshness,
                    "evidence_gap": f.evidence_gap,
                    "evidence_relevance": f.evidence_relevance,
                    "policy_items_json": getattr(f, "policy_items_json", None) if getattr(f, "policy_items_json", None) is not None else "[]",
                    "evidence_items_json": getattr(f, "evidence_items_json", None) if getattr(f, "evidence_items_json", None) is not None else "[]",
                    "requirement_question": getattr(f, "requirement_question", None) or "Requirement question not provided",
                    "policy_required": bool(getattr(f, "policy_required", False)),
                })
                if _vapt_only_pdf:
                    findings_mapped[-1].update(_vapt_scanner_fields(f))
                    findings_mapped[-1].update(_vapt_retest_fields(f))
                    if "INFO" in raw_sev:
                        findings_mapped[-1]["severity"] = "INFO"
                if is_comp:
                    resolved_list.append(f.control_id)

            # VAPT: the version exported and the versions its Retest summary lists.
            _vr_rounds, _vr_version = [], None
            if _vapt_only_pdf:
                _vr_rounds, _vr_version = _vapt_export_version(db, report, findings_mapped, version, retest_summary)
            is_vapt = _session_is_technical(
                report.framework,
                (c for f in db_findings
                   for c in (f.control_id, getattr(f, "category", ""))),
            )
            fw_name = (report.framework or "Audit_Report").replace(" ", "_").replace("/", "_")

            meta_dict = {
                "brand_firm": brand_firm or auditor_firm,
                "brand_auditor": brand_auditor or auditor_lead,
                "brand_reviewer": brand_reviewer or auditor_reviewer,
                "brand_approver": brand_approver or auditor_approver,
                "brand_docid": brand_docid or document_id,
                "brand_client": brand_client or client_contact,
                "brand_address": brand_address,
                "brand_phone": brand_phone,
                "brand_mobile": brand_mobile,
                "brand_report_date": brand_report_date,
                "brand_order_ref": brand_order_ref,
                "brand_email": brand_email,
                "brand_audit_dates": brand_audit_dates,
                "brand_auditee_reps": brand_auditee_reps,
                "brand_tools_used": brand_tools_used,
                # Actual audited standard (e.g. "NIST CSF 2.0"), so report_exporter.py can
                # replace its ISO 27001-branded reference text/clause labels accordingly.
                "framework": report.framework or "ISO 27001",
                # ISO 42001: the auditor's reasons for Annex A controls left out
                # (Statement of Applicability, reports/soa.py).
                "soa_exclusions": _soa.load_exclusions(getattr(report, "soa_json", None)),
                # Scan-specific executive summary / tactical recommendations, when the
                # auditor opted into AI recommendations. Absent -> the exporters keep
                # their standard wording, so this can only ever add specificity.
                # (VAPT: the exported version's own summary, or none.)
                "report_narrative": _load_report_narrative(
                    report, _vr_version, _vapt_latest_round(db, report) if _vapt_only_pdf else None),
                # VAPT retest: the versions for the report's Retest summary (none
                # for a session scanned once) and the version this report is.
                "vapt_rounds": _vr_rounds,
                "vapt_report_round": _vr_version,
            }

            if is_vapt:
                # Detect PQC sessions: check framework name AND finding-level PQC fields,
                # so sessions work regardless of how the framework string is spelled.
                _fw_upper = (report.framework or "").upper()
                is_pqc_session = (
                    "PQC" in _fw_upper or
                    "POST-QUANTUM" in _fw_upper or
                    "POST QUANTUM" in _fw_upper or
                    any(
                        bool(f.get("quantum_status") or
                             f.get("ca_algorithm") or f.get("key_algorithm") or
                             str(f.get("control_id", "") or "").upper().startswith("PQC"))
                        for f in findings_mapped
                    )
                )
                if is_pqc_session:
                    from src.backend.reports.export import _export_pqc_pdf
                    pdf_bytes = _export_pqc_pdf(
                        session_title=report.framework or "PQC Readiness Assessment Report",
                        findings=findings_mapped,
                        resolved_list=resolved_list,
                        status=report.status or "Final",
                        comments="Lead auditor generated report",
                        metadata=meta_dict
                    )
                else:
                    from src.backend.reports.export import _export_vapt_pdf
                    # The Word report on the owner's VAPT template, rendered, with
                    # the Word report's own title: one document in both formats
                    # (reports/vapt_template.py). The PDF layout below when the
                    # template or LibreOffice is not here.
                    pdf_bytes = None
                    try:
                        from src.backend.reports import vapt_template as _vt
                        pdf_bytes = _vt.build(
                            session_title=(report.session_title or report.framework or "Audit Report"),
                            findings=findings_mapped, resolved_list=resolved_list,
                            status=report.status or "Completed", comments="Lead auditor generated report",
                            metadata=meta_dict, pdf=True)
                    except Exception as _vt_err:
                        print(f"[REPORT EXPORT] VAPT report template failed ({type(_vt_err).__name__}: "
                              f"{_vt_err}); the standard PDF is used.", flush=True)
                    if not pdf_bytes:
                        pdf_bytes = _export_vapt_pdf(
                            session_title=report.framework or "VAPT Audit Report",
                            findings=findings_mapped,
                            resolved_list=resolved_list,
                            status=report.status or "Completed",
                            comments="Lead auditor generated report",
                            metadata=meta_dict
                        )
            else:
                from src.backend.reports.export import export_pdf_report
                # Same as the DOCX above: the session's own name heads the report,
                # with the framework as the fallback for an unnamed session. Both
                # formats have to agree here -- they are the same report.
                pdf_bytes = export_pdf_report(
                    session_title=(report.session_title or report.framework or "ISO 27001 Audit Report"),
                    findings=findings_mapped,
                    resolved_list=resolved_list,
                    status=report.status or "Draft",
                    comments="Lead auditor generated report",
                    # Explicit, for the same reason as the DOCX call: this branch has
                    # already decided the report is not VAPT/PQC, so the exporter must
                    # not second-guess it from a title the auditor typed.
                    audit_type="iso",
                    metadata=meta_dict
                )
            
            log_system_event("REPORT_EXPORT_PDF", "INFO", f"PDF report generated ({len(findings_mapped)} findings, VAPT: {is_vapt})", session_id=session_id)
            return StreamingResponse(
                io.BytesIO(pdf_bytes),
                media_type="application/pdf",
                headers={"Content-Disposition": f"attachment; filename={fw_name}_Report.pdf"}
            )
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=500, detail="Export failed. Please try again.")
    finally:
        db.close()

class DeliverReportRequest(BaseModel):
    session_id: str
    target_auditee: str

    @field_validator("target_auditee")
    @classmethod
    def _validate_target_auditee(cls, v):
        return _clean_safe_text(v, "Target Auditee", 150, required=True)

@router.post("/deliver-report")
def api_deliver_report_v2(req: DeliverReportRequest, request: Request):
    """Delivers report session findings to target auditee account and marks status as Pending Review."""
    user = _require_auth(request)
    if user.get("role") not in ("admin", "auditor"):
        raise HTTPException(status_code=403, detail="Access denied. Only auditors/admins can deliver reports.")
    with force_master():
        db = SessionLocal()
        try:
            report = db.query(AuditReport).filter(AuditReport.session_id == req.session_id).first()
            if not report:
                raise HTTPException(status_code=404, detail="Audit session not found.")
            _assert_session_access(db, report, user)

            report.status = "Pending Review"
            report.scoping_note = f"Delivered to auditee account: {req.target_auditee} on {datetime.now().strftime('%Y-%m-%d %H:%M')}"
            
            # Save and flag findings for Shakthi DB auditee review
            db.query(Finding).filter(Finding.report_id == report.id).update({
                "is_saved_to_shakthi": True
            }, synchronize_session=False)
            
            db.commit()
            return {
                "success": True,
                "message": f"Report delivered to auditee account {req.target_auditee}.",
                "session_id": req.session_id,
                "target_auditee": req.target_auditee
            }
        except HTTPException:
            raise
        except Exception as e:
            db.rollback()
            print(f"[DELIVER REPORT ERROR] {e}", flush=True)
            raise HTTPException(status_code=500, detail="Operation failed. Please try again.")
        finally:
            db.close()

@router.get("/export-token-benchmark")
def api_export_token_benchmark(request: Request, session_id: Optional[str] = None):
    """Exports Excel spreadsheet containing token consumption, latency, text length, and file size benchmarks.

    Without a session_id (or "all"), this exports every session's telemetry --
    admin-only. With a specific session_id, the caller must own that session
    (same rule as _assert_session_access elsewhere): its creator, its
    assigned auditor/auditee, or admin.
    """
    auth_user = _require_auth(request)
    if not session_id or session_id.lower() == "all":
        if auth_user.get("role") != "admin":
            raise HTTPException(status_code=403, detail="Access denied. Admin only for the full export -- pass a session_id to export just your own session.")
    else:
        db_check = SessionLocal()
        try:
            with force_master():
                report_check = db_check.query(AuditReport).filter(AuditReport.session_id == session_id).first()
                if report_check:
                    _assert_session_access(db_check, report_check, auth_user)
                elif auth_user.get("role") != "admin":
                    raise HTTPException(status_code=403, detail="Access denied.")
        finally:
            db_check.close()
    import os
    import json
    from starlette.responses import FileResponse
    from src.backend.ai.tokens import generate_excel_benchmark_report, BENCHMARK_JSON_PATH, BENCHMARK_EXCEL_PATH

    records = []
    if os.path.exists(BENCHMARK_JSON_PATH):
        try:
            with open(BENCHMARK_JSON_PATH, "r", encoding="utf-8") as f:
                records = json.load(f)
        except Exception:
            records = []

    if session_id and session_id.lower() != "all":
        records = [r for r in records if str(r.get("session_id", "")).lower() == session_id.lower()]

    # A session's figures come from what was measured when the audit ran, not
    # from a reconstruction.
    #
    # This block used to rebuild the record out of the findings table, which
    # holds no telemetry at all: Finding has no latency_sec, prompt_tokens or
    # completion_tokens column, so every getattr fell through to its default and
    # each control was published as exactly 252.0 seconds, 490 prompt tokens and
    # 140 completion tokens. A six-control session reported 1512 seconds of
    # latency that never happened, identical for every session and every
    # control. extracted_text_chars was the constant 28809; scoping_mode came
    # from a ternary whose two branches were the same string; and a session with
    # no data produced a fully invented DEMO-BENCHMARK row that looked like a
    # real measurement.
    #
    # Worse, it did this by DISCARDING the honest record: record_token_metrics()
    # writes the real controls, latency, characters and mode when the run
    # finishes, and this replaced it.
    #
    # An audit appliance must not publish measurements that were never taken.
    # The recorded run is used as-is; the database contributes only facts it
    # genuinely holds (evidence files on disk, finding verdicts as they stand
    # after review); anything neither source has is left absent, so a reader can
    # tell "not measured" from "zero".
    if session_id and session_id.lower() != "all":
        db = SessionLocal()
        try:
            with force_master():
                report = db.query(AuditReport).filter(AuditReport.session_id == session_id).first()
                if report:
                    findings = db.query(Finding).filter(Finding.report_id == report.id).all()
                    ev_files = db.query(EvidenceFile).filter(EvidenceFile.report_id == report.id).all()

                    tot_bytes = 0
                    for ev in ev_files:
                        if ev.file_path and os.path.exists(ev.file_path):
                            tot_bytes += os.path.getsize(ev.file_path)

                    # The same resolution the compliance score uses, from the
                    # one module that owns this vocabulary -- not a second
                    # counting rule that can drift from it.
                    def _verdict(f):
                        return (str(getattr(f, "final_result", "") or "").strip().upper()
                                or _derive_final_result(getattr(f, "status", None), None))
                    verdicts = {
                        "compliant_count": sum(1 for f in findings if _verdict(f) == "COMPLIANT"),
                        "non_compliant_count": sum(1 for f in findings if _verdict(f) == "NON_COMPLIANT"),
                        "out_of_scope_count": sum(
                            1 for f in findings
                            if "SCOPE" in (str(getattr(f, "status", "") or "")).upper()),
                    }
                    # Per-control rows carry what a finding actually stores. The
                    # token and latency columns are absent rather than filled
                    # with a constant: the model never recorded them per control.
                    ctrls_detail = [{
                        "control_id": getattr(f, "control_id", "") or "",
                        "control_name": (getattr(f, "control_name", None)
                                         or getattr(f, "control_id", "") or ""),
                        "status": getattr(f, "status", None) or "",
                    } for f in findings]

                    measured = dict(records[0]) if records else None
                    if measured is not None:
                        # Every measured figure is kept. Only what the database
                        # holds more currently -- evidence on disk, verdicts
                        # after the auditor has reviewed them -- is refreshed.
                        db_rec = measured
                        if ev_files:
                            db_rec["files_count"] = len(ev_files)
                        if tot_bytes:
                            db_rec["file_size_kb"] = round(tot_bytes / 1024, 2)
                            db_rec["file_size_mb"] = round(tot_bytes / (1024 * 1024), 3)
                        if findings:
                            db_rec.update(verdicts)
                        db_rec["controls_detail"] = ctrls_detail
                    else:
                        # No telemetry was recorded for this session: an audit
                        # from before tracking existed, or one that never
                        # finished. Report what the database holds and say
                        # plainly that the rest was not measured.
                        db_rec = {
                            "timestamp": str(report.created_at or ""),
                            "session_id": session_id,
                            "folder_name": report.session_title or "",
                            "scoping_mode": report.framework or "",
                            "files_count": len(ev_files),
                            "file_size_kb": round(tot_bytes / 1024, 2),
                            "file_size_mb": round(tot_bytes / (1024 * 1024), 3),
                            "controls_audited_count": len(findings),
                            "telemetry_recorded": False,
                            "controls_detail": ctrls_detail,
                        }
                        db_rec.update(verdicts)
                    records = [db_rec]
        finally:
            db.close()

    short_sid = session_id[:8] if session_id else "full"
    target_filename = f"audit_token_benchmark_{short_sid}.xlsx"
    target_path = os.path.join("data", target_filename)
    excel_path = generate_excel_benchmark_report(records, target_path)

    return FileResponse(
        excel_path,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        filename=target_filename
    )


@router.post('/findings/{finding_id}/reject-doc')
def api_reject_doc_from_finding(finding_id: int, req: dict, request: Request):
    auth_user = _require_auth(request)
    db = SessionLocal()
    try:
        # doc_name/control_id/reason are raw auditor-typed free text -- route through
        # the same clean_safe_text validation as every other persisted free-text
        # field. reason in particular gets embedded into AuditorFeedback.finding,
        # which knowledge_loop.py injects verbatim into future audit prompts, so
        # leaving it unvalidated was the same injection risk api_import_feedback
        # explicitly guards against.
        try:
            doc_name = _clean_safe_text(req.get('doc_name', ''), 'Document Name', 255, required=True)
            control_id = _clean_safe_text(req.get('control_id', ''), 'Control ID', 100)
            reason = _clean_safe_text(req.get('reason', ''), 'Reason', 2000)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        with force_master():
            finding = db.query(Finding).filter(Finding.id == finding_id).first()
            if not finding:
                raise HTTPException(status_code=404, detail='Finding not found')
            report = db.query(AuditReport).filter(AuditReport.id == finding.report_id).first()
            if report:
                _assert_session_access(db, report, auth_user)
            current_docs = [s.strip() for s in (finding.source_files or '').split(',') if s.strip()]
            updated_docs = [s for s in current_docs if s != doc_name]
            finding.source_files = ', '.join(updated_docs)
            finding.is_saved_to_shakthi = True
            finding.human_verified = True
            ctrl_id = control_id or finding.control_id
            
            fb_comments = f"Auditor rejected document '{doc_name}'. Reason: {reason}" if reason else f"Auditor manually rejected document '{doc_name}' from evidence list."
            # reason is free-text the auditor typed -- redact the same as every
            # other AuditorFeedback write before it's stored (see knowledge_loop.py).
            db.add(AuditorFeedback(
                control_id=ctrl_id,
                evidence_snippet=redact_pii(f'Rejected evidence document: {doc_name} for control {ctrl_id}', ip_style="redact"),
                corrected_status='REJECTED',
                finding=redact_pii(f'Document {doc_name} was rejected by auditor for control {ctrl_id}', ip_style="redact"),
                auditor_comments=redact_pii(fb_comments)
            ))
            db.commit()
            return {'success': True, 'message': f'Document {doc_name} rejected and removed.', 'remaining_source_files': finding.source_files}
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail=f'Reject document failed: {e}')
    finally:
        db.close()

@router.post('/findings/{finding_id}/restore-doc')
def api_restore_doc_to_finding(finding_id: int, req: dict, request: Request):
    auth_user = _require_auth(request)
    db = SessionLocal()
    try:
        try:
            doc_name = _clean_safe_text(req.get('doc_name', ''), 'Document Name', 255, required=True)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        with force_master():
            finding = db.query(Finding).filter(Finding.id == finding_id).first()
            if not finding:
                raise HTTPException(status_code=404, detail='Finding not found')
            report = db.query(AuditReport).filter(AuditReport.id == finding.report_id).first()
            if report:
                _assert_session_access(db, report, auth_user)
            current_docs = [s.strip() for s in (finding.source_files or '').split(',') if s.strip()]
            if doc_name not in current_docs:
                current_docs.append(doc_name)
            finding.source_files = ', '.join(current_docs)
            db.commit()
            return {'success': True, 'message': f'Document {doc_name} restored.', 'remaining_source_files': finding.source_files}
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail=f'Restore document failed: {e}')
    finally:
        db.close()


# ── INTERRUPTED AUDIT SCAN RECOVERY ENDPOINTS (ShaktiDB + SQLite Dual Support) ──

@router.get('/interrupted-checkpoints')
def api_get_interrupted_checkpoints(request: Request, username: Optional[str] = Query(None)):
    auth_user = _require_auth(request)
    if username and username != auth_user.get("username") and auth_user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Access denied.")
    db = SessionLocal()
    try:
        # Admin role/user does not conduct audit scans — return empty list immediately
        if username and username.lower() in ("admin", "administrator", "root"):
            return {"success": True, "interrupted_sessions": []}

        with force_master():
            # Query AuditCheckpoint for incomplete scans
            query = db.query(AuditCheckpoint).filter(AuditCheckpoint.status.in_(["in_progress", "interrupted", "paused", "failed"]))
            checkpoints = query.order_by(AuditCheckpoint.updated_at.desc()).all()

            # Without ?username= nothing below filtered by owner, so any signed-in
            # user got every user's unfinished audits. The caller's own identity
            # applies then; an admin still sees all of them.
            if not username and auth_user.get("role") != "admin":
                username = auth_user.get("username") or ""

            # An audit that is still running has an in_progress checkpoint too.
            # Offering it as "interrupted" -- seen on a second sign-in while the
            # scan ran -- invited a Resume that starts the same work twice, or a
            # Discard that throws away a live run.
            with _bg_lock:
                _running_now = set(_bg_running)

            results = []
            for ck in checkpoints:
                if ck.session_id in _running_now or f"bg_{ck.session_id}" in _running_now:
                    continue
                # Retrieve session title & owner from AuditReport
                report = db.query(AuditReport).filter(AuditReport.session_id == ck.session_id).first()
                if username and report and report.created_by and report.created_by.lower() != username.lower():
                    continue  # Belongs to a different user — do not leak across users

                title = report.session_title if report else f"Audit Session {ck.session_id[:12]}"
                
                results.append({
                    "id": ck.id,
                    "session_id": ck.session_id,
                    "session_title": title,
                    "completed_batches": ck.completed_batches or 0,
                    "completed_controls": ck.completed_controls or 0,   # per-control granularity
                    "total_controls": ck.total_controls or 0,
                    "status": ck.status,
                    "updated_at": ck.updated_at.strftime("%Y-%m-%d %H:%M:%S") if ck.updated_at else ""
                })

            return {"success": True, "interrupted_sessions": results}
    except Exception as e:
        return {"success": False, "interrupted_sessions": [], "error": str(e)}
    finally:
        db.close()


def _load_json_or_none(raw):
    """Checkpoint side-data that failed to store or parse must not block a resume."""
    if not raw:
        return None
    try:
        return json.loads(raw)
    except Exception:
        return None


@router.post('/resume-checkpoint')
def api_resume_checkpoint(req: dict, background_tasks: BackgroundTasks, request: Request):
    auth_user = _require_auth(request)
    session_id = req.get("session_id")
    if not session_id:
        raise HTTPException(status_code=400, detail="Missing session_id")
    # Resuming a run that is still going would start the same controls a second time.
    _assert_session_not_running(session_id, "resume it")

    db = SessionLocal()
    try:
        with force_master():
            ck = db.query(AuditCheckpoint).filter(AuditCheckpoint.session_id == session_id).first()
            if not ck:
                raise HTTPException(status_code=404, detail="Checkpoint not found")
            if ck.status not in ("in_progress", "failed", "paused", "interrupted"):
                raise HTTPException(status_code=409, detail=f"Checkpoint is '{ck.status}' and cannot be resumed.")
            _report_for_ck = db.query(AuditReport).filter(AuditReport.session_id == session_id).first()
            if _report_for_ck:
                _assert_session_access(db, _report_for_ck, auth_user)

            ck.status = "in_progress"
            db.commit()

            # ── Per-control resume: collect control IDs already evaluated ──
            already_done_ids = []
            try:
                already_done_ids = json.loads(ck.completed_control_ids_json or "[]")
            except Exception:
                already_done_ids = []

            # Restore partial results into bg_results so UI can display them immediately
            try:
                partial = json.loads(ck.partial_results_json or "[]")
            except Exception:
                partial = []

            # Build files_data from stored context (no re-upload needed)
            selected_sls = json.loads(ck.selected_sls_json) if ck.selected_sls_json else []
            file_names = json.loads(ck.file_names_json) if ck.file_names_json else []

            # Reconstruct files_data list from stored context text
            context_text = ck.context_text or ""
            files_data = []
            import re as _re
            file_blocks = _re.split(r'--- FILE: (.+?) ---\n', context_text)
            if len(file_blocks) > 1:
                for fi in range(1, len(file_blocks), 2):
                    fname = file_blocks[fi].strip()
                    fcontent = file_blocks[fi + 1] if fi + 1 < len(file_blocks) else ""
                    files_data.append({"name": fname, "bytes": fcontent.encode("utf-8"), "text": fcontent})
            else:
                # Fallback: single virtual file
                files_data = [{"name": file_names[0] if file_names else "evidence.txt",
                               "bytes": context_text.encode("utf-8"), "text": context_text}]

            # /audit/start uses the raw session_id as bg_key. This used to use
            # "bg_<session_id>", so every progress update and result the resumed
            # run wrote landed under a key /audit/status never reads: the poll saw
            # is_running False, found the report already marked "Pending Review"
            # by the stopped run, and reported "completed" while the resume was
            # still working through the remaining controls.
            bg_key = session_id

            # Pre-seed bg_results with already-completed partial results so UI is not blank
            if partial:
                findings_so_far = [r for r in partial if (r.get("status") or "").upper() not in ("COMPLIANT", "ACCEPTED", "PASS")]
                resolved_so_far = [r["control_id"] for r in partial if (r.get("status") or "").upper() in ("COMPLIANT", "ACCEPTED", "PASS")]
                with _bg_lock:
                    _bg_results[bg_key] = {
                        "findings": findings_so_far,
                        "resolved_list": resolved_so_far,
                        "resolved_count": len(resolved_so_far),
                        "resolved_controls": set(resolved_so_far),
                        "context": context_text
                    }

            # Without this the resumed run was invisible to every consumer of
            # _bg_running: /audit/status reported it idle, the concurrency caps
            # ignored it, and /audit/stop had nothing to discard. Clearing the
            # stop flags matters just as much -- /audit/stop sets them under both
            # the raw session_id and "bg_<session_id>", the worker thread pops
            # only its own key on exit, and nothing here cleared them, so the
            # resumed run hit the loop's stop check on its very first control and
            # exited having evaluated nothing.
            with _bg_lock:
                if bg_key in _bg_running:
                    return {"success": True, "status": "already_running",
                            "message": "This audit is already running.", "session_id": session_id}
                _refuse_while_discovering(session_id)
                _bg_stop_flags.pop(bg_key, None)
                _bg_stop_flags.pop(f"bg_{session_id}", None)
                _bg_running.add(bg_key)
                _auditor_sessions[auth_user.get("username") or "auditor"].add(bg_key)

            print(
                f"[RESUME] Session {session_id}: resuming from control #{len(already_done_ids) + 1} "
                f"(skipping {len(already_done_ids)} already-done controls: {already_done_ids})",
                flush=True
            )

            # Rebuild the run the checkpoint recorded, not a default one. The
            # mode and the scoping payload were hardcoded to "Deep"/None here,
            # so a resumed Excel-scoped audit evaluated its remaining controls
            # against every uploaded file instead of the ones its checklist row
            # locked them to -- the second half of the audit was judged under
            # different rules from the first. Keyword arguments because
            # _run_ollama_bg takes custom_docs BEFORE custom_evidence, and the
            # positional form silently swapped them.
            _resume_mode = ck.audit_mode or "Deep"
            _resume_evidence = _load_json_or_none(ck.custom_evidence_json)
            _resume_docs = _load_json_or_none(ck.custom_docs_json)

            background_tasks.add_task(
                _run_ollama_bg,
                bg_key,
                files_data,
                selected_sls,
                ck.ai_model or "google_gemma-4-E4B-it-Q4_K_M.gguf",
                session_id=session_id,
                audit_mode=_resume_mode,
                custom_docs=_resume_docs,
                custom_evidence=_resume_evidence,
                # Read back from the checkpoint: a resumed Customize run must stay
                # a Customize run, not revert to the policy+evidence rule.
                scoping_mode=getattr(ck, "scoping_mode", None),
                file_registry=None,
                already_done_ids=already_done_ids,   # ← per-control skip list
                username=auth_user.get("username"),
            )

            return {
                "success": True,
                "message": f"Scan resumed from control #{len(already_done_ids) + 1}",
                "session_id": session_id,
                "skipped_controls": len(already_done_ids),
                "already_done_ids": already_done_ids
            }
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        # The slot is reserved before the task is queued, so an error after that
        # point would otherwise leave the session marked running forever -- and
        # a session stuck in _bg_running can never be started or resumed again.
        with _bg_lock:
            _bg_running.discard(session_id)
            _auditor_sessions[auth_user.get("username") or "auditor"].discard(session_id)
        print(f"[RESUME CHECKPOINT ERROR] {e}", flush=True)
        raise HTTPException(status_code=500, detail="Resume checkpoint failed. Please try again.")
    finally:
        db.close()


@router.post('/discard-checkpoint')
def api_discard_checkpoint(req: dict, request: Request):
    auth_user = _require_auth(request)
    session_id = req.get("session_id")
    if not session_id:
        raise HTTPException(status_code=400, detail="Missing session_id")
    # A running audit keeps writing to its checkpoint; discarding it under the run
    # leaves a live scan with no record to resume from if it is then stopped.
    _assert_session_not_running(session_id, "discard its progress")

    db = SessionLocal()
    try:
        with force_master():
            report = db.query(AuditReport).filter(AuditReport.session_id == session_id).first()
            if report:
                _assert_session_access(db, report, auth_user)
            ck = db.query(AuditCheckpoint).filter(AuditCheckpoint.session_id == session_id).first()
            if ck:
                ck.status = "discarded"
                db.commit()
            return {"success": True, "message": f"Checkpoint {session_id} discarded"}
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        print(f"[DISCARD CHECKPOINT ERROR] {e}", flush=True)
        raise HTTPException(status_code=500, detail="Discard failed. Please try again.")
    finally:
        db.close()

