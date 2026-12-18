# -*- coding: utf-8 -*-
"""Privacy modules API (/api/privacy): Assessments, DPIA, Privacy notices and policies (DPDP).

Who may do what:
  - an auditor or admin manages everything: templates, assessments, DPIAs, risks, registers,
    policies and the settings;
  - any signed-in user answers the questions assigned to them, comments, attaches files, and
    approves what they are named reviewer or approver of;
  - nobody approves what they submitted, or a policy version they wrote (maker-checker).

The logic lives in src/backend/privacy/; this file checks who is asking, reads and writes the
pv_* tables, and records every change in pv_events (the audit trail). The schema of this API is
served, to signed-in users only, at /api/privacy/openapi.json.
"""
import json
import os
import re
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel, Field

from src.backend.api.login import _require_auth
from src.backend.privacy import builtin, engine, exports
from src.backend.privacy import policies as pol
from src.backend.privacy import questionnaire as qn
from src.backend.privacy import risk as rk
from src.backend.shared import paths as _paths
from src.database.db import (SessionLocal, force_master, PvAnswer, PvAssessment, PvAssessmentVersion, PvAssignment,
                             PvAttachment, PvComment, PvEvent, PvLink, PvNotification, PvPolicy, PvPolicyVersion,
                             PvRegister, PvRisk, PvSetting, PvTemplate, PvTemplateVersion, User)

router = APIRouter(prefix="/privacy", tags=["privacy"])

STATUS_LABELS = {"draft": "Draft", "sent": "Sent", "in_progress": "In progress", "submitted": "Submitted",
                 "in_review": "In review", "returned": "Returned", "approved": "Approved", "cancelled": "Cancelled"}
KIND_LABELS = {"assessment": "Assessment", "dpia": "DPIA", "vendor": "Vendor assessment"}
RISK_STATUS_LABELS = {"open": "Open", "in_treatment": "In treatment", "accepted": "Accepted", "closed": "Closed"}
REGISTER_KINDS = {"process": "Business process", "data_element": "Personal data element", "processor": "Data Processor",
                  "purpose": "Purpose"}
DATA_CATEGORIES = ("identity", "contact", "gov_id", "financial", "credit", "biometric", "health", "location", "online",
                   "other")
EDITABLE = ("draft", "sent", "in_progress", "returned")
REVIEWABLE = ("submitted", "in_review")
ALLOWED_UPLOADS = (".pdf", ".docx", ".doc", ".xlsx", ".xls", ".csv", ".txt", ".md", ".png", ".jpg", ".jpeg",
                   ".pptx", ".zip", ".json", ".xml", ".vsdx", ".drawio", ".html", ".htm")
MAX_UPLOAD = 20 * 1024 * 1024
_DAY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


# ── basics ───────────────────────────────────────────────────────────────────
def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _iso(dt) -> Optional[str]:
    return dt.isoformat() + "Z" if dt else None


def _short(dt) -> str:
    return dt.strftime("%Y-%m-%d %H:%M") if dt else ""


def _day(v, field: str) -> Optional[str]:
    if v in (None, ""):
        return None
    s = str(v).strip()
    if not _DAY_RE.match(s) or engine.parse_day(s) is None:
        raise HTTPException(status_code=400, detail=f"{field} must be a date (YYYY-MM-DD).")
    return s


def _user(request: Request) -> dict:
    u = _require_auth(request)
    return {"username": u.get("username") or "", "role": (u.get("role") or "").lower()}


def _is_staff(u: dict) -> bool:
    return u["role"] in ("auditor", "admin")


def _need_staff(u: dict, what: str = "do this"):
    if not _is_staff(u):
        raise HTTPException(status_code=403, detail=f"Only auditors and admins can {what}.")


_seeded = set()
_seed_lock = threading.Lock()


def _ensure_seed(db):
    key = str(db.get_bind().url)
    if key in _seeded:
        return
    with _seed_lock:
        if key in _seeded:
            return
        builtin.ensure_builtins(db, PvTemplate, PvTemplateVersion, _now())
        db.commit()
        _seeded.add(key)


@contextmanager
def _session():
    with force_master():
        db = SessionLocal()
        try:
            _ensure_seed(db)
            yield db
        finally:
            db.close()


def _set(obj, attr: str, new, label: str, changed: List[str]):
    """Sets obj.attr and notes the change, when the value really changes."""
    if getattr(obj, attr) != new:
        setattr(obj, attr, new)
        changed.append(label)


def _not_deleted(col):
    return (col == False) | (col.is_(None))  # noqa: E712


def _setting(db, key: str, default):
    row = db.query(PvSetting).filter(PvSetting.key == key).first()
    if row is None or not row.value:
        return json.loads(json.dumps(default))
    try:
        return json.loads(row.value)
    except ValueError:
        return json.loads(json.dumps(default))


def _put_setting(db, key: str, value, actor: str):
    row = db.query(PvSetting).filter(PvSetting.key == key).first()
    if row is None:
        row = PvSetting(key=key)
        db.add(row)
    row.value, row.updated_by, row.updated_at = json.dumps(value), actor, _now()


def _risk_cfg(db) -> dict:
    try:
        return rk.normalize_config(_setting(db, "risk_config", rk.DEFAULT_CONFIG))
    except rk.ConfigError:
        return rk.normalize_config(rk.DEFAULT_CONFIG)


def _org(db) -> dict:
    return _setting(db, "org", {})


def _usernames(db) -> Dict[str, str]:
    return {u.username: (u.role or "").lower() for u in db.query(User).all()}


def _attachment_dir() -> str:
    d = os.path.join(_paths.PRIVACY_DIR, "files")
    os.makedirs(d, exist_ok=True)
    return d


def _download(data: bytes, filename: str, media: str) -> Response:
    safe = re.sub(r"[^A-Za-z0-9._\- ]+", "_", filename)[:150] or "download"
    return Response(content=data, media_type=media, headers={"Content-Disposition": f'attachment; filename="{safe}"'})


# ── users and settings ───────────────────────────────────────────────────────
@router.get("/users")
def api_users(request: Request):
    """Accounts that can be assigned questions or named reviewers."""
    u = _user(request)
    _need_staff(u, "list users")
    with _session() as db:
        return {"users": [{"username": n, "role": r} for n, r in sorted(_usernames(db).items())]}


@router.get("/settings")
def api_settings(request: Request):
    _user(request)
    with _session() as db:
        return {"risk": _risk_cfg(db), "org": _org(db), "defaults": rk.DEFAULT_CONFIG,
                "org_fields": list(pol.ORG_FIELDS)}


class RiskConfigBody(BaseModel):
    likelihood_labels: List[str]
    impact_labels: List[str]
    levels: List[dict]
    score_levels: List[dict]
    reminder_days: int = 3
    escalate_after_days: int = 1


@router.put("/settings/risk")
def api_put_risk(request: Request, body: RiskConfigBody):
    """Likelihood and impact labels, risk levels and colours, questionnaire score bands, reminder days."""
    u = _user(request)
    _need_staff(u, "change the risk settings")
    try:
        cfg = rk.normalize_config(body.model_dump())
    except rk.ConfigError as e:
        raise HTTPException(status_code=400, detail=str(e))
    with _session() as db:
        _put_setting(db, "risk_config", cfg, u["username"])
        engine.log(db, "settings", None, "risk_settings_changed", u["username"], cfg, _now())
        db.commit()
        return {"risk": cfg}


class OrgBody(BaseModel):
    organisation: str = Field("", max_length=200)
    address: str = Field("", max_length=300)
    website: str = Field("", max_length=200)
    contact_person: str = Field("", max_length=120)
    contact_email: str = Field("", max_length=200)
    contact_phone: str = Field("", max_length=60)
    grievance_officer: str = Field("", max_length=120)
    grievance_email: str = Field("", max_length=200)
    dpo_name: str = Field("", max_length=120)
    sdf: bool = False


@router.put("/settings/org")
def api_put_org(request: Request, body: OrgBody):
    """The organisation profile that fills policy templates; sdf = notified Significant Data Fiduciary."""
    u = _user(request)
    _need_staff(u, "change the organisation profile")
    with _session() as db:
        org = {k: (v.strip() if isinstance(v, str) else v) for k, v in body.model_dump().items()}
        _put_setting(db, "org", org, u["username"])
        engine.log(db, "settings", None, "organisation_changed", u["username"], {"sdf": org["sdf"]}, _now())
        db.commit()
        return {"org": org}


# ── templates ────────────────────────────────────────────────────────────────
def _template(db, tid: int) -> PvTemplate:
    t = db.query(PvTemplate).filter(PvTemplate.id == tid, _not_deleted(PvTemplate.is_deleted)).first()
    if t is None:
        raise HTTPException(status_code=404, detail="Template not found.")
    return t


def _version(db, tid: int, version: Optional[int] = None) -> Optional[PvTemplateVersion]:
    q = db.query(PvTemplateVersion).filter(PvTemplateVersion.template_id == tid)
    if version:
        return q.filter(PvTemplateVersion.version == version).first()
    return q.order_by(PvTemplateVersion.version.desc()).first()


def _template_view(db, t: PvTemplate, full: bool = False) -> dict:
    draft = json.loads(t.draft_json) if t.draft_json else {"sections": []}
    n_q = sum(1 for _ in qn.questions(draft))
    latest = _version(db, t.id)
    unpublished = bool(latest is None or json.loads(latest.content_json) != draft)
    v = {"id": t.id, "code": t.code, "name": t.name, "kind": t.kind, "kind_label": KIND_LABELS.get(t.kind, t.kind),
         "regulation": t.regulation or "", "description": t.description or "", "built_in": bool(t.built_in),
         "version": t.current_version or 0, "questions": n_q, "sections": len(draft.get("sections", [])),
         "unpublished_changes": unpublished and not t.built_in, "updated_at": _iso(t.updated_at or t.created_at),
         "in_use": db.query(PvAssessment).filter(PvAssessment.template_id == t.id,
                                                 _not_deleted(PvAssessment.is_deleted)).count()}
    if full:
        v["draft"] = draft
        v["versions"] = [{"version": x.version, "note": x.note or "", "created_by": x.created_by,
                          "created_at": _iso(x.created_at)}
                         for x in db.query(PvTemplateVersion).filter(PvTemplateVersion.template_id == t.id)
                         .order_by(PvTemplateVersion.version.desc())]
        v["events"] = _events(db, "template", t.id)
    return v


@router.get("/templates")
def api_templates(request: Request, kind: str = ""):
    _user(request)
    with _session() as db:
        q = db.query(PvTemplate).filter(_not_deleted(PvTemplate.is_deleted))
        if kind:
            q = q.filter(PvTemplate.kind == kind)
        ts = q.order_by(PvTemplate.built_in.desc(), PvTemplate.name).all()
        return {"templates": [_template_view(db, t) for t in ts], "types": qn.TYPE_LABELS}


@router.get("/templates/{tid}")
def api_template(tid: int, request: Request):
    _user(request)
    with _session() as db:
        return _template_view(db, _template(db, tid), full=True)


@router.get("/templates/{tid}/versions/{version}")
def api_template_version(tid: int, version: int, request: Request):
    _user(request)
    with _session() as db:
        _template(db, tid)
        v = _version(db, tid, version)
        if v is None:
            raise HTTPException(status_code=404, detail="Version not found.")
        return {"version": v.version, "note": v.note, "content": json.loads(v.content_json),
                "created_by": v.created_by, "created_at": _iso(v.created_at)}


class TemplateBody(BaseModel):
    name: str = Field(..., min_length=2, max_length=200)
    kind: str = Field("assessment", pattern="^(assessment|dpia|vendor)$")
    regulation: str = Field("Custom", max_length=50)
    description: str = Field("", max_length=2000)
    content: Optional[dict] = None


def _new_code(db, name: str) -> str:
    base = qn.slug(name, 60).replace("_", "-")
    code, n = base, 2
    while db.query(PvTemplate).filter(PvTemplate.code == code).first():
        code, n = f"{base}-{n}", n + 1
    return code


def _publish(db, t: PvTemplate, content: dict, note: str, actor: str) -> int:
    v = (t.current_version or 0) + 1
    db.add(PvTemplateVersion(template_id=t.id, version=v, content_json=json.dumps(content), note=note[:300],
                             created_by=actor, created_at=_now()))
    t.current_version, t.updated_at = v, _now()
    engine.log(db, "template", t.id, "published", actor, {"version": v, "note": note[:300]}, _now())
    return v


_STARTER = {"sections": [{"key": "s1", "title": "General", "questions": [
    {"key": "q1", "text": "First question", "type": "yes_no", "required": True}]}]}


@router.post("/templates")
def api_create_template(request: Request, body: TemplateBody):
    """A new questionnaire, as a draft (publish it to use it)."""
    u = _user(request)
    _need_staff(u, "create questionnaires")
    try:
        content = qn.normalize(body.content or _STARTER)
    except qn.ContentError as e:
        raise HTTPException(status_code=400, detail=str(e))
    with _session() as db:
        t = PvTemplate(code=_new_code(db, body.name), name=body.name.strip(), kind=body.kind,
                       regulation=body.regulation.strip() or "Custom", description=body.description.strip(),
                       built_in=False, draft_json=json.dumps(content), current_version=0,
                       created_by=u["username"], created_at=_now())
        db.add(t)
        db.flush()
        engine.log(db, "template", t.id, "created", u["username"], {"name": t.name}, _now())
        db.commit()
        return _template_view(db, t, full=True)


class TemplateUpdate(BaseModel):
    name: Optional[str] = Field(None, min_length=2, max_length=200)
    description: Optional[str] = Field(None, max_length=2000)
    regulation: Optional[str] = Field(None, max_length=50)
    content: Optional[dict] = None


@router.put("/templates/{tid}")
def api_update_template(tid: int, request: Request, body: TemplateUpdate):
    """Saves the working copy. Assessments already started keep the version they began on."""
    u = _user(request)
    _need_staff(u, "edit questionnaires")
    with _session() as db:
        t = _template(db, tid)
        if t.built_in:
            raise HTTPException(status_code=403, detail="A template that ships cannot be changed: copy it, then edit the copy.")
        if body.content is not None:
            try:
                t.draft_json = json.dumps(qn.normalize(body.content))
            except qn.ContentError as e:
                raise HTTPException(status_code=400, detail=str(e))
        for f in ("name", "description", "regulation"):
            val = getattr(body, f)
            if val is not None:
                setattr(t, f, val.strip())
        t.updated_at = _now()
        engine.log(db, "template", t.id, "draft_saved", u["username"], None, _now())
        db.commit()
        return _template_view(db, t, full=True)


class PublishBody(BaseModel):
    note: str = Field("", max_length=300)


@router.post("/templates/{tid}/publish")
def api_publish_template(tid: int, request: Request, body: Optional[PublishBody] = None):
    u = _user(request)
    _need_staff(u, "publish questionnaires")
    with _session() as db:
        t = _template(db, tid)
        if t.built_in:
            raise HTTPException(status_code=403, detail="A template that ships is published with the product.")
        draft = qn.normalize(json.loads(t.draft_json))
        latest = _version(db, t.id)
        if latest is not None and json.loads(latest.content_json) == draft:
            raise HTTPException(status_code=409, detail=f"Nothing changed since version {latest.version}.")
        _publish(db, t, draft, (body.note if body else "") or "", u["username"])
        db.commit()
        return _template_view(db, t, full=True)


class CopyBody(BaseModel):
    name: str = Field(..., min_length=2, max_length=200)


@router.post("/templates/{tid}/copy")
def api_copy_template(tid: int, request: Request, body: CopyBody):
    u = _user(request)
    _need_staff(u, "copy questionnaires")
    with _session() as db:
        src = _template(db, tid)
        t = PvTemplate(code=_new_code(db, body.name), name=body.name.strip(), kind=src.kind, regulation=src.regulation,
                       description=src.description, built_in=False, draft_json=src.draft_json, current_version=0,
                       created_by=u["username"], created_at=_now())
        db.add(t)
        db.flush()
        _publish(db, t, json.loads(src.draft_json), f"Copied from {src.name} v{src.current_version}", u["username"])
        engine.log(db, "template", t.id, "copied", u["username"], {"from": src.id}, _now())
        db.commit()
        return _template_view(db, t, full=True)


@router.delete("/templates/{tid}")
def api_delete_template(tid: int, request: Request):
    u = _user(request)
    _need_staff(u, "remove questionnaires")
    with _session() as db:
        t = _template(db, tid)
        if t.built_in:
            raise HTTPException(status_code=403, detail="A template that ships cannot be removed.")
        t.is_deleted, t.updated_at = True, _now()
        engine.log(db, "template", t.id, "removed", u["username"], None, _now())
        db.commit()
        return {"success": True}


@router.get("/templates/{tid}/export")
def api_export_template(tid: int, request: Request, format: str = "xlsx", version: int = 0):
    """A template (a published version, or the working copy when version is 0) as Excel or JSON."""
    u = _user(request)
    with _session() as db:
        t = _template(db, tid)
        if version:
            v = _version(db, tid, version)
            if v is None:
                raise HTTPException(status_code=404, detail="Version not found.")
            content, label = json.loads(v.content_json), f"v{v.version}"
        else:
            content, label = json.loads(t.draft_json), "working-copy"
        engine.log(db, "template", t.id, "exported", u["username"], {"format": format, "version": version or None}, _now())
        db.commit()
        name = f"{t.code}-{label}"
        if format == "json":
            payload = {"name": t.name, "kind": t.kind, "regulation": t.regulation, "description": t.description,
                       "version": version or None, "content": content}
            return _download(json.dumps(payload, indent=2).encode("utf-8"), name + ".json", "application/json")
        if format != "xlsx":
            raise HTTPException(status_code=400, detail="format is xlsx or json.")
        return _download(qn.export_xlsx(t.name, content), name + ".xlsx",
                         "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")


@router.post("/templates/import")
async def api_import_template(request: Request, file: UploadFile = File(...), name: str = Form(""),
                              kind: str = Form("assessment")):
    """An existing questionnaire from Excel, CSV or JSON, published as version 1."""
    u = _user(request)
    _need_staff(u, "import questionnaires")
    if kind not in KIND_LABELS:
        raise HTTPException(status_code=400, detail="kind is assessment, dpia or vendor.")
    data = await file.read()
    if len(data) > MAX_UPLOAD:
        raise HTTPException(status_code=413, detail="The file is larger than 20 MB.")
    try:
        content = qn.import_file(file.filename or "", data)
    except qn.ContentError as e:
        raise HTTPException(status_code=400, detail=str(e))
    meta = {}
    if (file.filename or "").lower().endswith(".json"):
        try:
            obj = json.loads(data.decode("utf-8-sig"))
            meta = obj if isinstance(obj, dict) else {}
        except ValueError:
            meta = {}
    title = (name or meta.get("name") or os.path.splitext(file.filename or "Imported questionnaire")[0]).strip()[:200]
    with _session() as db:
        t = PvTemplate(code=_new_code(db, title), name=title, kind=meta.get("kind") if meta.get("kind") in KIND_LABELS else kind,
                       regulation=(meta.get("regulation") or "Imported")[:50], description=(meta.get("description") or "")[:2000],
                       built_in=False, draft_json=json.dumps(content), current_version=0,
                       created_by=u["username"], created_at=_now())
        db.add(t)
        db.flush()
        engine.log(db, "template", t.id, "imported", u["username"], {"file": file.filename}, _now())
        _publish(db, t, content, f"Imported from {file.filename}", u["username"])
        db.commit()
        return _template_view(db, t, full=True)


# ── assessments: helpers ─────────────────────────────────────────────────────
def _assessment(db, aid: int) -> PvAssessment:
    a = db.query(PvAssessment).filter(PvAssessment.id == aid, _not_deleted(PvAssessment.is_deleted)).first()
    if a is None:
        raise HTTPException(status_code=404, detail="Assessment not found.")
    return a


def _content(db, a: PvAssessment) -> dict:
    v = db.query(PvTemplateVersion).filter(PvTemplateVersion.id == a.template_version_id).first()
    return json.loads(v.content_json) if v else {"sections": []}


def _answers(db, aid: int) -> Dict[str, PvAnswer]:
    return {x.question_key: x for x in db.query(PvAnswer).filter(PvAnswer.assessment_id == aid)}


def _values(rows: Dict[str, PvAnswer]) -> Dict[str, object]:
    out = {}
    for k, r in rows.items():
        try:
            out[k] = json.loads(r.value_json) if r.value_json is not None else None
        except ValueError:
            out[k] = None
    return out


def _files(db, aid: int) -> List[PvAttachment]:
    return (db.query(PvAttachment).filter(PvAttachment.owner_type == "assessment", PvAttachment.owner_id == aid,
                                          _not_deleted(PvAttachment.is_deleted)).order_by(PvAttachment.id).all())


def _files_by_key(files: List[PvAttachment]) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for f in files:
        if f.question_key:
            out[f.question_key] = out.get(f.question_key, 0) + 1
    return out


def _assignments(db, aid: int) -> List[PvAssignment]:
    return db.query(PvAssignment).filter(PvAssignment.assessment_id == aid).order_by(PvAssignment.id).all()


def _approvals(a: PvAssessment) -> List[dict]:
    try:
        return json.loads(a.approvals_json or "[]")
    except ValueError:
        return []


def _approvers(a: PvAssessment) -> List[str]:
    """The named reviewers and the approver."""
    names = [r["username"] for r in engine.reviewers_of(a) if r.get("username")]
    if a.approver and a.approver not in names:
        names.append(a.approver)
    return names


def _needed(a: PvAssessment) -> List[str]:
    """Whose approval approves it: every named reviewer and approver except the person who
    submitted it (maker-checker). None named, or only the submitter: any auditor or admin
    other than the submitter."""
    return [n for n in _approvers(a) if n != a.submitted_by]


def _reviewer_rows(a: PvAssessment) -> List[dict]:
    rows = [dict(r) for r in engine.reviewers_of(a) if r.get("username")]
    if a.approver and a.approver not in {r["username"] for r in rows}:
        rows.append({"username": a.approver, "role": "Approver"})
    return rows


def _assigned_keys(content: dict, assigns: List[PvAssignment], username: str) -> set:
    mine = [x for x in assigns if x.assignee == username]
    keys = set()
    for s, q in qn.questions(content):
        for x in mine:
            if (x.scope == "section" and x.scope_key == s["key"]) or (x.scope == "question" and x.scope_key == q["key"]):
                keys.add(q["key"])
    return keys


def _can_view(a: PvAssessment, u: dict, assigns: List[PvAssignment]) -> bool:
    if _is_staff(u):
        return True
    n = u["username"]
    return (n in {x.assignee for x in assigns} or n in _approvers(a) or n == a.owner)


def _load(db, aid: int, u: dict):
    a = _assessment(db, aid)
    assigns = _assignments(db, aid)
    if not _can_view(a, u, assigns):
        raise HTTPException(status_code=403, detail="You are not a respondent or reviewer of this assessment.")
    return a, assigns


def _may_answer(a: PvAssessment, u: dict, content: dict, assigns: List[PvAssignment]):
    """'all', a set of question keys, or None."""
    if a.status not in EDITABLE:
        return None
    if _is_staff(u):
        return "all"
    keys = _assigned_keys(content, assigns, u["username"])
    return keys or None


def _risks(db, aid: int) -> List[PvRisk]:
    return (db.query(PvRisk).filter(PvRisk.assessment_id == aid, _not_deleted(PvRisk.is_deleted))
            .order_by(PvRisk.id).all())


def _risk_view(r: PvRisk, cfg: dict) -> dict:
    ins = r.inherent_score or rk.clamp(r.likelihood) * rk.clamp(r.impact)
    res = rk.residual(r)
    li, lr = rk.level(ins, cfg), rk.level(res, cfg) if res else None
    return {"id": r.id, "assessment_id": r.assessment_id, "title": r.title, "description": r.description or "",
            "category": r.category or "", "likelihood": r.likelihood, "impact": r.impact, "inherent": ins,
            "inherent_level": li["name"], "inherent_color": li["color"], "mitigation": r.mitigation or "",
            "owner": r.owner or "", "due_date": r.due_date or "", "residual_likelihood": r.residual_likelihood,
            "residual_impact": r.residual_impact, "residual": res, "residual_level": lr["name"] if lr else None,
            "residual_color": lr["color"] if lr else None, "status": r.status,
            "status_label": RISK_STATUS_LABELS.get(r.status, r.status), "auto": bool(r.source_key),
            "acceptance_note": r.acceptance_note or "", "created_at": _iso(r.created_at),
            "updated_at": _iso(r.updated_at), "closed_at": _iso(r.closed_at)}


def _links(db, aid: int) -> List[PvRegister]:
    ids = [l.register_id for l in db.query(PvLink).filter(PvLink.assessment_id == aid)]
    return (db.query(PvRegister).filter(PvRegister.id.in_(ids)).order_by(PvRegister.kind, PvRegister.name).all()
            if ids else [])


def _overdue(a: PvAssessment) -> bool:
    d = engine.parse_day(a.due_date)
    return bool(d and a.status in EDITABLE + REVIEWABLE and d < _now().date())


def _rescore(db, a: PvAssessment, content: dict, values: dict, cfg: dict):
    a.score = qn.score(content, values)
    band = rk.score_band(a.score, cfg)
    a.score_level = band["name"] if band else None


class _Default(dict):
    def __missing__(self, k):
        return ""


_EVENT_TEXT = {
    "created": "Created", "answered": "Answered {n} question(s)", "cleared": "Cleared {n} answer(s)",
    "assigned": "Assignments set ({n})", "sent": "Sent to the respondents", "submitted": "Submitted (version {version})",
    "review_started": "Review started", "items_reviewed": "Marked {n} item(s) reviewed",
    "returned": "Returned: {reason}", "approved": "Approved{as_role}", "fully_approved": "Approved by all reviewers (version {version})",
    "cancelled": "Cancelled", "comment": "Commented{on}", "attachment_added": "Attached {file}",
    "attachment_removed": "Removed {file}", "risk_added": "Risk added: {title}", "risk_updated": "Risk {id} updated: {fields}",
    "risk_removed": "Risk {id} removed", "risks_raised": "{n} risk(s) raised by the answers",
    "follow_up_started": "Follow-up assessment #{new_id} started: {reason}", "links_updated": "Links set ({n})",
    "exported": "Exported as {format}", "updated": "Details changed: {fields}", "reminder_sent": "Reminder sent (due {due})",
    "escalated": "Escalated: {days_overdue} day(s) overdue", "next_run_started": "Next scheduled run started (#{new_id})",
    "flagged_for_review": "Flagged for re-assessment: {reason}", "reassessment_started": "Re-assessment #{new_id} started",
    "reassessed": "Re-assessed in #{new_id}", "prefilled": "Pre-filled {n} answer(s) from #{from_id}",
}


def _event_text(e: PvEvent) -> str:
    try:
        d = json.loads(e.detail_json) if e.detail_json else {}
    except ValueError:
        d = {}
    d = dict(d) if isinstance(d, dict) else {}
    d.setdefault("n", len(d.get("keys", [])) if isinstance(d.get("keys"), list) else d.get("n", ""))
    d["as_role"] = f" as {d['role']}" if d.get("role") else ""
    d["on"] = f" on {d['question']}" if d.get("question") else ""
    if isinstance(d.get("fields"), list):
        d["fields"] = ", ".join(d["fields"])
    tpl = _EVENT_TEXT.get(e.action)
    if not tpl:
        return e.action.replace("_", " ").capitalize()
    try:
        return tpl.format_map(_Default({k: ("" if v is None else v) for k, v in d.items()}))
    except (KeyError, ValueError, IndexError):
        return e.action.replace("_", " ").capitalize()


def _events(db, entity: str, eid: int, limit: int = 200) -> List[dict]:
    rows = (db.query(PvEvent).filter(PvEvent.entity == entity, PvEvent.entity_id == eid)
            .order_by(PvEvent.id.desc()).limit(limit).all())
    return [{"at": _iso(e.at), "actor": e.actor, "action": e.action, "text": _event_text(e)} for e in rows]


def _snapshot(db, a: PvAssessment, actor: str, cfg: dict) -> int:
    last = (db.query(PvAssessmentVersion).filter(PvAssessmentVersion.assessment_id == a.id)
            .order_by(PvAssessmentVersion.version.desc()).first())
    v = (last.version if last else 0) + 1
    db.add(PvAssessmentVersion(assessment_id=a.id, version=v, status=a.status,
                               answers_json=json.dumps(_values(_answers(db, a.id))),
                               risks_json=json.dumps([_risk_view(r, cfg) for r in _risks(db, a.id)]),
                               created_by=actor, created_at=_now()))
    return v


def _create(db, t: PvTemplate, v: PvTemplateVersion, *, title: str, owner: str, actor: str, approver=None,
            reviewers=None, due_date=None, recurrence="none", previous: Optional[PvAssessment] = None,
            parent_id=None, trigger_reason=None, link_ids=None, consent_ref=None, copy_from=None) -> PvAssessment:
    now = _now()
    a = PvAssessment(kind=t.kind, title=title[:200], template_id=t.id, template_version_id=v.id, status="draft",
                     owner=owner, approver=approver, reviewers_json=json.dumps(reviewers or []), approvals_json="[]",
                     due_date=due_date, recurrence=recurrence or "none", previous_id=previous.id if previous else None,
                     parent_id=parent_id, trigger_reason=(trigger_reason or "")[:300] or None, consent_ref=consent_ref,
                     created_by=actor, created_at=now, updated_at=now)
    db.add(a)
    db.flush()
    engine.log(db, "assessment", a.id, "created", actor, {"template": t.code, "version": v.version}, now)
    content = json.loads(v.content_json)
    if previous is not None:
        old = _values(_answers(db, previous.id))
        filled = qn.prefill(content, old)
        for k, val in filled.items():
            db.add(PvAnswer(assessment_id=a.id, question_key=k, value_json=json.dumps(val), source="previous",
                            answered_by=actor, answered_at=now))
        if filled:
            engine.log(db, "assessment", a.id, "prefilled", actor, {"n": len(filled), "from_id": previous.id}, now)
        _rescore(db, a, content, filled, _risk_cfg(db))
    src = copy_from or previous
    if src is not None:
        for x in _assignments(db, src.id):
            db.add(PvAssignment(assessment_id=a.id, scope=x.scope, scope_key=x.scope_key, assignee=x.assignee,
                                assigned_by=actor, assigned_at=now))
        if link_ids is None:
            link_ids = [l.register_id for l in db.query(PvLink).filter(PvLink.assessment_id == src.id)]
    for rid in sorted(set(link_ids or [])):
        db.add(PvLink(assessment_id=a.id, register_id=rid))
    return a


def _start_next(db, prev: PvAssessment, now: datetime) -> PvAssessment:
    """The scheduler's next run of a recurring assessment: latest template version, pre-filled."""
    t = db.query(PvTemplate).filter(PvTemplate.id == prev.template_id).first()
    v = _version(db, t.id)
    due = None
    d0, c0 = engine.parse_day(prev.due_date), prev.created_at
    if d0 and c0:
        due = (now.date() + timedelta(days=max(7, (d0 - c0.date()).days))).isoformat()
    a = _create(db, t, v, title=prev.title, owner=prev.owner, actor="schedule", approver=prev.approver,
                reviewers=engine.reviewers_of(prev), due_date=due, recurrence=prev.recurrence, previous=prev,
                consent_ref=prev.consent_ref)
    return a


def _summary_row(db, a: PvAssessment, cfg: dict, tnames: Dict[int, str]) -> dict:
    content = _content(db, a)
    values = _values(_answers(db, a.id))
    prog = qn.progress(content, values, _files_by_key(_files(db, a.id)))
    risks = _risks(db, a.id)
    open_r = [r for r in risks if r.status in ("open", "in_treatment")]
    worst = max(((rk.residual(r) or r.inherent_score) for r in open_r), default=None)
    band = rk.score_band(a.score, cfg) if a.score is not None else None
    wl = rk.level(worst, cfg) if worst else None
    return {"id": a.id, "kind": a.kind, "kind_label": KIND_LABELS.get(a.kind, a.kind), "title": a.title,
            "template": tnames.get(a.template_id, ""), "template_id": a.template_id, "status": a.status, "status_label": STATUS_LABELS.get(a.status, a.status),
            "owner": a.owner or "", "approver": a.approver or "",
            "reviewers": [r.get("username") for r in engine.reviewers_of(a)],
            "due_date": a.due_date or "", "overdue": _overdue(a), "recurrence": a.recurrence or "none",
            "progress": prog, "score": a.score, "score_level": a.score_level, "score_color": band["color"] if band else None,
            "open_risks": len(open_r), "worst_open_risk": wl["name"] if wl else None,
            "worst_open_color": wl["color"] if wl else None, "needs_review": bool(a.needs_review),
            "created_at": _iso(a.created_at), "updated_at": _iso(a.updated_at or a.created_at),
            "submitted_at": _iso(a.submitted_at), "approved_at": _iso(a.approved_at)}


# ── assessments: list (central dashboard) ────────────────────────────────────
_SORTS = {"title", "status", "owner", "due_date", "score", "updated_at", "created_at", "open_risks", "kind"}


@router.get("/assessments")
def api_assessments(request: Request, kind: str = "", status: str = "", owner: str = "", level: str = "",
                    overdue: bool = False, q: str = "", mine: bool = False, needs_review: bool = False,
                    sort: str = "updated_at", order: str = "desc"):
    """The central dashboard: every assessment you can see, filtered and sorted, with counts."""
    u = _user(request)
    with _session() as db:
        cfg = _risk_cfg(db)
        rows = db.query(PvAssessment).filter(_not_deleted(PvAssessment.is_deleted)).all()
        assigns: Dict[int, List[PvAssignment]] = {}
        for x in db.query(PvAssignment).all():
            assigns.setdefault(x.assessment_id, []).append(x)
        if not _is_staff(u) or mine:
            rows = [a for a in rows if _can_view(a, {**u, "role": "auditee"}, assigns.get(a.id, []))]
        tnames = {t.id: t.name for t in db.query(PvTemplate).all()}
        items = [_summary_row(db, a, cfg, tnames) for a in rows]
        counts = {"total": len(items), "by_status": {}, "by_kind": {}, "overdue": 0, "needs_review": 0}
        for it in items:
            counts["by_status"][it["status"]] = counts["by_status"].get(it["status"], 0) + 1
            counts["by_kind"][it["kind"]] = counts["by_kind"].get(it["kind"], 0) + 1
            counts["overdue"] += it["overdue"]
            counts["needs_review"] += it["needs_review"]
        if kind:
            items = [i for i in items if i["kind"] == kind]
        if status:
            items = [i for i in items if i["status"] in status.split(",")]
        if owner:
            items = [i for i in items if i["owner"] == owner]
        if level:
            items = [i for i in items if (i["score_level"] or "") == level or (i["worst_open_risk"] or "") == level]
        if overdue:
            items = [i for i in items if i["overdue"]]
        if needs_review:
            items = [i for i in items if i["needs_review"]]
        if q:
            ql = q.lower()
            items = [i for i in items if ql in i["title"].lower() or ql in i["template"].lower() or ql in i["owner"].lower()]
        key = sort if sort in _SORTS else "updated_at"
        present = [i for i in items if i[key] not in (None, "")]
        present.sort(key=lambda i: i[key].lower() if isinstance(i[key], str) else i[key], reverse=(order == "desc"))
        items = present + [i for i in items if i[key] in (None, "")]   # empty values last either way
        return {"items": items, "counts": counts, "statuses": STATUS_LABELS, "kinds": KIND_LABELS,
                "levels": [lv["name"] for lv in cfg["score_levels"]]}


class CreateBody(BaseModel):
    template_id: int
    title: str = Field(..., min_length=2, max_length=200)
    owner: Optional[str] = None
    approver: Optional[str] = None
    reviewers: List[dict] = []
    due_date: Optional[str] = None
    recurrence: str = Field("none", pattern="^(none|monthly|quarterly|half_yearly|yearly)$")
    prefill_from: Optional[int] = None
    link_ids: List[int] = []
    consent_ref: Optional[str] = Field(None, max_length=200)


def _clean_reviewers(db, reviewers: List[dict]) -> List[dict]:
    known = _usernames(db)
    out, seen = [], set()
    for r in reviewers or []:
        name = str((r or {}).get("username") or "").strip()
        role = str((r or {}).get("role") or "Reviewer").strip()[:60] or "Reviewer"
        if not name:
            continue
        if name not in known:
            raise HTTPException(status_code=400, detail=f"Reviewer '{name}' is not a user of this system.")
        if name not in seen:
            seen.add(name)
            out.append({"username": name, "role": role})
    return out


def _check_user(db, name: Optional[str], field: str) -> Optional[str]:
    if not name:
        return None
    if name not in _usernames(db):
        raise HTTPException(status_code=400, detail=f"{field} '{name}' is not a user of this system.")
    return name


def _check_links(db, ids: List[int]) -> List[int]:
    ids = sorted(set(int(i) for i in ids or []))
    if ids:
        found = {r.id for r in db.query(PvRegister).filter(PvRegister.id.in_(ids), _not_deleted(PvRegister.is_deleted))}
        missing = [i for i in ids if i not in found]
        if missing:
            raise HTTPException(status_code=400, detail=f"Register entry {missing[0]} not found.")
    return ids


@router.post("/assessments")
def api_create_assessment(request: Request, body: CreateBody):
    """Starts an assessment or DPIA from a template's latest published version; may pre-fill it
    from an earlier assessment. A DPIA is tagged with the business process it assesses."""
    u = _user(request)
    _need_staff(u, "start assessments")
    with _session() as db:
        t = _template(db, body.template_id)
        v = _version(db, t.id)
        if v is None:
            raise HTTPException(status_code=409, detail="Publish the template before starting an assessment from it.")
        links = _check_links(db, body.link_ids)
        if t.kind == "dpia":
            kinds = {r.kind for r in db.query(PvRegister).filter(PvRegister.id.in_(links))} if links else set()
            if "process" not in kinds:
                raise HTTPException(status_code=400, detail="Tag the business process this DPIA assesses.")
        prev = None
        if body.prefill_from:
            prev, assigns = _load(db, body.prefill_from, u)
        a = _create(db, t, v, title=body.title.strip(), owner=_check_user(db, body.owner, "Owner") or u["username"],
                    actor=u["username"], approver=_check_user(db, body.approver, "Approver"),
                    reviewers=_clean_reviewers(db, body.reviewers), due_date=_day(body.due_date, "Due date"),
                    recurrence=body.recurrence, previous=prev, link_ids=links, consent_ref=body.consent_ref)
        db.commit()
        return _detail(db, a, u)


def _detail(db, a: PvAssessment, u: dict) -> dict:
    cfg = _risk_cfg(db)
    content = _content(db, a)
    rows = _answers(db, a.id)
    values = _values(rows)
    files = _files(db, a.id)
    fbk = _files_by_key(files)
    assigns = _assignments(db, a.id)
    shown = qn.visible_keys(content, values)
    t = db.query(PvTemplate).filter(PvTemplate.id == a.template_id).first()
    tv = db.query(PvTemplateVersion).filter(PvTemplateVersion.id == a.template_version_id).first()
    risks = _risks(db, a.id)
    may = _may_answer(a, u, content, assigns)
    approvers = _approvers(a)
    staff = _is_staff(u)
    me = u["username"]
    who_assigned: Dict[str, List[str]] = {}
    for s, q in qn.questions(content):
        for x in assigns:
            if (x.scope == "section" and x.scope_key == s["key"]) or (x.scope == "question" and x.scope_key == q["key"]):
                who_assigned.setdefault(q["key"], []).append(x.assignee)
    ccount: Dict[str, int] = {}
    for c in db.query(PvComment).filter(PvComment.assessment_id == a.id):
        k = c.question_key or "_"
        ccount[k] = ccount.get(k, 0) + 1
    band = rk.score_band(a.score, cfg) if a.score is not None else None
    needed = _needed(a)
    in_approvers = me in needed or (not needed and staff)
    approved_by = {x["username"] for x in _approvals(a)}
    can_decide = a.status in REVIEWABLE and in_approvers and me != a.submitted_by and me not in approved_by
    children = (db.query(PvAssessment).filter(PvAssessment.parent_id == a.id, _not_deleted(PvAssessment.is_deleted)).all())
    return {
        "id": a.id, "kind": a.kind, "kind_label": KIND_LABELS.get(a.kind, a.kind), "title": a.title,
        "status": a.status, "status_label": STATUS_LABELS.get(a.status, a.status),
        "template": {"id": t.id if t else None, "name": t.name if t else "", "code": t.code if t else "",
                     "version": tv.version if tv else None, "latest": t.current_version if t else None},
        "owner": a.owner or "", "approver": a.approver or "", "reviewers": engine.reviewers_of(a),
        "approvals": _approvals(a), "due_date": a.due_date or "", "overdue": _overdue(a),
        "recurrence": a.recurrence or "none", "recurrence_label": engine.RECURRENCE_LABELS.get(a.recurrence or "none"),
        "next_run_at": _iso(a.next_run_at), "created_at": _iso(a.created_at), "created_by": a.created_by,
        "sent_at": _iso(a.sent_at), "submitted_at": _iso(a.submitted_at), "submitted_by": a.submitted_by or "",
        "approved_at": _iso(a.approved_at), "score": a.score, "score_level": a.score_level,
        "score_color": band["color"] if band else None,
        "progress": qn.progress(content, values, fbk), "needs_review": bool(a.needs_review),
        "review_reason": a.review_reason or "", "consent_ref": a.consent_ref or "", "previous_id": a.previous_id,
        "parent_id": a.parent_id, "trigger_reason": a.trigger_reason or "", "spawned_id": a.spawned_id,
        "escalations": a.escalations or 0,
        "content": content,
        "answers": {k: {"value": values.get(k), "source": r.source, "answered_by": r.answered_by,
                        "answered_at": _iso(r.answered_at), "reviewed_by": r.reviewed_by, "reviewed_at": _iso(r.reviewed_at)}
                    for k, r in rows.items()},
        "visible": sorted(shown), "missing": qn.missing_required(content, values, fbk),
        "assignments": [{"id": x.id, "scope": x.scope, "key": x.scope_key, "assignee": x.assignee} for x in assigns],
        "assignees": who_assigned, "comment_counts": ccount,
        "attachments": [{"id": f.id, "question_key": f.question_key, "filename": f.filename, "size": f.size,
                         "uploaded_by": f.uploaded_by, "uploaded_at": _iso(f.uploaded_at)} for f in files],
        "risks": [_risk_view(r, cfg) for r in risks], "risk_summary": rk.summary(risks, cfg),
        "links": [{"id": r.id, "kind": r.kind, "kind_label": REGISTER_KINDS.get(r.kind, r.kind), "name": r.name}
                  for r in _links(db, a.id)],
        "children": [{"id": c.id, "title": c.title, "status": c.status, "kind": c.kind} for c in children],
        "versions": [{"version": x.version, "status": x.status, "created_by": x.created_by, "created_at": _iso(x.created_at)}
                     for x in db.query(PvAssessmentVersion).filter(PvAssessmentVersion.assessment_id == a.id)
                     .order_by(PvAssessmentVersion.version.desc())],
        "config": cfg,
        "permissions": {
            "answer": "all" if may == "all" else sorted(may or []), "manage": staff and a.status not in ("approved", "cancelled"),
            "send": staff and a.status == "draft",
            "submit": a.status in EDITABLE and (staff or bool(may)),
            "start_review": a.status == "submitted" and (staff or me in approvers),
            "review_items": a.status in REVIEWABLE and (staff or me in approvers),
            "approve": can_decide, "return": a.status in REVIEWABLE and (staff or me in approvers),
            "cancel": staff and a.status not in ("approved", "cancelled"),
            "reassess": staff and a.status == "approved", "comment": a.status != "cancelled",
            "attach": a.status in EDITABLE and (staff or bool(may)),
            "risks": staff and a.status != "cancelled",
        },
        "maker_checker_note": ("You submitted this assessment, so someone else must approve it."
                               if a.status in REVIEWABLE and me == a.submitted_by else ""),
    }


@router.get("/assessments/{aid}")
def api_assessment(aid: int, request: Request):
    u = _user(request)
    with _session() as db:
        a, _ = _load(db, aid, u)
        return _detail(db, a, u)


class MetaBody(BaseModel):
    title: Optional[str] = Field(None, min_length=2, max_length=200)
    owner: Optional[str] = None
    approver: Optional[str] = None
    reviewers: Optional[List[dict]] = None
    due_date: Optional[str] = None
    recurrence: Optional[str] = Field(None, pattern="^(none|monthly|quarterly|half_yearly|yearly)$")
    consent_ref: Optional[str] = Field(None, max_length=200)


@router.put("/assessments/{aid}")
def api_update_assessment(aid: int, request: Request, body: MetaBody):
    u = _user(request)
    _need_staff(u, "change an assessment")
    with _session() as db:
        a, _ = _load(db, aid, u)
        if a.status in ("approved", "cancelled") and (body.recurrence is None or len(body.model_dump(exclude_none=True)) > 1):
            raise HTTPException(status_code=409, detail="An approved or cancelled assessment can only change its schedule.")
        changed: List[str] = []
        if body.title is not None:
            _set(a, "title", body.title.strip(), "title", changed)
        if body.owner is not None:
            _set(a, "owner", _check_user(db, body.owner, "Owner") or a.owner, "owner", changed)
        if body.approver is not None:
            _set(a, "approver", _check_user(db, body.approver, "Approver"), "approver", changed)
        if body.reviewers is not None:
            _set(a, "reviewers_json", json.dumps(_clean_reviewers(db, body.reviewers)), "reviewers", changed)
        if body.due_date is not None:
            before = len(changed)
            _set(a, "due_date", _day(body.due_date, "Due date"), "due date", changed)
            if len(changed) > before:
                a.last_reminder_on = None
        if body.recurrence is not None:
            _set(a, "recurrence", body.recurrence, "recurrence", changed)
            if a.status == "approved":
                a.next_run_at = engine.next_run(a.approved_at or _now(), a.recurrence) if a.spawned_id is None else None
        if body.consent_ref is not None:
            _set(a, "consent_ref", body.consent_ref.strip() or None, "consent reference", changed)
        if changed:
            a.updated_at = _now()
            engine.log(db, "assessment", a.id, "updated", u["username"], {"fields": changed}, _now())
        db.commit()
        return _detail(db, a, u)


@router.delete("/assessments/{aid}")
def api_delete_assessment(aid: int, request: Request):
    u = _user(request)
    _need_staff(u, "remove assessments")
    with _session() as db:
        a, _ = _load(db, aid, u)
        if a.status == "approved":
            raise HTTPException(status_code=409, detail="An approved assessment is kept as a record; it cannot be removed.")
        a.is_deleted, a.next_run_at, a.updated_at = True, None, _now()
        engine.log(db, "assessment", a.id, "removed", u["username"], None, _now())
        db.commit()
        return {"success": True}


class AnswersBody(BaseModel):
    answers: Dict[str, object]


@router.post("/assessments/{aid}/answers")
def api_answer(aid: int, request: Request, body: AnswersBody):
    """Saves answers (a value of null clears one). A respondent answers only what is assigned to them."""
    u = _user(request)
    with _session() as db:
        a, assigns = _load(db, aid, u)
        if a.status not in EDITABLE:
            raise HTTPException(status_code=409, detail=f"The assessment is {STATUS_LABELS.get(a.status, a.status).lower()}: "
                                                        "answers can no longer change.")
        content = _content(db, a)
        qm = qn.question_map(content)
        may = _may_answer(a, u, content, assigns)
        if may is None:
            raise HTTPException(status_code=403, detail="No question of this assessment is assigned to you.")
        rows = _answers(db, a.id)
        saved, cleared, now = [], [], _now()
        for k, val in (body.answers or {}).items():
            q = qm.get(k)
            if q is None:
                raise HTTPException(status_code=400, detail=f"There is no question '{k}' in this assessment.")
            if may != "all" and k not in may:
                raise HTTPException(status_code=403, detail=f"\"{q['text'][:80]}\" is assigned to someone else.")
            try:
                nv = qn.check_answer(q, val)
            except ValueError as e:
                raise HTTPException(status_code=400, detail=str(e))
            r = rows.get(k)
            if nv is None:
                if r is not None:
                    db.delete(r)
                    rows.pop(k)
                    cleared.append(k)
                continue
            if r is None:
                r = PvAnswer(assessment_id=a.id, question_key=k)
                db.add(r)
                rows[k] = r
            r.value_json, r.source, r.answered_by, r.answered_at = json.dumps(nv), "user", u["username"], now
            r.reviewed_by = r.reviewed_at = None
            saved.append(k)
        if a.status == "sent" and saved:
            a.status = "in_progress"
        db.flush()
        _rescore(db, a, content, _values(rows), _risk_cfg(db))
        a.updated_at = now
        if saved:
            engine.log(db, "assessment", a.id, "answered", u["username"], {"keys": saved}, now)
        if cleared:
            engine.log(db, "assessment", a.id, "cleared", u["username"], {"keys": cleared}, now)
        db.commit()
        return _detail(db, a, u)


class AssignBody(BaseModel):
    assignments: List[dict]


@router.put("/assessments/{aid}/assignments")
def api_assign(aid: int, request: Request, body: AssignBody):
    """Who answers what: [{"scope": "section"|"question", "key": ..., "assignee": username}], replacing the list."""
    u = _user(request)
    _need_staff(u, "assign questions")
    with _session() as db:
        a, old = _load(db, aid, u)
        if a.status in ("approved", "cancelled"):
            raise HTTPException(status_code=409, detail="The assessment is closed.")
        content = _content(db, a)
        skeys = {s["key"] for s in content["sections"]}
        qkeys = set(qn.question_map(content))
        known = _usernames(db)
        clean, seen = [], set()
        for x in body.assignments:
            scope, key, who = str(x.get("scope") or "section"), str(x.get("key") or ""), str(x.get("assignee") or "").strip()
            if scope not in ("section", "question"):
                raise HTTPException(status_code=400, detail="scope is section or question.")
            if (scope == "section" and key not in skeys) or (scope == "question" and key not in qkeys):
                raise HTTPException(status_code=400, detail=f"There is no {scope} '{key}' in this assessment.")
            if who not in known:
                raise HTTPException(status_code=400, detail=f"'{who}' is not a user of this system.")
            if (scope, key, who) not in seen:
                seen.add((scope, key, who))
                clean.append((scope, key, who))
        before = {x.assignee for x in old}
        for x in old:
            db.delete(x)
        now = _now()
        for scope, key, who in clean:
            db.add(PvAssignment(assessment_id=a.id, scope=scope, scope_key=key, assignee=who, assigned_by=u["username"],
                                assigned_at=now))
        if a.status in ("sent", "in_progress", "returned"):
            engine.notify(db, {w for _, _, w in clean} - before, "assigned",
                          f"You have questions to answer in \"{a.title}\"" + (f", due {a.due_date}." if a.due_date else "."),
                          "assessment", a.id, now, skip=u["username"])
        a.updated_at = now
        engine.log(db, "assessment", a.id, "assigned", u["username"], {"n": len(clean)}, now)
        db.commit()
        return _detail(db, a, u)


@router.put("/assessments/{aid}/links")
def api_links(aid: int, request: Request, body: dict):
    """Links to business processes, personal data elements, Data Processors and purposes."""
    u = _user(request)
    _need_staff(u, "link assessments")
    with _session() as db:
        a, _ = _load(db, aid, u)
        if a.status in ("approved", "cancelled"):
            raise HTTPException(status_code=409, detail="The assessment is closed: start a re-assessment to change what it covers.")
        ids = _check_links(db, body.get("register_ids") or [])
        db.query(PvLink).filter(PvLink.assessment_id == a.id).delete()
        for rid in ids:
            db.add(PvLink(assessment_id=a.id, register_id=rid))
        a.updated_at = _now()
        engine.log(db, "assessment", a.id, "links_updated", u["username"], {"n": len(ids)}, _now())
        db.commit()
        return _detail(db, a, u)


# ── workflow ─────────────────────────────────────────────────────────────────
@router.post("/assessments/{aid}/send")
def api_send(aid: int, request: Request):
    """Draft -> Sent: the respondents are told."""
    u = _user(request)
    _need_staff(u, "send assessments")
    with _session() as db:
        a, assigns = _load(db, aid, u)
        if a.status != "draft":
            raise HTTPException(status_code=409, detail="Only a draft can be sent.")
        if not assigns:
            raise HTTPException(status_code=400, detail="Assign the questions to at least one respondent before sending.")
        now = _now()
        a.status, a.sent_at, a.updated_at = "sent", now, now
        engine.notify(db, {x.assignee for x in assigns}, "assigned",
                      f"Please answer \"{a.title}\"" + (f" by {a.due_date}." if a.due_date else "."),
                      "assessment", a.id, now, skip=u["username"])
        engine.log(db, "assessment", a.id, "sent", u["username"], None, now)
        db.commit()
        return _detail(db, a, u)


def _sync_risks(db, a: PvAssessment, content: dict, values: dict, actor: str, now: datetime) -> int:
    raised = qn.raised_risks(content, values) + qn.derived_risks(content, values)
    existing = {r.source_key: r for r in _risks(db, a.id) if r.source_key}
    added = 0
    for x in raised:
        r = existing.pop(x["source_key"], None)
        if r is None:
            db.add(PvRisk(assessment_id=a.id, title=x["title"][:300], description=x["description"], category=x["category"],
                          likelihood=x["likelihood"], impact=x["impact"], inherent_score=x["likelihood"] * x["impact"],
                          status="open", source_key=x["source_key"], created_by=actor, created_at=now))
            added += 1
        elif r.status in ("closed",) and not r.mitigation:
            r.status, r.closed_at, r.updated_at = "open", None, now
        elif r.status == "open":
            r.likelihood, r.impact, r.inherent_score, r.updated_at = x["likelihood"], x["impact"], x["likelihood"] * x["impact"], now
    for r in existing.values():   # raised before, not by these answers
        if r.status == "open" and not r.mitigation and r.residual_likelihood is None:
            r.status, r.closed_at, r.updated_at = "closed", now, now
            r.acceptance_note = "Closed: the answers no longer raise this risk."
    if added:
        engine.log(db, "assessment", a.id, "risks_raised", actor, {"n": added}, now)
    return added


def _follow_ups(db, a: PvAssessment, content: dict, values: dict, actor: str, now: datetime) -> List[int]:
    made = []
    for code, reason in qn.triggers(content, values):
        t = db.query(PvTemplate).filter(PvTemplate.code == code, _not_deleted(PvTemplate.is_deleted)).first()
        v = _version(db, t.id) if t else None
        if v is None:
            continue
        if db.query(PvAssessment).filter(PvAssessment.parent_id == a.id, PvAssessment.template_id == t.id,
                                         _not_deleted(PvAssessment.is_deleted)).first():
            continue
        new = _create(db, t, v, title=f"{t.name} - for: {a.title}"[:200], owner=a.owner or actor, actor=actor,
                      approver=a.approver, reviewers=engine.reviewers_of(a), parent_id=a.id, trigger_reason=reason)
        engine.log(db, "assessment", a.id, "follow_up_started", actor, {"new_id": new.id, "reason": reason[:200]}, now)
        engine.notify(db, [a.owner], "follow_up", f"\"{a.title}\" started a follow-up: {t.name} (#{new.id}). {reason}",
                      "assessment", new.id, now)
        made.append(new.id)
    return made


@router.post("/assessments/{aid}/submit")
def api_submit(aid: int, request: Request):
    """Every required question shown is answered -> Submitted. The answers raise their risks and
    start the follow-up assessments they ask for; the approvers are told."""
    u = _user(request)
    with _session() as db:
        a, assigns = _load(db, aid, u)
        if a.status not in EDITABLE:
            raise HTTPException(status_code=409, detail="Only an open assessment can be submitted.")
        content = _content(db, a)
        if not _is_staff(u) and not _may_answer(a, u, content, assigns):
            raise HTTPException(status_code=403, detail="Only a respondent or an auditor can submit.")
        values = _values(_answers(db, a.id))
        missing = qn.missing_required(content, values, _files_by_key(_files(db, a.id)))
        if missing:
            qm = qn.question_map(content)
            raise HTTPException(status_code=400, detail={"message": f"{len(missing)} required question(s) are not answered.",
                                                         "missing": missing,
                                                         "first": qm[missing[0]]["text"][:150]})
        if a.kind == "dpia" and not any(r.kind == "process" for r in _links(db, a.id)):
            raise HTTPException(status_code=400, detail="Tag the business process this DPIA assesses before submitting.")
        now = _now()
        a.status, a.submitted_at, a.submitted_by, a.updated_at = "submitted", now, u["username"], now
        a.approvals_json = "[]"
        cfg = _risk_cfg(db)
        _rescore(db, a, content, values, cfg)
        _sync_risks(db, a, content, values, u["username"], now)
        made = _follow_ups(db, a, content, values, u["username"], now)
        db.flush()
        v = _snapshot(db, a, u["username"], cfg)
        engine.notify(db, _approvers(a) + [a.owner], "submitted", f"\"{a.title}\" was submitted by {u['username']} for review.",
                      "assessment", a.id, now, skip=u["username"])
        engine.log(db, "assessment", a.id, "submitted", u["username"], {"version": v, "follow_ups": made}, now)
        db.commit()
        return _detail(db, a, u)


@router.post("/assessments/{aid}/start-review")
def api_start_review(aid: int, request: Request):
    u = _user(request)
    with _session() as db:
        a, _ = _load(db, aid, u)
        if a.status != "submitted":
            raise HTTPException(status_code=409, detail="Only a submitted assessment can go into review.")
        if not (_is_staff(u) or u["username"] in _approvers(a)):
            raise HTTPException(status_code=403, detail="Only a reviewer can start the review.")
        a.status, a.updated_at = "in_review", _now()
        engine.log(db, "assessment", a.id, "review_started", u["username"], None, _now())
        db.commit()
        return _detail(db, a, u)


class ItemsBody(BaseModel):
    keys: List[str]
    reviewed: bool = True


@router.post("/assessments/{aid}/review-items")
def api_review_items(aid: int, request: Request, body: ItemsBody):
    """Marks answers reviewed (or not): the item status a reviewer works through."""
    u = _user(request)
    with _session() as db:
        a, _ = _load(db, aid, u)
        if a.status not in REVIEWABLE:
            raise HTTPException(status_code=409, detail="Items are reviewed once the assessment is submitted.")
        if not (_is_staff(u) or u["username"] in _approvers(a)):
            raise HTTPException(status_code=403, detail="Only a reviewer can mark items reviewed.")
        rows, now, n = _answers(db, a.id), _now(), 0
        for k in body.keys:
            r = rows.get(k)
            if r is not None:
                r.reviewed_by, r.reviewed_at = (u["username"], now) if body.reviewed else (None, None)
                n += 1
        engine.log(db, "assessment", a.id, "items_reviewed", u["username"], {"n": n}, now)
        db.commit()
        return _detail(db, a, u)


class ReasonBody(BaseModel):
    reason: str = Field(..., min_length=3, max_length=2000)


@router.post("/assessments/{aid}/return")
def api_return(aid: int, request: Request, body: ReasonBody):
    """Back to the respondents with the reason, as a comment."""
    u = _user(request)
    with _session() as db:
        a, assigns = _load(db, aid, u)
        if a.status not in REVIEWABLE:
            raise HTTPException(status_code=409, detail="Only a submitted assessment can be returned.")
        if not (_is_staff(u) or u["username"] in _approvers(a)):
            raise HTTPException(status_code=403, detail="Only a reviewer can return it.")
        now = _now()
        a.status, a.approvals_json, a.updated_at = "returned", "[]", now
        db.add(PvComment(assessment_id=a.id, question_key=None, author=u["username"], body=f"Returned: {body.reason}",
                         created_at=now))
        engine.notify(db, {x.assignee for x in assigns} | {a.submitted_by, a.owner}, "returned",
                      f"\"{a.title}\" was returned by {u['username']}: {body.reason[:200]}", "assessment", a.id, now,
                      skip=u["username"])
        engine.log(db, "assessment", a.id, "returned", u["username"], {"reason": body.reason[:300]}, now)
        db.commit()
        return _detail(db, a, u)


@router.post("/assessments/{aid}/approve")
def api_approve(aid: int, request: Request):
    """A reviewer approves. With named reviewers, each one approves in their role; the last approval
    approves the assessment. Whoever submitted it cannot approve it (maker-checker)."""
    u = _user(request)
    with _session() as db:
        a, _ = _load(db, aid, u)
        me = u["username"]
        if a.status not in REVIEWABLE:
            raise HTTPException(status_code=409, detail="Only a submitted assessment can be approved.")
        if me == a.submitted_by:
            raise HTTPException(status_code=403, detail="You submitted this assessment; someone else must approve it (maker-checker).")
        approvers = _needed(a)
        if approvers and me not in approvers:
            raise HTTPException(status_code=403, detail="Only the named approver or reviewers can approve.")
        if not approvers and not _is_staff(u):
            raise HTTPException(status_code=403, detail="Only an auditor or admin can approve.")
        approvals = _approvals(a)
        if any(x["username"] == me for x in approvals):
            raise HTTPException(status_code=409, detail="You have already approved it.")
        now = _now()
        role = next((r.get("role") for r in engine.reviewers_of(a) if r.get("username") == me), None) or \
            ("Approver" if me == a.approver else u["role"].capitalize())
        approvals.append({"username": me, "role": role, "at": _short(now)})
        a.approvals_json, a.updated_at = json.dumps(approvals), now
        engine.log(db, "assessment", a.id, "approved", me, {"role": role}, now)
        done = {x["username"] for x in approvals}
        if not approvers or set(approvers) <= done:
            cfg = _risk_cfg(db)
            a.status, a.approved_at, a.needs_review = "approved", now, False
            a.next_run_at = engine.next_run(now, a.recurrence) if a.spawned_id is None else None
            v = _snapshot(db, a, me, cfg)
            engine.log(db, "assessment", a.id, "fully_approved", me, {"version": v}, now)
            if a.previous_id:
                prev = db.query(PvAssessment).filter(PvAssessment.id == a.previous_id).first()
                if prev is not None and prev.needs_review:
                    prev.needs_review, prev.review_reason = False, f"Re-assessed in #{a.id}"
                    engine.log(db, "assessment", prev.id, "reassessed", me, {"new_id": a.id}, now)
            engine.notify(db, [a.owner, a.submitted_by], "approved", f"\"{a.title}\" was approved.", "assessment", a.id, now,
                          skip=me)
        else:
            pending = [p for p in approvers if p not in done]
            engine.notify(db, pending, "approval_needed", f"\"{a.title}\" waits for your approval.", "assessment", a.id, now)
        db.commit()
        return _detail(db, a, u)


@router.post("/assessments/{aid}/cancel")
def api_cancel(aid: int, request: Request):
    u = _user(request)
    _need_staff(u, "cancel assessments")
    with _session() as db:
        a, _ = _load(db, aid, u)
        if a.status in ("approved", "cancelled"):
            raise HTTPException(status_code=409, detail="It is already closed.")
        a.status, a.next_run_at, a.updated_at = "cancelled", None, _now()
        engine.log(db, "assessment", a.id, "cancelled", u["username"], None, _now())
        db.commit()
        return _detail(db, a, u)


class TriggerBody(BaseModel):
    template_id: int
    title: Optional[str] = Field(None, max_length=200)
    reason: str = Field("Started by hand", max_length=300)


@router.post("/assessments/{aid}/trigger")
def api_trigger(aid: int, request: Request, body: TriggerBody):
    """Starts an additional assessment from this one (e.g. a DPIA or a vendor check)."""
    u = _user(request)
    _need_staff(u, "start assessments")
    with _session() as db:
        a, _ = _load(db, aid, u)
        t = _template(db, body.template_id)
        v = _version(db, t.id)
        if v is None:
            raise HTTPException(status_code=409, detail="Publish that template first.")
        new = _create(db, t, v, title=(body.title or f"{t.name} - for: {a.title}")[:200], owner=a.owner or u["username"],
                      actor=u["username"], approver=a.approver, reviewers=engine.reviewers_of(a), parent_id=a.id,
                      trigger_reason=body.reason, link_ids=[l.id for l in _links(db, a.id)])
        engine.log(db, "assessment", a.id, "follow_up_started", u["username"], {"new_id": new.id, "reason": body.reason}, _now())
        db.commit()
        return _detail(db, new, u)


@router.post("/assessments/{aid}/reassess")
def api_reassess(aid: int, request: Request):
    """A new run of an approved assessment or DPIA, on the template's latest version, pre-filled
    from it, with the same people and links."""
    u = _user(request)
    _need_staff(u, "start a re-assessment")
    with _session() as db:
        a, _ = _load(db, aid, u)
        if a.status != "approved":
            raise HTTPException(status_code=409, detail="Only an approved assessment is re-assessed.")
        t = db.query(PvTemplate).filter(PvTemplate.id == a.template_id).first()
        new = _create(db, t, _version(db, t.id), title=a.title, owner=a.owner or u["username"], actor=u["username"],
                      approver=a.approver, reviewers=engine.reviewers_of(a), due_date=None, recurrence=a.recurrence,
                      previous=a, consent_ref=a.consent_ref)
        if a.next_run_at and a.spawned_id is None:
            a.next_run_at = None
        a.spawned_id = a.spawned_id or new.id
        engine.log(db, "assessment", a.id, "reassessment_started", u["username"], {"new_id": new.id}, _now())
        db.commit()
        return _detail(db, new, u)


@router.get("/assessments/{aid}/versions/{version}")
def api_assessment_version(aid: int, version: int, request: Request):
    u = _user(request)
    with _session() as db:
        a, _ = _load(db, aid, u)
        v = (db.query(PvAssessmentVersion).filter(PvAssessmentVersion.assessment_id == a.id,
                                                   PvAssessmentVersion.version == version).first())
        if v is None:
            raise HTTPException(status_code=404, detail="Version not found.")
        return {"version": v.version, "status": v.status, "answers": json.loads(v.answers_json or "{}"),
                "risks": json.loads(v.risks_json or "[]"), "created_by": v.created_by, "created_at": _iso(v.created_at)}


@router.get("/assessments/{aid}/events")
def api_assessment_events(aid: int, request: Request):
    u = _user(request)
    with _session() as db:
        a, _ = _load(db, aid, u)
        return {"events": _events(db, "assessment", a.id)}


# ── comments and attachments ─────────────────────────────────────────────────
@router.get("/assessments/{aid}/comments")
def api_comments(aid: int, request: Request, question_key: str = ""):
    u = _user(request)
    with _session() as db:
        a, _ = _load(db, aid, u)
        q = db.query(PvComment).filter(PvComment.assessment_id == a.id)
        if question_key:
            q = q.filter(PvComment.question_key == (None if question_key == "_" else question_key))
        return {"comments": [{"id": c.id, "question_key": c.question_key, "author": c.author, "body": c.body,
                              "created_at": _iso(c.created_at)} for c in q.order_by(PvComment.id)]}


class CommentBody(BaseModel):
    question_key: Optional[str] = None
    body: str = Field(..., min_length=1, max_length=4000)


@router.post("/assessments/{aid}/comments")
def api_comment(aid: int, request: Request, body: CommentBody):
    """A comment on one question (or on the whole assessment), by a respondent or a reviewer."""
    u = _user(request)
    with _session() as db:
        a, assigns = _load(db, aid, u)
        if a.status == "cancelled":
            raise HTTPException(status_code=409, detail="The assessment is cancelled.")
        content = _content(db, a)
        qm = qn.question_map(content)
        key = body.question_key or None
        if key and key not in qm:
            raise HTTPException(status_code=400, detail=f"There is no question '{key}'.")
        now = _now()
        c = PvComment(assessment_id=a.id, question_key=key, author=u["username"], body=body.body.strip(), created_at=now)
        db.add(c)
        who = {a.owner} | set(_approvers(a))
        if key:
            sec = qn.section_of(content).get(key)
            who |= {x.assignee for x in assigns if (x.scope == "question" and x.scope_key == key)
                    or (x.scope == "section" and x.scope_key == sec)}
        engine.notify(db, who, "comment", f"{u['username']} commented on \"{a.title}\"" +
                      (f" ({qm[key]['text'][:60]})" if key else "") + f": {body.body[:120]}", "assessment", a.id, now,
                      skip=u["username"])
        engine.log(db, "assessment", a.id, "comment", u["username"], {"question": key}, now)
        db.commit()
        return {"id": c.id, "question_key": key, "author": c.author, "body": c.body, "created_at": _iso(now)}


@router.post("/assessments/{aid}/attachments")
async def api_attach(aid: int, request: Request, file: UploadFile = File(...), question_key: str = Form("")):
    """Supporting documents: architecture diagrams, policies, contracts, evidence for one answer."""
    u = _user(request)
    data = await file.read()
    name = os.path.basename(file.filename or "file")
    ext = os.path.splitext(name)[1].lower()
    if ext not in ALLOWED_UPLOADS:
        raise HTTPException(status_code=400, detail=f"Files of type {ext or '(none)'} are not accepted.")
    if len(data) > MAX_UPLOAD:
        raise HTTPException(status_code=413, detail="The file is larger than 20 MB.")
    if not data:
        raise HTTPException(status_code=400, detail="The file is empty.")
    with _session() as db:
        a, assigns = _load(db, aid, u)
        content = _content(db, a)
        key = question_key or None
        if key and key not in qn.question_map(content):
            raise HTTPException(status_code=400, detail=f"There is no question '{key}'.")
        may = _may_answer(a, u, content, assigns)
        if may is None or (may != "all" and key and key not in may):
            raise HTTPException(status_code=403, detail="You cannot add files to this assessment now.")
        stored = f"{uuid.uuid4().hex}{ext}"
        with open(os.path.join(_attachment_dir(), stored), "wb") as fh:
            fh.write(data)
        now = _now()
        f = PvAttachment(owner_type="assessment", owner_id=a.id, question_key=key, filename=name[:255], stored_name=stored,
                         size=len(data), content_type=(file.content_type or "")[:100], uploaded_by=u["username"],
                         uploaded_at=now)
        db.add(f)
        if a.status == "sent":
            a.status = "in_progress"
        a.updated_at = now
        engine.log(db, "assessment", a.id, "attachment_added", u["username"], {"file": name[:120], "question": key}, now)
        db.commit()
        return _detail(db, a, u)


@router.get("/attachments/{fid}")
def api_attachment(fid: int, request: Request):
    u = _user(request)
    with _session() as db:
        f = db.query(PvAttachment).filter(PvAttachment.id == fid, _not_deleted(PvAttachment.is_deleted)).first()
        if f is None:
            raise HTTPException(status_code=404, detail="File not found.")
        if f.owner_type == "assessment":
            _load(db, f.owner_id, u)
        path = os.path.join(_attachment_dir(), f.stored_name)
        if not os.path.isfile(path):
            raise HTTPException(status_code=404, detail="The file is missing from storage.")
        with open(path, "rb") as fh:
            return _download(fh.read(), f.filename, f.content_type or "application/octet-stream")


@router.delete("/attachments/{fid}")
def api_delete_attachment(fid: int, request: Request):
    u = _user(request)
    with _session() as db:
        f = db.query(PvAttachment).filter(PvAttachment.id == fid, _not_deleted(PvAttachment.is_deleted)).first()
        if f is None:
            raise HTTPException(status_code=404, detail="File not found.")
        a, _ = _load(db, f.owner_id, u)
        if a.status not in EDITABLE:
            raise HTTPException(status_code=409, detail="Files stay once the assessment is submitted.")
        if f.uploaded_by != u["username"] and not _is_staff(u):
            raise HTTPException(status_code=403, detail="Only the person who added a file, or an auditor, removes it.")
        f.is_deleted = True
        engine.log(db, "assessment", a.id, "attachment_removed", u["username"], {"file": f.filename[:120]}, _now())
        db.commit()
        return _detail(db, a, u)


# ── risks and heat map ───────────────────────────────────────────────────────
class RiskBody(BaseModel):
    title: Optional[str] = Field(None, min_length=2, max_length=300)
    description: Optional[str] = Field(None, max_length=4000)
    category: Optional[str] = Field(None, max_length=100)
    likelihood: Optional[int] = Field(None, ge=1, le=5)
    impact: Optional[int] = Field(None, ge=1, le=5)
    mitigation: Optional[str] = Field(None, max_length=4000)
    owner: Optional[str] = None
    due_date: Optional[str] = None
    residual_likelihood: Optional[int] = Field(None, ge=1, le=5)
    residual_impact: Optional[int] = Field(None, ge=1, le=5)
    status: Optional[str] = Field(None, pattern="^(open|in_treatment|accepted|closed)$")
    acceptance_note: Optional[str] = Field(None, max_length=2000)
    clear_residual: bool = False


@router.post("/assessments/{aid}/risks")
def api_add_risk(aid: int, request: Request, body: RiskBody):
    u = _user(request)
    _need_staff(u, "add risks")
    if not body.title:
        raise HTTPException(status_code=400, detail="A risk needs a title.")
    with _session() as db:
        a, _ = _load(db, aid, u)
        if a.status == "cancelled":
            raise HTTPException(status_code=409, detail="The assessment is cancelled.")
        li, im, now = body.likelihood or 3, body.impact or 3, _now()
        r = PvRisk(assessment_id=a.id, title=body.title.strip(), description=body.description, category=body.category,
                   likelihood=li, impact=im, inherent_score=li * im, mitigation=body.mitigation,
                   owner=_check_user(db, body.owner, "Risk owner"), due_date=_day(body.due_date, "Due date"),
                   residual_likelihood=body.residual_likelihood, residual_impact=body.residual_impact,
                   status="open", created_by=u["username"], created_at=now)
        db.add(r)
        db.flush()
        engine.log(db, "assessment", a.id, "risk_added", u["username"], {"title": r.title[:120], "id": r.id}, now)
        db.commit()
        return _risk_view(r, _risk_cfg(db))


@router.put("/risks/{rid}")
def api_update_risk(rid: int, request: Request, body: RiskBody):
    """Treat a risk: mitigation, owner, due date, residual likelihood and impact, status
    (open -> in treatment -> accepted or closed). Accepting needs a note."""
    u = _user(request)
    _need_staff(u, "change risks")
    with _session() as db:
        r = db.query(PvRisk).filter(PvRisk.id == rid, _not_deleted(PvRisk.is_deleted)).first()
        if r is None:
            raise HTTPException(status_code=404, detail="Risk not found.")
        a = _assessment(db, r.assessment_id) if r.assessment_id else None
        if a is not None and a.status == "cancelled":
            raise HTTPException(status_code=409, detail="The assessment is cancelled.")
        changed, now = [], _now()
        for f in ("title", "description", "category", "mitigation"):
            v = getattr(body, f)
            if v is not None:
                setattr(r, f, v.strip() if isinstance(v, str) else v)
                changed.append(f)
        if body.likelihood is not None or body.impact is not None:
            r.likelihood = body.likelihood or r.likelihood
            r.impact = body.impact or r.impact
            r.inherent_score = r.likelihood * r.impact
            changed.append("inherent")
        if body.owner is not None:
            r.owner = _check_user(db, body.owner, "Risk owner")
            changed.append("owner")
        if body.due_date is not None:
            r.due_date = _day(body.due_date, "Due date")
            changed.append("due date")
        if body.clear_residual:
            r.residual_likelihood = r.residual_impact = r.residual_score = None
            changed.append("residual")
        elif body.residual_likelihood is not None or body.residual_impact is not None:
            r.residual_likelihood = body.residual_likelihood or r.residual_likelihood or r.likelihood
            r.residual_impact = body.residual_impact or r.residual_impact or r.impact
            r.residual_score = r.residual_likelihood * r.residual_impact
            changed.append("residual")
        if body.status is not None and body.status != r.status:
            if body.status == "accepted" and not (body.acceptance_note or r.acceptance_note):
                raise HTTPException(status_code=400, detail="Say why the risk is accepted.")
            if body.status == "closed" and rk.residual(r) is None and not r.mitigation:
                raise HTTPException(status_code=400, detail="Record the mitigation, or the residual risk, before closing.")
            r.status = body.status
            r.closed_at = now if body.status in ("closed", "accepted") else None
            changed.append(f"status {body.status}")
        if body.acceptance_note is not None:
            r.acceptance_note = body.acceptance_note.strip()
        r.updated_at = now
        if r.assessment_id:
            engine.log(db, "assessment", r.assessment_id, "risk_updated", u["username"], {"id": r.id, "fields": changed}, now)
        db.commit()
        return _risk_view(r, _risk_cfg(db))


@router.delete("/risks/{rid}")
def api_delete_risk(rid: int, request: Request):
    u = _user(request)
    _need_staff(u, "remove risks")
    with _session() as db:
        r = db.query(PvRisk).filter(PvRisk.id == rid, _not_deleted(PvRisk.is_deleted)).first()
        if r is None:
            raise HTTPException(status_code=404, detail="Risk not found.")
        if r.source_key:
            raise HTTPException(status_code=409, detail="This risk was raised by an answer: close it (with the reason) instead.")
        r.is_deleted, r.updated_at = True, _now()
        if r.assessment_id:
            engine.log(db, "assessment", r.assessment_id, "risk_removed", u["username"], {"id": r.id}, _now())
        db.commit()
        return {"success": True}


@router.get("/risks")
def api_risk_register(request: Request, status: str = "", level: str = "", category: str = "", kind: str = "",
                      assessment_id: int = 0):
    """The risk register across assessments, with the inherent and residual heat maps."""
    u = _user(request)
    _need_staff(u, "see the risk register")
    with _session() as db:
        cfg = _risk_cfg(db)
        live = {a.id: a for a in db.query(PvAssessment).filter(_not_deleted(PvAssessment.is_deleted),
                                                                PvAssessment.status != "cancelled")}
        risks = [r for r in db.query(PvRisk).filter(_not_deleted(PvRisk.is_deleted)).all() if r.assessment_id in live]
        if assessment_id:
            risks = [r for r in risks if r.assessment_id == assessment_id]
        if kind:
            risks = [r for r in risks if live[r.assessment_id].kind == kind]
        if status:
            risks = [r for r in risks if r.status in status.split(",")]
        if category:
            risks = [r for r in risks if (r.category or "") == category]
        views = []
        for r in risks:
            v = _risk_view(r, cfg)
            a = live[r.assessment_id]
            v.update({"assessment_title": a.title, "assessment_kind": a.kind, "assessment_status": a.status})
            views.append(v)
        if level:
            views = [v for v in views if (v["residual_level"] or v["inherent_level"]) == level]
            keep = {v["id"] for v in views}
            risks = [r for r in risks if r.id in keep]
        return {"risks": views, "heat_inherent": rk.heatmap(risks), "heat_residual": rk.heatmap(risks, use_residual=True),
                "summary": rk.summary(risks, cfg), "config": cfg,
                "categories": sorted({v["category"] for v in views if v["category"]})}


# ── registers (processes, data elements, processors, purposes) ──────────────
_FLAG_KEYS = tuple(engine.PURPOSE_FLAGS)


def _clean_attrs(kind: str, attrs: dict) -> dict:
    a = attrs or {}

    def s(k, n=200):
        return str(a.get(k) or "").strip()[:n]
    if kind == "process":
        return {"owner": s("owner", 100), "department": s("department", 100)}
    if kind == "data_element":
        cat = s("category", 30) or "other"
        if cat not in DATA_CATEGORIES:
            raise HTTPException(status_code=400, detail=f"category is one of {', '.join(DATA_CATEGORIES)}.")
        sens = s("sensitivity", 20) or "normal"
        if sens not in ("normal", "sensitive"):
            raise HTTPException(status_code=400, detail="sensitivity is normal or sensitive.")
        return {"category": cat, "sensitivity": sens}
    if kind == "processor":
        return {"contact": s("contact"), "country": s("country", 100), "contract_ref": s("contract_ref", 100)}
    ground = s("lawful_ground", 30) or "consent"
    if ground not in ("consent", "legitimate_use", "other"):
        raise HTTPException(status_code=400, detail="lawful_ground is consent, legitimate_use or other.")
    out = {"lawful_ground": ground, "consent_ref": s("consent_ref")}
    out.update({k: bool(a.get(k)) for k in _FLAG_KEYS})
    return out


class RegisterBody(BaseModel):
    kind: str = Field(..., pattern="^(process|data_element|processor|purpose)$")
    name: str = Field(..., min_length=2, max_length=200)
    description: str = Field("", max_length=2000)
    attrs: dict = {}


def _register_view(db, r: PvRegister) -> dict:
    n = db.query(PvLink).filter(PvLink.register_id == r.id).count()
    return {"id": r.id, "kind": r.kind, "kind_label": REGISTER_KINDS.get(r.kind, r.kind), "name": r.name,
            "description": r.description or "", "attrs": engine.attrs(r), "linked": n,
            "updated_at": _iso(r.updated_at or r.created_at)}


@router.get("/registers")
def api_registers(request: Request, kind: str = ""):
    _user(request)
    with _session() as db:
        q = db.query(PvRegister).filter(_not_deleted(PvRegister.is_deleted))
        if kind:
            q = q.filter(PvRegister.kind == kind)
        return {"items": [_register_view(db, r) for r in q.order_by(PvRegister.kind, PvRegister.name)],
                "kinds": REGISTER_KINDS, "data_categories": DATA_CATEGORIES, "purpose_flags": engine.PURPOSE_FLAGS}


@router.post("/registers")
def api_add_register(request: Request, body: RegisterBody):
    u = _user(request)
    _need_staff(u, "change the registers")
    with _session() as db:
        r = PvRegister(kind=body.kind, name=body.name.strip(), description=body.description.strip(),
                       attrs_json=json.dumps(_clean_attrs(body.kind, body.attrs)), created_by=u["username"], created_at=_now())
        db.add(r)
        db.flush()
        engine.log(db, "register", r.id, "created", u["username"], {"kind": r.kind, "name": r.name}, _now())
        db.commit()
        return _register_view(db, r)


@router.put("/registers/{rid}")
def api_update_register(rid: int, request: Request, body: RegisterBody):
    """A change to a process, data element, processor or purpose flags the approved DPIAs and
    assessments linked to it for re-assessment."""
    u = _user(request)
    _need_staff(u, "change the registers")
    with _session() as db:
        r = db.query(PvRegister).filter(PvRegister.id == rid, _not_deleted(PvRegister.is_deleted)).first()
        if r is None:
            raise HTTPException(status_code=404, detail="Entry not found.")
        new_attrs = _clean_attrs(r.kind, body.attrs)
        changed = [f for f, old, new in (("name", r.name, body.name.strip()),
                                         ("description", r.description or "", body.description.strip()))
                   if old != new]
        old_attrs = engine.attrs(r)
        changed += [k for k in sorted(set(old_attrs) | set(new_attrs)) if old_attrs.get(k) != new_attrs.get(k)]
        now = _now()
        r.name, r.description, r.attrs_json, r.updated_at = body.name.strip(), body.description.strip(), json.dumps(new_attrs), now
        flagged = 0
        if changed:
            engine.log(db, "register", r.id, "updated", u["username"], {"fields": changed}, now)
            ids = [l.assessment_id for l in db.query(PvLink).filter(PvLink.register_id == r.id)]
            if ids:
                linked = db.query(PvAssessment).filter(PvAssessment.id.in_(ids), _not_deleted(PvAssessment.is_deleted)).all()
                flagged = engine.flag_for_review(
                    db, linked, f"{REGISTER_KINDS[r.kind]} \"{r.name}\" changed ({', '.join(changed)}) on {now.date().isoformat()}.",
                    u["username"], now)
        db.commit()
        out = _register_view(db, r)
        out["flagged_for_review"] = flagged
        return out


@router.delete("/registers/{rid}")
def api_delete_register(rid: int, request: Request):
    u = _user(request)
    _need_staff(u, "change the registers")
    with _session() as db:
        r = db.query(PvRegister).filter(PvRegister.id == rid, _not_deleted(PvRegister.is_deleted)).first()
        if r is None:
            raise HTTPException(status_code=404, detail="Entry not found.")
        r.is_deleted, r.updated_at = True, _now()
        engine.log(db, "register", r.id, "removed", u["username"], None, _now())
        db.commit()
        return {"success": True}


@router.get("/registers/{rid}/trace")
def api_trace(rid: int, request: Request):
    """Everything linked to an entry: for a purpose, its consent reference and the DPIAs behind it."""
    u = _user(request)
    _need_staff(u, "trace registers")
    with _session() as db:
        r = db.query(PvRegister).filter(PvRegister.id == rid).first()
        if r is None:
            raise HTTPException(status_code=404, detail="Entry not found.")
        cfg = _risk_cfg(db)
        ids = [l.assessment_id for l in db.query(PvLink).filter(PvLink.register_id == r.id)]
        items = []
        for a in (db.query(PvAssessment).filter(PvAssessment.id.in_(ids), _not_deleted(PvAssessment.is_deleted))
                  .order_by(PvAssessment.created_at.desc()).all() if ids else []):
            risks = _risks(db, a.id)
            s = rk.summary(risks, cfg)
            items.append({"id": a.id, "title": a.title, "kind": a.kind, "kind_label": KIND_LABELS.get(a.kind, a.kind),
                          "status": a.status, "status_label": STATUS_LABELS.get(a.status, a.status),
                          "approved_at": _iso(a.approved_at), "residual_level": s["max_residual_level"],
                          "needs_review": bool(a.needs_review), "consent_ref": a.consent_ref or ""})
        return {"entry": _register_view(db, r), "assessments": items,
                "consent_ref": engine.attrs(r).get("consent_ref", "") if r.kind == "purpose" else ""}


# ── DPIA ─────────────────────────────────────────────────────────────────────
@router.get("/dpia/recommendations")
def api_dpia_recommendations(request: Request):
    """Which purposes need a DPIA, why, and whether an approved DPIA covers them."""
    u = _user(request)
    _need_staff(u, "see DPIA recommendations")
    with _session() as db:
        return {"items": engine.dpia_recommendations(db, _org(db), _now())}


@router.get("/dpia/metrics")
def api_dpia_metrics(request: Request):
    """Time to complete, top risk domains and mitigation effectiveness across DPIAs."""
    u = _user(request)
    _need_staff(u, "see DPIA metrics")
    with _session() as db:
        return engine.dpia_metrics(db, _risk_cfg(db))


class FlagBody(BaseModel):
    reason: str = Field(..., min_length=5, max_length=300)
    assessment_ids: List[int] = []
    kind: str = Field("dpia", pattern="^(dpia|assessment|vendor|all)$")


@router.post("/dpia/flag-review")
def api_flag_review(request: Request, body: FlagBody):
    """A change in the law (or anything else) puts approved DPIAs up for re-assessment."""
    u = _user(request)
    _need_staff(u, "flag assessments for review")
    with _session() as db:
        q = db.query(PvAssessment).filter(_not_deleted(PvAssessment.is_deleted), PvAssessment.status == "approved")
        if body.assessment_ids:
            q = q.filter(PvAssessment.id.in_(body.assessment_ids))
        elif body.kind != "all":
            q = q.filter(PvAssessment.kind == body.kind)
        n = engine.flag_for_review(db, q.all(), body.reason.strip(), u["username"], _now())
        db.commit()
        return {"flagged": n}


# ── report export ────────────────────────────────────────────────────────────
def _report_data(db, a: PvAssessment, u: dict) -> dict:
    d = _detail(db, a, u)
    cfg = d["config"]
    content = d["content"]
    shown = set(d["visible"])
    files_by: Dict[str, List[str]] = {}
    for f in d["attachments"]:
        files_by.setdefault(f["question_key"] or "_", []).append(f["filename"])
    sections = []
    for s in content["sections"]:
        qs = []
        for q in s["questions"]:
            ans = d["answers"].get(q["key"]) or {}
            answered = qn.is_answered(q, ans.get("value"), len(files_by.get(q["key"], [])))
            status = "Reviewed" if ans.get("reviewed_by") else ("Answered" if answered else "Not started")
            qs.append({"key": q["key"], "text": q["text"], "reference": q.get("reference", ""),
                       "answer_text": qn.answer_text(q, ans.get("value")) if q["type"] != "file"
                       else ("; ".join(files_by.get(q["key"], [])) or ""),
                       "visible": q["key"] in shown, "status_label": status,
                       "answered_by": ans.get("answered_by") or "", "answered_at": (ans.get("answered_at") or "")[:16],
                       "assignee": ", ".join(d["assignees"].get(q["key"], [])),
                       "comments": d["comment_counts"].get(q["key"], 0),
                       "attachments": files_by.get(q["key"], []) if q["type"] != "file" else []})
        sections.append({"title": s["title"], "questions": qs})
    risks = _risks(db, a.id)
    links: Dict[str, List[str]] = {}
    for l in d["links"]:
        links.setdefault(l["kind_label"], []).append(l["name"])
    org = _org(db)
    return {
        "kind": a.kind, "title": a.title, "status_label": d["status_label"], "template_name": d["template"]["name"],
        "template_version": d["template"]["version"], "owner": d["owner"], "approver": d["approver"],
        "reviewers": _reviewer_rows(a), "approvals": d["approvals"], "due_date": d["due_date"],
        "recurrence_label": d["recurrence_label"], "created_at": _short(a.created_at), "submitted_at": _short(a.submitted_at),
        "submitted_by": d["submitted_by"], "approved_at": _short(a.approved_at), "progress": d["progress"],
        "score": d["score"], "score_level": d["score_level"], "consent_ref": d["consent_ref"],
        "needs_review": d["needs_review"], "review_reason": d["review_reason"],
        "sections": sections, "risks": d["risks"], "risk_summary": d["risk_summary"],
        "heat_inherent": rk.heatmap(risks), "heat_residual": rk.heatmap(risks, use_residual=True), "config": cfg,
        "links": [(k, v) for k, v in links.items()],
        "events": [{"at": (e["at"] or "")[:16].replace("T", " "), "actor": e["actor"], "text": e["text"]}
                   for e in _events(db, "assessment", a.id, 60)],
        "org": org.get("organisation") or "", "generated_at": _short(_now()) + " UTC",
    }


@router.get("/assessments/{aid}/export")
def api_export_assessment(aid: int, request: Request, format: str = "pdf"):
    """The assessment or DPIA report: PDF, Word (docx) or CSV."""
    u = _user(request)
    with _session() as db:
        a, _ = _load(db, aid, u)
        d = _report_data(db, a, u)
        base = re.sub(r"[^A-Za-z0-9]+", "-", a.title).strip("-")[:60] or "assessment"
        name = f"{'DPIA' if a.kind == 'dpia' else 'Assessment'}-{a.id}-{base}"
        if format == "pdf":
            out = _download(exports.assessment_pdf(d), name + ".pdf", "application/pdf")
        elif format == "docx":
            out = _download(exports.assessment_docx(d), name + ".docx",
                            "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
        elif format == "csv":
            out = _download(exports.assessment_csv(d), name + ".csv", "text/csv; charset=utf-8")
        else:
            raise HTTPException(status_code=400, detail="format is pdf, docx or csv.")
        engine.log(db, "assessment", a.id, "exported", u["username"], {"format": format}, _now())
        db.commit()
        return out


# ── policies and notices ─────────────────────────────────────────────────────
def _policy(db, pid: int) -> PvPolicy:
    p = db.query(PvPolicy).filter(PvPolicy.id == pid, _not_deleted(PvPolicy.is_deleted)).first()
    if p is None:
        raise HTTPException(status_code=404, detail="Policy not found.")
    return p


def _pversions(db, pid: int) -> List[PvPolicyVersion]:
    return (db.query(PvPolicyVersion).filter(PvPolicyVersion.policy_id == pid)
            .order_by(PvPolicyVersion.version.desc()).all())


def _plist(p, field) -> List[str]:
    try:
        return json.loads(getattr(p, field) or "[]")
    except ValueError:
        return []


def _policy_view(db, p: PvPolicy, full: bool = False) -> dict:
    vs = _pversions(db, p.id)
    latest = vs[0] if vs else None
    live = next((v for v in vs if v.version == p.published_version), None)
    out = {"id": p.id, "kind": p.kind, "kind_label": pol.POLICY_KINDS.get(p.kind, p.kind), "title": p.title,
           "owner": p.owner or "", "status": p.status, "next_review_date": p.next_review_date or "",
           "review_due": bool(p.next_review_date and engine.parse_day(p.next_review_date)
                              and engine.parse_day(p.next_review_date) <= _now().date()),
           "channels": _plist(p, "channels_json"), "subscribers": _plist(p, "subscribers_json"),
           "published_version": p.published_version, "published_at": _iso(live.published_at) if live else None,
           "latest_version": latest.version if latest else None, "latest_status": latest.status if latest else None,
           "public_enabled": bool(p.public_enabled), "public_path": f"/api/privacy/public/{p.public_slug}" if p.public_slug else "",
           "updated_at": _iso(p.updated_at or p.created_at)}
    if full:
        out["versions"] = [{"version": v.version, "status": v.status, "change_summary": v.change_summary or "",
                            "source": v.source, "source_filename": v.source_filename or "", "created_by": v.created_by,
                            "created_at": _iso(v.created_at), "submitted_by": v.submitted_by, "approved_by": v.approved_by,
                            "approved_at": _iso(v.approved_at), "published_by": v.published_by,
                            "published_at": _iso(v.published_at), "body": v.body} for v in vs]
        out["placeholders"] = pol.placeholders(latest.body if latest else "")
        out["events"] = _events(db, "policy", p.id)
    return out


def _open_draft(vs: List[PvPolicyVersion]) -> Optional[PvPolicyVersion]:
    return vs[0] if vs and vs[0].status in ("draft", "in_review", "approved") else None


@router.get("/policy-templates")
def api_policy_templates(request: Request):
    _user(request)
    return {"templates": [{"code": t["code"], "kind": t["kind"], "title": t["title"], "body": t["body"]}
                          for t in pol.TEMPLATES], "kinds": pol.POLICY_KINDS, "note": pol._REVIEW_NOTE}


@router.get("/policies")
def api_policies(request: Request):
    _user(request)
    with _session() as db:
        ps = db.query(PvPolicy).filter(_not_deleted(PvPolicy.is_deleted)).order_by(PvPolicy.title).all()
        return {"items": [_policy_view(db, p) for p in ps], "kinds": pol.POLICY_KINDS}


@router.get("/policies/{pid}")
def api_policy(pid: int, request: Request):
    _user(request)
    with _session() as db:
        return _policy_view(db, _policy(db, pid), full=True)


class PolicyBody(BaseModel):
    kind: str = Field("privacy_policy", max_length=40)
    title: str = Field(..., min_length=2, max_length=200)
    template_code: Optional[str] = None
    body: Optional[str] = Field(None, max_length=200000)
    owner: Optional[str] = None
    next_review_date: Optional[str] = None
    channels: List[str] = []
    subscribers: List[str] = []


def _slug_for(db, title: str) -> str:
    base = qn.slug(title, 50).replace("_", "-")
    s, n = base, 2
    while db.query(PvPolicy).filter(PvPolicy.public_slug == s).first():
        s, n = f"{base}-{n}", n + 1
    return s


def _clean_list(items: List[str], n: int = 30, size: int = 200) -> List[str]:
    out = []
    for x in items or []:
        s = str(x or "").strip()[:size]
        if s and s not in out:
            out.append(s)
    return out[:n]


def _new_policy(db, u, kind, title, body, source, filename=None, owner=None, review=None, channels=None, subs=None):
    if kind not in pol.POLICY_KINDS:
        raise HTTPException(status_code=400, detail=f"kind is one of {', '.join(pol.POLICY_KINDS)}.")
    known = _usernames(db)
    subs = _clean_list(subs, 100, 100)
    bad = [s for s in subs if s not in known]
    if bad:
        raise HTTPException(status_code=400, detail=f"'{bad[0]}' is not a user of this system.")
    now = _now()
    p = PvPolicy(kind=kind, title=title.strip(), owner=_check_user(db, owner, "Owner") or u["username"], status="draft",
                 next_review_date=_day(review, "Next review date"), channels_json=json.dumps(_clean_list(channels)),
                 subscribers_json=json.dumps(subs), public_slug=_slug_for(db, title), public_enabled=False,
                 created_by=u["username"], created_at=now, updated_at=now)
    db.add(p)
    db.flush()
    db.add(PvPolicyVersion(policy_id=p.id, version=1, body=body, change_summary="First version", source=source,
                           source_filename=filename, status="draft", created_by=u["username"], created_at=now))
    engine.log(db, "policy", p.id, "created", u["username"], {"source": source, "file": filename}, now)
    return p


@router.post("/policies")
def api_create_policy(request: Request, body: PolicyBody):
    """A new policy or notice, from a template (filled from the organisation profile) or your own text."""
    u = _user(request)
    _need_staff(u, "create policies")
    with _session() as db:
        text = body.body
        kind = body.kind
        if body.template_code:
            try:
                t = pol.template(body.template_code)
            except KeyError:
                raise HTTPException(status_code=400, detail="Unknown policy template.")
            text = pol.fill(t["body"], _org(db))
            kind = t["kind"]
        if not text or not text.strip():
            raise HTTPException(status_code=400, detail="Give the text, or choose a template.")
        p = _new_policy(db, u, kind, body.title, text.strip() + "\n", "template" if body.template_code else "edit",
                        owner=body.owner, review=body.next_review_date, channels=body.channels, subs=body.subscribers)
        db.commit()
        return _policy_view(db, p, full=True)


@router.post("/policies/import")
async def api_import_policy(request: Request, file: UploadFile = File(...), kind: str = Form("privacy_policy"),
                            title: str = Form("")):
    """An existing policy from Word, PDF, HTML or text, kept as version 1 to maintain here."""
    u = _user(request)
    _need_staff(u, "import policies")
    data = await file.read()
    if len(data) > MAX_UPLOAD:
        raise HTTPException(status_code=413, detail="The file is larger than 20 MB.")
    try:
        text = pol.import_text(file.filename or "", data)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception:
        raise HTTPException(status_code=400, detail="The file could not be read.")
    name = (title or os.path.splitext(os.path.basename(file.filename or "Imported policy"))[0]).strip()[:200]
    with _session() as db:
        p = _new_policy(db, u, kind, name, text + "\n", "import", filename=os.path.basename(file.filename or "")[:255])
        db.commit()
        return _policy_view(db, p, full=True)


class PolicyMeta(BaseModel):
    title: Optional[str] = Field(None, min_length=2, max_length=200)
    owner: Optional[str] = None
    next_review_date: Optional[str] = None
    channels: Optional[List[str]] = None
    subscribers: Optional[List[str]] = None
    public_enabled: Optional[bool] = None


@router.put("/policies/{pid}")
def api_update_policy(pid: int, request: Request, body: PolicyMeta):
    u = _user(request)
    _need_staff(u, "change policies")
    with _session() as db:
        p = _policy(db, pid)
        changed: List[str] = []
        if body.title is not None:
            _set(p, "title", body.title.strip(), "title", changed)
        if body.owner is not None:
            _set(p, "owner", _check_user(db, body.owner, "Owner") or p.owner, "owner", changed)
        if body.next_review_date is not None:
            _set(p, "next_review_date", _day(body.next_review_date, "Next review date"), "next review date", changed)
        if body.channels is not None:
            _set(p, "channels_json", json.dumps(_clean_list(body.channels)), "channels", changed)
        if body.subscribers is not None:
            subs = _clean_list(body.subscribers, 100, 100)
            known = _usernames(db)
            bad = [s for s in subs if s not in known]
            if bad:
                raise HTTPException(status_code=400, detail=f"'{bad[0]}' is not a user of this system.")
            _set(p, "subscribers_json", json.dumps(subs), "people told of changes", changed)
        if body.public_enabled is not None:
            if body.public_enabled and not p.published_version:
                raise HTTPException(status_code=409, detail="Publish a version before serving it at a link.")
            _set(p, "public_enabled", bool(body.public_enabled), "public link " + ("on" if body.public_enabled else "off"), changed)
        if changed:
            p.updated_at = _now()
            engine.log(db, "policy", p.id, "updated", u["username"], {"fields": changed}, _now())
        db.commit()
        return _policy_view(db, p, full=True)


class PolicyTextBody(BaseModel):
    body: str = Field(..., min_length=1, max_length=200000)
    change_summary: str = Field("", max_length=500)


@router.post("/policies/{pid}/versions")
def api_policy_text(pid: int, request: Request, body: PolicyTextBody):
    """Saves the text: into the open draft, or as a new draft version after the published one."""
    u = _user(request)
    _need_staff(u, "edit policies")
    with _session() as db:
        p = _policy(db, pid)
        if p.status == "retired":
            raise HTTPException(status_code=409, detail="The policy is retired.")
        vs = _pversions(db, p.id)
        cur = _open_draft(vs)
        now = _now()
        if cur is not None and cur.status in ("in_review", "approved"):
            raise HTTPException(status_code=409, detail=f"Version {cur.version} is {cur.status.replace('_', ' ')}: "
                                                        "return it to draft before changing the text.")
        if cur is None:
            cur = PvPolicyVersion(policy_id=p.id, version=(vs[0].version + 1) if vs else 1, status="draft", source="edit",
                                  created_by=u["username"], created_at=now)
            db.add(cur)
        cur.body = body.body.rstrip() + "\n"
        cur.change_summary = body.change_summary.strip() or cur.change_summary
        cur.created_by = cur.created_by or u["username"]
        p.status, p.updated_at = "draft", now
        db.flush()
        engine.log(db, "policy", p.id, "text_saved", u["username"], {"version": cur.version}, now)
        db.commit()
        return _policy_view(db, p, full=True)


def _policy_step(db, p: PvPolicy, frm, to: str) -> PvPolicyVersion:
    cur = _open_draft(_pversions(db, p.id))
    if cur is None or cur.status not in frm:
        raise HTTPException(status_code=409, detail=f"There is no version to move to {to.replace('_', ' ')}.")
    return cur


@router.post("/policies/{pid}/submit")
def api_policy_submit(pid: int, request: Request):
    u = _user(request)
    _need_staff(u, "submit policies")
    with _session() as db:
        p = _policy(db, pid)
        cur = _policy_step(db, p, ("draft",), "review")
        if pol.placeholders(cur.body):
            raise HTTPException(status_code=400, detail="Fill in the placeholders first: " +
                                ", ".join("{{" + x + "}}" for x in pol.placeholders(cur.body)))
        now = _now()
        cur.status, cur.submitted_by, cur.submitted_at = "in_review", u["username"], now
        p.status, p.updated_at = "in_review", now
        engine.notify(db, [p.owner], "policy_review", f"Version {cur.version} of \"{p.title}\" waits for approval.",
                      "policy", p.id, now, skip=u["username"])
        engine.log(db, "policy", p.id, "submitted", u["username"], {"version": cur.version}, now)
        db.commit()
        return _policy_view(db, p, full=True)


@router.post("/policies/{pid}/return")
def api_policy_return(pid: int, request: Request, body: ReasonBody):
    u = _user(request)
    _need_staff(u, "review policies")
    with _session() as db:
        p = _policy(db, pid)
        cur = _policy_step(db, p, ("in_review", "approved"), "draft")
        now = _now()
        cur.status = "draft"
        cur.approved_by = cur.approved_at = None
        p.status, p.updated_at = "draft", now
        engine.notify(db, [cur.submitted_by, cur.created_by], "policy_returned",
                      f"Version {cur.version} of \"{p.title}\" was returned: {body.reason[:200]}", "policy", p.id, now,
                      skip=u["username"])
        engine.log(db, "policy", p.id, "returned", u["username"], {"version": cur.version, "reason": body.reason[:300]}, now)
        db.commit()
        return _policy_view(db, p, full=True)


@router.post("/policies/{pid}/approve")
def api_policy_approve(pid: int, request: Request):
    """Maker-checker: the approver is neither the author nor the submitter of the version."""
    u = _user(request)
    _need_staff(u, "approve policies")
    with _session() as db:
        p = _policy(db, pid)
        cur = _policy_step(db, p, ("in_review",), "approved")
        editors = {cur.created_by, cur.submitted_by}
        for e in db.query(PvEvent).filter(PvEvent.entity == "policy", PvEvent.entity_id == p.id,
                                          PvEvent.action == "text_saved"):
            try:
                if (json.loads(e.detail_json or "{}") or {}).get("version") == cur.version:
                    editors.add(e.actor)
            except ValueError:
                pass
        if u["username"] in editors:
            raise HTTPException(status_code=403, detail="You wrote, edited or submitted this version; someone else must "
                                                        "approve it (maker-checker).")
        now = _now()
        cur.status, cur.approved_by, cur.approved_at = "approved", u["username"], now
        p.status, p.updated_at = "approved", now
        engine.log(db, "policy", p.id, "approved", u["username"], {"version": cur.version}, now)
        db.commit()
        return _policy_view(db, p, full=True)


class PublishPolicyBody(BaseModel):
    channels: Optional[List[str]] = None


@router.post("/policies/{pid}/publish")
def api_policy_publish(pid: int, request: Request, body: Optional[PublishPolicyBody] = None):
    """The approved version goes live; the one before is superseded; the people listed are told."""
    u = _user(request)
    _need_staff(u, "publish policies")
    with _session() as db:
        p = _policy(db, pid)
        cur = _policy_step(db, p, ("approved",), "published")
        now = _now()
        old_v = p.published_version
        for v in _pversions(db, p.id):
            if v.status == "published":
                v.status = "superseded"
        cur.status, cur.published_by, cur.published_at = "published", u["username"], now
        p.status, p.published_version, p.updated_at = "published", cur.version, now
        if body is not None and body.channels is not None:
            p.channels_json = json.dumps(_clean_list(body.channels))
        msg = (f"\"{p.title}\" changed: version {cur.version} is published" + (f" (replaces version {old_v})" if old_v else "")
               + (f". {cur.change_summary}" if cur.change_summary else "."))
        told = engine.notify(db, _plist(p, "subscribers_json") + [p.owner], "policy_published", msg, "policy", p.id, now,
                             skip=u["username"])
        engine.log(db, "policy", p.id, "published", u["username"], {"version": cur.version, "told": told,
                                                                      "channels": _plist(p, "channels_json")}, now)
        db.commit()
        return _policy_view(db, p, full=True)


@router.post("/policies/{pid}/retire")
def api_policy_retire(pid: int, request: Request):
    u = _user(request)
    _need_staff(u, "retire policies")
    with _session() as db:
        p = _policy(db, pid)
        p.status, p.public_enabled, p.updated_at = "retired", False, _now()
        engine.log(db, "policy", p.id, "retired", u["username"], None, _now())
        db.commit()
        return _policy_view(db, p, full=True)


def _pversion(db, p: PvPolicy, version: int = 0) -> PvPolicyVersion:
    vs = _pversions(db, p.id)
    if not vs:
        raise HTTPException(status_code=404, detail="The policy has no text yet.")
    if version:
        v = next((x for x in vs if x.version == version), None)
        if v is None:
            raise HTTPException(status_code=404, detail="Version not found.")
        return v
    return next((x for x in vs if x.version == p.published_version), vs[0])


@router.get("/policies/{pid}/diff")
def api_policy_diff(pid: int, request: Request, a: int = 0, b: int = 0):
    """What changed between two versions (default: the live one and the latest)."""
    _user(request)
    with _session() as db:
        p = _policy(db, pid)
        vs = _pversions(db, p.id)
        if not vs:
            raise HTTPException(status_code=404, detail="No versions.")
        new = _pversion(db, p, b) if b else vs[0]
        old = _pversion(db, p, a) if a else (next((x for x in vs if x.version < new.version), None))
        blocks = pol.diff(old.body if old else "", new.body)
        added, removed = pol.diff_counts(blocks)
        return {"old": old.version if old else None, "new": new.version, "blocks": blocks, "added": added,
                "removed": removed}


def _footer_for(p: PvPolicy, v: PvPolicyVersion, org: dict) -> str:
    when = _short(v.published_at) if v.published_at else "not published"
    return (f"{org.get('organisation') or ''} | {p.title} | version {v.version} ({v.status}) | "
            f"published: {when}").strip(" |")


@router.get("/policies/{pid}/export")
def api_policy_export(pid: int, request: Request, format: str = "html", version: int = 0):
    """The live version (or a given one) as HTML for a website or app, PDF or Word."""
    u = _user(request)
    with _session() as db:
        p = _policy(db, pid)
        v = _pversion(db, p, version)
        org = _org(db)
        foot = _footer_for(p, v, org)
        base = re.sub(r"[^A-Za-z0-9]+", "-", p.title).strip("-")[:60] or "policy"
        name = f"{base}-v{v.version}"
        if format == "html":
            out = _download(pol.to_html(p.title, v.body, foot).encode("utf-8"), name + ".html", "text/html; charset=utf-8")
        elif format == "pdf":
            out = _download(exports.policy_pdf(p.title, v.body, foot, org.get("organisation") or ""), name + ".pdf",
                            "application/pdf")
        elif format == "docx":
            out = _download(exports.policy_docx(p.title, v.body, foot), name + ".docx",
                            "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
        else:
            raise HTTPException(status_code=400, detail="format is html, pdf or docx.")
        engine.log(db, "policy", p.id, "exported", u["username"], {"format": format, "version": v.version}, _now())
        db.commit()
        return out


@router.get("/policies/{pid}/change-notice")
def api_change_notice(pid: int, request: Request, version: int = 0, format: str = "html"):
    """The notice to users of what changed in a published version, against the version before it."""
    _user(request)
    with _session() as db:
        p = _policy(db, pid)
        v = _pversion(db, p, version or (p.published_version or 0))
        vs = _pversions(db, p.id)
        prev = next((x for x in vs if x.version < v.version and x.status in ("published", "superseded")), None)
        blocks = pol.diff(prev.body if prev else "", v.body)
        text = exports.change_notice_text(p.title, v.version, prev.version if prev else None,
                                          _short(v.published_at) or "(not yet published)", v.change_summary or "", blocks)
        org = _org(db)
        name = re.sub(r"[^A-Za-z0-9]+", "-", p.title).strip("-")[:50] + f"-changes-v{v.version}"
        if format == "pdf":
            return _download(exports.policy_pdf(f"Changes to {p.title}", text, org.get("organisation") or "",
                                                org.get("organisation") or ""), name + ".pdf", "application/pdf")
        return _download(pol.to_html(f"Changes to {p.title}", text, org.get("organisation") or "").encode("utf-8"),
                         name + ".html", "text/html; charset=utf-8")


@router.get("/public/{slug}", response_class=HTMLResponse, include_in_schema=False)
def api_public_policy(slug: str):
    """A published notice served at a link inside the bank's network, for its websites and apps.
    Only when its owner turned the link on; no sign-in, as a published notice is public."""
    with _session() as db:
        p = db.query(PvPolicy).filter(PvPolicy.public_slug == slug, _not_deleted(PvPolicy.is_deleted)).first()
        if p is None or not p.public_enabled or not p.published_version:
            raise HTTPException(status_code=404, detail="Not Found")
        v = _pversion(db, p)
        return HTMLResponse(pol.to_html(p.title, v.body, _footer_for(p, v, _org(db))))


# ── notifications, scheduler, API schema ─────────────────────────────────────
@router.get("/notifications")
def api_notifications(request: Request, unread: bool = False):
    u = _user(request)
    with _session() as db:
        q = db.query(PvNotification).filter(PvNotification.recipient == u["username"])
        n_unread = q.filter(PvNotification.read_at.is_(None)).count()
        if unread:
            q = q.filter(PvNotification.read_at.is_(None))
        rows = q.order_by(PvNotification.id.desc()).limit(100).all()
        return {"unread": n_unread, "items": [{"id": n.id, "kind": n.kind, "message": n.message, "entity": n.entity,
                                               "entity_id": n.entity_id, "created_at": _iso(n.created_at),
                                               "read": n.read_at is not None} for n in rows]}


@router.post("/notifications/read")
def api_notifications_read(request: Request, body: dict):
    u = _user(request)
    with _session() as db:
        q = db.query(PvNotification).filter(PvNotification.recipient == u["username"], PvNotification.read_at.is_(None))
        ids = body.get("ids")
        if ids:
            q = q.filter(PvNotification.id.in_([int(i) for i in ids]))
        n = 0
        for row in q.all():
            row.read_at = _now()
            n += 1
        db.commit()
        return {"read": n}


def run_tick(now: Optional[datetime] = None) -> dict:
    with _session() as db:
        out = engine.tick(db, now or _now(), _risk_cfg(db), _start_next)
        db.commit()
        return out


@router.post("/tick")
def api_tick(request: Request):
    """Runs the scheduler now: scheduled runs, reminders, escalations, policy reviews."""
    u = _user(request)
    _need_staff(u, "run the scheduler")
    return run_tick()


@router.get("/openapi.json", include_in_schema=False)
def api_schema(request: Request):
    """The schema of this API (OpenAPI 3), for the bank's own integrations. Signed-in users only:
    the app's public /docs stays off."""
    _user(request)
    from fastapi.openapi.utils import get_openapi
    return get_openapi(title="AISecurityAuditOps - Privacy API (Assessments, DPIA, Policies)", version="1.0",
                       description="Send the same sign-in token the app uses: Authorization: Bearer <token>.",
                       routes=router.routes, servers=[{"url": "/api"}])


_scheduler_started = False


def start_scheduler(interval_seconds: int = 300):
    """Runs tick() every few minutes in the background. PRIVACY_SCHEDULER=0 turns it off."""
    global _scheduler_started
    if _scheduler_started or os.environ.get("PRIVACY_SCHEDULER", "1") == "0":
        return
    _scheduler_started = True

    def loop():
        time.sleep(30)
        while True:
            try:
                run_tick()
            except Exception as exc:
                print(f"[PRIVACY] scheduler pass failed: {exc}", flush=True)
            time.sleep(interval_seconds)
    threading.Thread(target=loop, name="privacy-scheduler", daemon=True).start()
