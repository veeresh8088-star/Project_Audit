"""Real-time inventory API (/api/inventory): assets, discovery, records, schedules.

Who may do what:
  - an auditor (or admin) adds assets to a session they can open, discovers them,
    reads their records and sets the session's schedule;
  - an admin adds client-wide assets (scope "org"), offered in every session;
  - an auditee has no access: assets carry credentials.
A token or password is accepted on create/update/test and never returned.

The brief's locks: no asset added or discovered while the session's audit runs
(409, the same check uploads use); an audit refused while discovery runs is in
api/audit.py's /start. Discovery is framework-selective: only a PQC session can
discover (inventory/profiles.py).
"""
import json
import re
from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from src.backend.api.login import _require_auth
from src.backend.inventory import catalog as cat
from src.backend.inventory import jobs, secrets
from src.backend.inventory.collectors import CollectorError, for_source
from src.backend.inventory.profiles import profile_for
from src.database.db import (SessionLocal, force_master, AuditReport, EvidenceFile, InventoryAsset,
                             InventoryDiscovery, InventorySchedule, InventorySource)

router = APIRouter(prefix="/inventory", tags=["inventory"])

_HOST_RE = re.compile(r"^[A-Za-z0-9.\-:\[\]_]{1,253}$")
_BRANCH_RE = re.compile(r"^[\w./\-]{1,200}$")
_NAME_MAX = 120


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _iso(dt) -> Optional[str]:
    return dt.isoformat() + "Z" if dt else None


def _auth(request: Request) -> dict:
    user = _require_auth(request)
    if (user.get("role") or "").lower() not in ("auditor", "admin"):
        raise HTTPException(status_code=403, detail="Only auditors and admins can manage assets.")
    return user


def _is_admin(user: dict) -> bool:
    return (user.get("role") or "").lower() == "admin"


def _session_report(db, session_id: str, user: dict):
    from src.backend.api.audit import _assert_session_access
    if not session_id:
        raise HTTPException(status_code=400, detail="session_id is required.")
    report = db.query(AuditReport).filter(AuditReport.session_id == session_id).first()
    if report is None:
        raise HTTPException(status_code=404, detail="Session not found.")
    _assert_session_access(db, report, user)
    return report


def _not_while_audit(session_id: str, action: str):
    from src.backend.api.audit import _assert_session_not_running
    _assert_session_not_running(session_id, action)


def _visible_assets(db, session_id: Optional[str]) -> List[InventoryAsset]:
    q = db.query(InventoryAsset).filter((InventoryAsset.is_deleted == False) | (InventoryAsset.is_deleted.is_(None)))  # noqa: E712
    if session_id:
        q = q.filter((InventoryAsset.scope == "org") | (InventoryAsset.session_id == session_id))
    else:
        q = q.filter(InventoryAsset.scope == "org")
    return q.order_by(InventoryAsset.scope.desc(), InventoryAsset.id).all()


def _location(a, source_code: str) -> str:
    if source_code == "github":
        url = re.sub(r"^https?://", "", a.url or "")
        return f"{url} · {a.branch or 'default branch'}"
    return f"{a.host}:{a.port}/{a.database_name or ''}"


def _asset_view(db, a, sources: dict, cats: dict, discovery: dict, user: dict) -> dict:
    src = sources.get(a.source_id)
    c = cats.get(a.category_id)
    owner_ok = _is_admin(user) or (a.scope == "session")
    return {
        "id": a.id, "name": a.name, "scope": a.scope, "session_id": a.session_id,
        "category": c.code if c else "", "category_label": c.label if c else "",
        "source": src.code if src else "", "source_label": src.label if src else "",
        "url": a.url, "branch": a.branch, "host": a.host, "port": a.port, "database": a.database_name,
        "username": a.username, "has_secret": bool(a.secret_enc), "mfa_disabled": bool(a.mfa_disabled),
        "location": _location(a, src.code if src else ""), "created_by": a.created_by,
        "created_at": _iso(a.created_at), "can_edit": owner_ok, "discovery": discovery,
    }


def _lookups(db):
    from src.database.db import InventoryCategory
    cat.ensure_catalog(db)
    return ({s.id: s for s in db.query(InventorySource).all()},
            {c.id: c for c in db.query(InventoryCategory).all()})


# ── Catalog ───────────────────────────────────────────────────────────────────

@router.get("/catalog")
def api_catalog(request: Request):
    _auth(request)
    db = SessionLocal()
    try:
        with force_master():
            return {"success": True, "categories": cat.catalog(db),
                    "frameworks": ["PQC"]}
    finally:
        db.close()


# ── Assets ────────────────────────────────────────────────────────────────────

class AssetIn(BaseModel):
    session_id: Optional[str] = None
    scope: str = "session"                      # "session" | "org"
    name: str = Field(..., min_length=1, max_length=_NAME_MAX)
    source: str
    url: Optional[str] = None
    branch: Optional[str] = None
    host: Optional[str] = None
    port: Optional[int] = None
    database: Optional[str] = None
    username: Optional[str] = None
    secret: Optional[str] = Field(None, max_length=4096)
    mfa_disabled: bool = False


def _validate(db, body: AssetIn, existing=None, for_test: bool = False):
    from src.backend.security.clean_text import clean_safe_text
    src = cat.source_row(db, body.source)
    if src is None:
        raise HTTPException(status_code=400, detail="Unknown asset source.")
    if not src.enabled:
        raise HTTPException(status_code=400, detail=f"{src.label} is not available yet.")
    try:
        name = clean_safe_text(body.name, "The asset name", _NAME_MAX, required=True)
        db_name = clean_safe_text(body.database, "The database name", 200)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    fields = {"name": name, "source_id": src.id, "category_id": src.category_id,
              "url": None, "branch": None, "host": None, "port": None, "database_name": None, "username": None,
              "mfa_disabled": bool(body.mfa_disabled)}
    if src.code == "github":
        from src.backend.inventory.collectors.github import parse_repo_url
        try:
            parse_repo_url(body.url or "")
        except CollectorError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        branch = (body.branch or "").strip()
        if branch and not _BRANCH_RE.match(branch):
            raise HTTPException(status_code=400, detail="The branch name has characters a branch cannot have.")
        fields.update(url=(body.url or "").strip(), branch=branch or None, mfa_disabled=False)
    else:
        host = (body.host or "").strip()
        if not host or not _HOST_RE.match(host):
            raise HTTPException(status_code=400, detail="Enter the database host (a name or an IP address).")
        port = int(body.port or src.default_port or 0)
        if not 0 < port < 65536:
            raise HTTPException(status_code=400, detail="The port must be between 1 and 65535.")
        user = (body.username or "").strip()
        if not user:
            raise HTTPException(status_code=400, detail="Enter the service account's user ID.")
        if not body.mfa_disabled and not for_test:
            raise HTTPException(status_code=400, detail="Use a service account with MFA disabled (tick the box): "
                                                        "discovery runs unattended and cannot answer an MFA prompt.")
        fields.update(host=host, port=port, database_name=db_name or None, username=user[:200])
        if not (body.secret or (existing is not None and existing.secret_enc)):
            raise HTTPException(status_code=400, detail="Enter the service account's password.")
    return src, fields


@router.get("/assets")
def api_list_assets(request: Request, session_id: Optional[str] = None, scope: Optional[str] = None):
    user = _auth(request)
    db = SessionLocal()
    try:
        with force_master():
            sources, cats = _lookups(db)
            if scope == "org" or not session_id:
                if not _is_admin(user):
                    raise HTTPException(status_code=403, detail="Client-wide assets are managed by an admin.")
                assets = _visible_assets(db, None)
                latest = jobs.latest_discoveries(db, None, [a.id for a in assets])
                return {"success": True, "assets": [
                    _asset_view(db, a, sources, cats, jobs.discovery_view(latest.get(a.id), None), user)
                    for a in assets]}
            report = _session_report(db, session_id, user)
            assets = _visible_assets(db, session_id)
            latest = jobs.latest_discoveries(db, session_id, [a.id for a in assets])
            attached = jobs.active_evidence_ids(db, latest.values())
            live = jobs.progress_of(session_id)
            sch = db.query(InventorySchedule).filter(InventorySchedule.session_id == session_id).first()
            return {
                "success": True,
                "framework_supported": bool(profile_for(report.framework)),
                "assets": [_asset_view(db, a, sources, cats,
                                       jobs.discovery_view(latest.get(a.id), live.get(a.id), attached), user)
                           for a in assets],
                "discovering": bool(live), "audit_running": jobs.audit_running(session_id),
                "schedule": _schedule_view(sch),
            }
    finally:
        db.close()


@router.post("/assets")
def api_create_asset(body: AssetIn, request: Request):
    user = _auth(request)
    db = SessionLocal()
    try:
        with force_master():
            scope = "org" if body.scope == "org" else "session"
            if scope == "org":
                if not _is_admin(user):
                    raise HTTPException(status_code=403, detail="Only an admin adds client-wide assets.")
                session_id = None
            else:
                report = _session_report(db, body.session_id or "", user)
                session_id = report.session_id
                _not_while_audit(session_id, "add assets")
            src, fields = _validate(db, body)
            a = InventoryAsset(scope=scope, session_id=session_id, created_by=user.get("username"),
                               created_at=_now(), secret_enc=secrets.encrypt(body.secret) if body.secret else None,
                               **fields)
            db.add(a)
            db.commit()
            sources, cats = _lookups(db)
            return {"success": True, "asset": _asset_view(db, a, sources, cats, {"status": "new"}, user)}
    finally:
        db.close()


def _refuse_retarget(a, fields: dict, new_secret: Optional[str]) -> None:
    """A stored token or password is used only for the place it was entered for.

    Otherwise anyone who can edit the asset could point it at their own server,
    press Discover, and receive the stored credential -- which they were never
    shown. A new place, or another account, needs the credential typed again.
    """
    if new_secret or not a.secret_enc:
        return
    same = (a.source_id == fields["source_id"] and (a.url or None) == fields["url"]
            and (a.host or None) == fields["host"] and a.port == fields["port"]
            and (a.username or None) == fields["username"])
    if not same:
        raise HTTPException(status_code=400, detail=(
            "The asset now points somewhere else, so its stored credential is not used: "
            "enter the token or password again."))


# What decides where an asset's records come from: another value here is another place.
_PLACE_FIELDS = ("source_id", "url", "branch", "host", "port", "database_name")


def _forget_discoveries(db, a, moved: bool) -> None:
    """What earlier discoveries said of an asset that has just changed.

    A failed one no longer stands: its reason described the asset as it was, and
    it kept the row on "Fix" with no way to run the corrected asset. Moved to
    another place, the records too: what was read there is not this asset's any
    more, so its evidence leaves the sessions -- the audit must not read it.
    """
    rows = db.query(InventoryDiscovery).filter(InventoryDiscovery.asset_id == a.id).all()
    for sid in {d.session_id for d in rows}:
        if a.id in jobs.progress_of(sid):
            raise HTTPException(status_code=409, detail="This asset is being discovered; change it when that finishes.")
        if moved:
            _not_while_audit(sid, "change assets")
    evidence_ids = set()
    for d in rows:
        if moved or d.status != "done":
            evidence_ids.update(json.loads(d.evidence_ids or "[]"))
            db.delete(d)
    if evidence_ids:
        db.query(EvidenceFile).filter(EvidenceFile.id.in_(list(evidence_ids))).update(
            {"is_deleted": True}, synchronize_session=False)


def _own_asset(db, asset_id: int, user: dict, session_id: Optional[str]):
    a = db.query(InventoryAsset).filter(InventoryAsset.id == asset_id).first()
    if a is None or a.is_deleted:
        raise HTTPException(status_code=404, detail="Asset not found.")
    if a.scope == "org":
        if not _is_admin(user):
            raise HTTPException(status_code=403, detail="Client-wide assets are changed by an admin.")
    else:
        _session_report(db, a.session_id or "", user)
        if session_id and session_id != a.session_id:
            raise HTTPException(status_code=403, detail="This asset belongs to another session.")
    return a


@router.put("/assets/{asset_id}")
def api_update_asset(asset_id: int, body: AssetIn, request: Request):
    user = _auth(request)
    db = SessionLocal()
    try:
        with force_master():
            a = _own_asset(db, asset_id, user, body.session_id)
            if a.scope == "session":
                _not_while_audit(a.session_id, "change assets")
                if asset_id in jobs.progress_of(a.session_id):
                    raise HTTPException(status_code=409, detail="This asset is being discovered; change it when that finishes.")
            src, fields = _validate(db, body, existing=a)
            _refuse_retarget(a, fields, body.secret)
            _forget_discoveries(db, a, moved=any((getattr(a, k) or None) != (fields[k] or None) for k in _PLACE_FIELDS))
            for k, v in fields.items():
                setattr(a, k, v)
            if body.secret:
                a.secret_enc = secrets.encrypt(body.secret)
            a.updated_at = _now()
            db.commit()
            sources, cats = _lookups(db)
            latest = jobs.latest_discoveries(db, a.session_id, [a.id])
            return {"success": True, "asset": _asset_view(db, a, sources, cats,
                                                          jobs.discovery_view(latest.get(a.id), None), user)}
    finally:
        db.close()


@router.delete("/assets/{asset_id}")
def api_delete_asset(asset_id: int, request: Request, session_id: Optional[str] = None):
    user = _auth(request)
    db = SessionLocal()
    try:
        with force_master():
            a = _own_asset(db, asset_id, user, session_id)
            if a.scope == "session":
                _not_while_audit(a.session_id, "remove assets")
                if asset_id in jobs.progress_of(a.session_id):
                    raise HTTPException(status_code=409, detail="This asset is being discovered; remove it when that finishes.")
                # Its evidence leaves the session with it: the audit must not read
                # an asset the screen no longer lists.
                ids = set()
                for d in db.query(InventoryDiscovery).filter(InventoryDiscovery.asset_id == a.id,
                                                             InventoryDiscovery.session_id == a.session_id).all():
                    ids.update(json.loads(d.evidence_ids or "[]"))
                if ids:
                    db.query(EvidenceFile).filter(EvidenceFile.id.in_(list(ids))).update(
                        {"is_deleted": True}, synchronize_session=False)
            a.is_deleted = True
            a.updated_at = _now()
            db.commit()
            return {"success": True}
    finally:
        db.close()


# ── Test connection ───────────────────────────────────────────────────────────

class TestIn(AssetIn):
    asset_id: Optional[int] = None
    name: str = "connection test"


@router.post("/test-connection")
def api_test_connection(body: TestIn, request: Request):
    user = _auth(request)
    db = SessionLocal()
    try:
        with force_master():
            existing = None
            if body.asset_id:
                existing = _own_asset(db, body.asset_id, user, body.session_id)
            elif body.session_id:
                _session_report(db, body.session_id, user)
            src, fields = _validate(db, body, existing=existing, for_test=True)
            if existing is not None:
                _refuse_retarget(existing, fields, body.secret)
            secret = body.secret or (secrets.decrypt(existing.secret_enc) if existing is not None and existing.secret_enc else "")
    except secrets.SecretUnreadable as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        db.close()
    collector = for_source(src.code)
    asset = {"id": body.asset_id or 0, "name": fields["name"], "url": fields["url"], "branch": fields["branch"],
             "host": fields["host"], "port": fields["port"], "database": fields["database_name"],
             "username": fields["username"]}
    try:
        return {"success": True, "ok": True, "message": collector.test_connection(asset, secret)}
    except CollectorError as exc:
        return {"success": True, "ok": False, "message": str(exc)}
    except Exception as exc:
        return {"success": True, "ok": False, "message": f"The test failed: {type(exc).__name__}: {str(exc)[:200]}"}


# ── Discovery ─────────────────────────────────────────────────────────────────

class DiscoverIn(BaseModel):
    session_id: str
    asset_ids: Optional[List[int]] = None       # None: every asset of the session
    current_framework: Optional[str] = None


@router.post("/discover")
def api_discover(body: DiscoverIn, request: Request):
    user = _auth(request)
    db = SessionLocal()
    try:
        with force_master():
            report = _session_report(db, body.session_id, user)
            framework = body.current_framework or report.framework
            if not profile_for(framework):
                raise HTTPException(status_code=400, detail=(
                    "Real-time inventory pulls what the selected framework needs, and only PQC has a "
                    "discovery profile so far. Select PQC, or upload evidence files for this framework."))
            _not_while_audit(body.session_id, "discover assets")
            visible = {a.id for a in _visible_assets(db, body.session_id)}
            wanted = [i for i in (body.asset_ids if body.asset_ids is not None else sorted(visible)) if i in visible]
            if not wanted:
                raise HTTPException(status_code=400, detail="No asset to discover. Add an asset first.")
            report_id = report.id
    finally:
        db.close()
    try:
        res = jobs.start(body.session_id, report_id, wanted, framework, user.get("username") or "auditor")
    except jobs.AuditRunning:
        raise HTTPException(status_code=409, detail="The audit scan is running: assets are discovered again when it completes.")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"success": True, **res}


@router.get("/status")
def api_status(session_id: str, request: Request):
    user = _auth(request)
    db = SessionLocal()
    try:
        with force_master():
            _session_report(db, session_id, user)
            assets = _visible_assets(db, session_id)
            latest = jobs.latest_discoveries(db, session_id, [a.id for a in assets])
            attached = jobs.active_evidence_ids(db, latest.values())
            live = jobs.progress_of(session_id)
            views = {a.id: jobs.discovery_view(latest.get(a.id), live.get(a.id), attached) for a in assets}
            running = [v for v in views.values() if v["status"] == "running"]
            overall = round(sum(v.get("progress", 0) for v in running) / len(running)) if running else 0
            return {"success": True, "discovering": bool(live), "audit_running": jobs.audit_running(session_id),
                    "overall": overall, "assets": [{"id": k, "discovery": v} for k, v in views.items()]}
    finally:
        db.close()


@router.get("/records")
def api_records(session_id: str, asset_id: int, request: Request):
    user = _auth(request)
    db = SessionLocal()
    try:
        with force_master():
            _session_report(db, session_id, user)
            a = db.query(InventoryAsset).filter(InventoryAsset.id == asset_id).first()
            if a is None or (a.scope == "session" and a.session_id != session_id):
                raise HTTPException(status_code=404, detail="Asset not found.")
            d = (db.query(InventoryDiscovery).filter(InventoryDiscovery.session_id == session_id,
                                                     InventoryDiscovery.asset_id == asset_id,
                                                     InventoryDiscovery.status == "done")
                 .order_by(InventoryDiscovery.id.desc()).first())
            if d is None:
                return {"success": True, "asset": a.name, "records": [], "discovered_at": None}
            summary = json.loads(d.summary_json or "{}")
            return {"success": True, "asset": a.name, "records": json.loads(d.records_json or "[]"),
                    "discovered_at": _iso(d.finished_at), "notes": summary.get("notes", []),
                    "meta": summary.get("meta", {})}
    finally:
        db.close()


# ── Schedule ──────────────────────────────────────────────────────────────────

def _schedule_view(sch) -> dict:
    if sch is None:
        return {"mode": "ondemand", "frequency": "daily", "weekday": 0, "time": "02:00", "next_run_at": None,
                "last_run_at": None}
    return {"mode": sch.mode, "frequency": sch.frequency, "weekday": sch.weekday, "time": sch.time_hhmm,
            "next_run_at": _iso(sch.next_run_at) if sch.mode == "schedule" else None,
            "last_run_at": _iso(sch.last_run_at)}


class ScheduleIn(BaseModel):
    session_id: str
    mode: str = "ondemand"
    frequency: str = "daily"
    weekday: int = Field(0, ge=0, le=6)
    time: str = "02:00"
    tz_offset: int = Field(0, ge=-14 * 60, le=14 * 60)


@router.put("/schedule")
def api_set_schedule(body: ScheduleIn, request: Request):
    user = _auth(request)
    if body.mode not in ("ondemand", "schedule") or body.frequency not in ("daily", "weekly", "monthly"):
        raise HTTPException(status_code=400, detail="Unknown schedule.")
    if not re.fullmatch(r"([01]?\d|2[0-3]):[0-5]\d", body.time or ""):
        raise HTTPException(status_code=400, detail="The time must be HH:MM.")
    db = SessionLocal()
    try:
        with force_master():
            _session_report(db, body.session_id, user)
            sch = db.query(InventorySchedule).filter(InventorySchedule.session_id == body.session_id).first()
            if sch is None:
                sch = InventorySchedule(session_id=body.session_id)
                db.add(sch)
            sch.mode, sch.frequency, sch.weekday = body.mode, body.frequency, body.weekday
            sch.time_hhmm, sch.tz_offset = body.time, body.tz_offset
            sch.next_run_at = (jobs.next_run(body.frequency, body.weekday, body.time, body.tz_offset, _now())
                               if body.mode == "schedule" else None)
            sch.updated_by, sch.updated_at = user.get("username"), _now()
            db.commit()
            return {"success": True, "schedule": _schedule_view(sch)}
    finally:
        db.close()


# ── For the evidence list (api/audit.py /evidence) ────────────────────────────

def realtime_evidence(db, report_id: int, session_id: str) -> dict:
    """{evidence id: what wrote it} for the evidence files discovery wrote in this session."""
    out = {}
    rows = (db.query(InventoryDiscovery).filter(InventoryDiscovery.session_id == session_id,
                                                InventoryDiscovery.status == "done")
            .order_by(InventoryDiscovery.id).all())
    if not rows:
        return out
    assets = {a.id: a for a in db.query(InventoryAsset).filter(
        InventoryAsset.id.in_(list({r.asset_id for r in rows}))).all()}
    sources = {s.id: s for s in db.query(InventorySource).all()}
    for d in rows:                                          # later discoveries overwrite earlier ones
        a = assets.get(d.asset_id)
        if a is None:
            continue
        summary = json.loads(d.summary_json or "{}")
        src = sources.get(a.source_id)
        for ev_id in json.loads(d.evidence_ids or "[]"):
            out[ev_id] = {"asset_id": a.id, "asset": a.name, "source": src.label if src else "",
                          "records": summary.get("records", 0), "vulnerable": summary.get("vulnerable", 0),
                          "weak": summary.get("weak", 0), "discovered_at": _iso(d.finished_at)}
    return out
