"""Real-time inventory API (/api/inventory): assets, discovery, records, schedules.

Who may do what:
  - an auditor (or admin) adds assets to a session they can open, discovers them,
    reads their records and sets the session's schedule;
  - an admin adds client-wide assets (scope "org"), offered in every session;
  - an auditee has no access: assets carry credentials.
A token or password is accepted on create/update/test and never returned.

The brief's locks: no asset added or discovered while the session's audit runs
(409, the same check uploads use); an audit refused while discovery runs is in
api/audit.py's /start. Discovery is framework-selective: a PQC session reads
cryptography, a DPDP session personal data (inventory/profiles.py, dpdp.py).
"""
import json
import logging
import re
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from datetime import datetime, timezone
from typing import Dict, List, Optional

from fastapi import APIRouter, File, Form, HTTPException, Request, Response, UploadFile
from pydantic import BaseModel, Field, ValidationError

from src.backend.api.login import _require_auth
from src.backend.inventory import catalog as cat
from src.backend.inventory import asset_types, dpdp, importer, jobs, secrets
from src.backend.inventory.collectors import CollectorError, for_source
from src.backend.inventory.collectors.base import failure as collector_failure, passed as collector_steps_passed
from src.backend.inventory.profiles import profile_for
from src.database.db import (SessionLocal, force_master, AuditReport, EvidenceFile, InventoryAsset,
                             InventoryDiscovery, InventorySchedule, InventorySource)

router = APIRouter(prefix="/inventory", tags=["inventory"])
_log = logging.getLogger(__name__)

# Types whose password may come without a user ID (Redis before ACLs: one password for the server).
_SECRET_ALONE = {"redis"}
_HOST_RE = re.compile(r"^[A-Za-z0-9.\-:\[\]_]{1,253}$")
_BRANCH_RE = re.compile(r"^[\w./\-]{1,200}$")
# A repository or service address: a URL with a scheme, or git's user@host:path.
_URL_RE = re.compile(r"^(?:(?:https?|ssh|git|svn|svn\+ssh)://\S{1,490}|[\w.\-]{1,64}@[\w.\-]{1,253}:\S{1,400})$")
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


def _profile(report, framework: Optional[str]) -> str:
    """What this session's discovery reads: the framework picked on the page, else the session's own."""
    return profile_for(framework or report.framework) or ""


def _visible_assets(db, session_id: Optional[str], profile: str = "") -> List[InventoryAsset]:
    q = db.query(InventoryAsset).filter((InventoryAsset.is_deleted == False) | (InventoryAsset.is_deleted.is_(None)))  # noqa: E712
    if session_id:
        q = q.filter((InventoryAsset.scope == "org") | (InventoryAsset.session_id == session_id))
    else:
        q = q.filter(InventoryAsset.scope == "org")
    rows = q.order_by(InventoryAsset.scope.desc(), InventoryAsset.id).all()
    if profile == dpdp.PROFILE:             # only what personal data can be read from, with a login
        codes = {s.id: s.code for s in db.query(InventorySource).all()}
        rows = [a for a in rows if a.secret_enc and dpdp.supports(codes.get(a.source_id, ""))]
    return rows


def _details(a) -> Dict[str, str]:
    try:
        d = json.loads(getattr(a, "details_json", None) or "{}") or {}
    except ValueError:
        return {}
    d.pop(dpdp.FILTER_KEY, None)            # its own field in the view
    return d


def _location(a, source_code: str) -> str:
    return asset_types.location(source_code, a.url, a.branch, getattr(a, "path", None), a.host, a.port,
                                a.database_name, getattr(a, "type_label", None), _details(a))


def _asset_view(db, a, sources: dict, cats: dict, discovery: dict, user: dict) -> dict:
    src = sources.get(a.source_id)
    c = cats.get(a.category_id)
    owner_ok = _is_admin(user) or (a.scope == "session")
    return {
        "id": a.id, "name": a.name, "scope": a.scope, "session_id": a.session_id,
        "category": c.code if c else "", "category_label": c.label if c else "",
        "source": src.code if src else "",
        "source_label": (src.label if src else "") + (f" · {a.type_label}" if getattr(a, "type_label", None) else ""),
        "type_label": getattr(a, "type_label", None) or "", "path": getattr(a, "path", None) or "",
        "details": _details(a), "reader": bool(src and for_source(src.code)),
        "network": bool(src and asset_types.reads_network(src.code)),
        "url": a.url, "branch": a.branch, "host": a.host, "port": a.port, "database": a.database_name,
        "username": a.username, "has_secret": bool(a.secret_enc), "mfa_disabled": bool(a.mfa_disabled),
        "pd_filter": dpdp.filter_of(getattr(a, "details_json", None)),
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
def api_catalog(request: Request, framework: Optional[str] = None):
    _auth(request)
    db = SessionLocal()
    try:
        with force_master():
            cats = cat.catalog(db)
            if profile_for(framework or "") == dpdp.PROFILE:
                cats = dpdp.catalog(cats)
            return {"success": True, "categories": cats, "frameworks": ["PQC", "DPDP"]}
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
    secret: Optional[str] = Field(None, max_length=8192)      # an SSH key or a cloud JSON key fits
    mfa_disabled: bool = False
    path: Optional[str] = None
    type_label: Optional[str] = None
    details: Optional[Dict[str, Optional[str]]] = None         # vendor, model, version, ... (asset_types)
    framework: Optional[str] = None                            # the page's; DPDP asks for a login and takes a filter
    pd_filter: Optional[dict] = None                           # DPDP: which personal data, where, how much


def _validate(db, body: AssetIn, existing=None, for_test: bool = False):
    """(source row, the asset's columns) from what was typed; 400 with the reason otherwise.

    Every type of inventory/asset_types.py can be saved, with the fields its type
    marks required (GitHub: a valid repository URL). A login is optional: an asset
    with an address is read from the network without one. A login that is given
    is stored encrypted: a user ID with its password, and the MFA tick (a service
    account without MFA: discovery runs unattended).
    """
    from src.backend.security.clean_text import clean_safe_text
    src = cat.source_row(db, body.source)
    if src is None:
        raise HTTPException(status_code=400, detail="Unknown asset type.")
    if not src.enabled:
        raise HTTPException(status_code=400, detail=f"{src.label} is turned off on this appliance.")
    spec = asset_types.spec(src.code) or {"fields": [], "login": "password"}
    labels = {f["key"]: f["label"] for f in spec["fields"]}
    required = {f["key"] for f in spec["fields"] if f["required"]}

    def clean(value, what, limit):
        try:
            return clean_safe_text(value, what, limit) or None
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    def need(key, value):
        if key in required and not value:
            if key == "type_label":
                raise HTTPException(status_code=400, detail="Say what the asset is ('What it is', e.g. SCADA gateway).")
            label = re.sub(r"\s*\(optional\)$", "", labels[key])
            raise HTTPException(status_code=400, detail=f"Enter the {label[0].lower() + label[1:]}.")

    try:
        name = clean_safe_text(body.name, "The asset name", _NAME_MAX, required=True)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    fields = {"name": name, "source_id": src.id, "category_id": src.category_id,
              "url": None, "branch": None, "host": None, "port": None, "database_name": None, "username": None,
              "path": None, "type_label": None, "details_json": None, "mfa_disabled": bool(body.mfa_disabled)}

    if "type_label" in labels:
        fields["type_label"] = clean(body.type_label, "What it is", _NAME_MAX)
        need("type_label", fields["type_label"])
    if "url" in labels:
        url = (body.url or "").strip()
        if src.code == "github":
            from src.backend.inventory.collectors.github import parse_repo_url
            try:
                parse_repo_url(url)
            except CollectorError as exc:
                raise HTTPException(status_code=400, detail=str(exc))
        elif url and (len(url) > 500 or not _URL_RE.match(url)):
            raise HTTPException(status_code=400, detail=(
                f"Enter the {labels['url'].lower()} as https://..., ssh://... or user@host:path."))
        need("url", url)
        fields["url"] = url or None
    if "branch" in labels:
        branch = (body.branch or "").strip()
        if branch and not _BRANCH_RE.match(branch):
            raise HTTPException(status_code=400, detail="The branch name has characters a branch cannot have.")
        fields["branch"] = branch or None
    if "path" in labels:
        path = clean(body.path, "The path", 500)
        if path and ".." in re.split(r"[\\/]", path):
            raise HTTPException(status_code=400, detail="The path may not contain '..'.")
        fields["path"] = path
    if "host" in labels:
        host = (body.host or "").strip()
        if not host and "host" in required and spec.get("category") == "database":
            raise HTTPException(status_code=400, detail="Enter the database host (a name or an IP address).")
        if host and not _HOST_RE.match(host):
            raise HTTPException(status_code=400, detail="The host must be a name or an IP address.")
        need("host", host)
        fields["host"] = host or None
    if "port" in labels:
        if body.port is not None and not 0 < int(body.port) < 65536:
            raise HTTPException(status_code=400, detail="The port must be between 1 and 65535.")
        fields["port"] = int(body.port or src.default_port or 0) or None
    if "database" in labels:
        fields["database_name"] = clean(body.database, "The " + labels["database"].lower(), 200)
        need("database", fields["database_name"])
    details = {}
    for k in asset_types.DETAIL_KEYS:
        if k in labels:
            v = clean((body.details or {}).get(k), labels[k], 200)
            if k == "exposure" and v:
                v = asset_types.exposure_word(v)
                if v is None:
                    raise HTTPException(status_code=400, detail=(
                        "Who can reach it: pick Internet-facing or Internal only, or leave it empty."))
            if k == "migration" and v:
                v = asset_types.migration_word(v)
                if v is None:
                    raise HTTPException(status_code=400, detail=(
                        "PQC migration status: pick Not started, In progress or Migrated, or leave it empty."))
            need(k, v)
            if v:
                details[k] = v
    # The DPDP filter stays when another form (PQC's, the import's) saves the asset without one.
    try:
        flt = dpdp.clean_filter(body.pd_filter) if body.pd_filter is not None else \
            dpdp.filter_of(getattr(existing, "details_json", None))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    fields["details_json"] = dpdp.with_filter(json.dumps(details), flt)

    # A login is optional: without one, an asset with an address is read from the
    # network. Given, the user ID and its password go together.
    login = asset_types.login(src.code)
    has_secret = bool(body.secret or (existing is not None and existing.secret_enc))
    if login["user"]:
        user = clean(body.username, "The user ID", 200)
        fields["username"] = user
        if user and not has_secret:
            raise HTTPException(status_code=400, detail=(
                f"Enter the {login['secret'].lower()} for {user}, or leave the user ID empty"
                + (" to read only what the network offers." if asset_types.reads_network(src.code) else ".")))
        if has_secret and not user and src.code not in _SECRET_ALONE:
            raise HTTPException(status_code=400, detail="Enter the user ID that goes with the password.")
    if not login["mfa"]:
        fields["mfa_disabled"] = False
    elif asset_types.needs_mfa_tick(src.code, has_secret) and not body.mfa_disabled and not for_test:
        raise HTTPException(status_code=400, detail="Use a service account with MFA disabled (tick the box): "
                                                    "discovery runs unattended and cannot answer an MFA prompt.")
    if profile_for(body.framework or "") == dpdp.PROFILE:
        need_more = dpdp.missing(src.code, fields, has_secret)
        if need_more:
            raise HTTPException(status_code=400, detail=need_more)
    return src, fields


@router.get("/assets")
def api_list_assets(request: Request, session_id: Optional[str] = None, scope: Optional[str] = None,
                    framework: Optional[str] = None):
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
            profile = _profile(report, framework)
            assets = _visible_assets(db, session_id, profile)
            latest = jobs.latest_discoveries(db, session_id, [a.id for a in assets], profile)
            attached = jobs.active_evidence_ids(db, latest.values())
            live = jobs.progress_of(session_id)
            sch = db.query(InventorySchedule).filter(InventorySchedule.session_id == session_id).first()
            return {
                "success": True,
                "framework_supported": bool(profile),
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
_PLACE_FIELDS = ("source_id", "url", "branch", "host", "port", "database_name", "path")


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
            latest = jobs.latest_discoveries(db, a.session_id, [a.id], profile_for(body.framework or "") or "PQC")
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

_NO_READER = ("{} has no automatic reader yet, so there is nothing to test: save it to the inventory and "
              "upload its configuration or a scan as evidence.")


def _reader_asset(src, fields: dict, asset_id: int = 0) -> dict:
    """The asset as a reader takes it (inventory/collectors/__init__.py)."""
    try:
        details = json.loads(fields.get("details_json") or "{}") or {}
    except ValueError:
        details = {}
    return {"id": asset_id, "name": fields["name"], "url": fields["url"], "branch": fields["branch"],
            "host": fields["host"], "port": fields["port"], "database": fields["database_name"],
            "username": fields["username"], "path": fields["path"], "type": src.code, "source_label": src.label,
            "type_label": fields.get("type_label") or "", "details": details}


def _test_view(res) -> dict:
    """A passed test as the page shows it. A reader answers in a line, or with its own steps."""
    if isinstance(res, dict):
        return {"message": res.get("message", ""), "steps": res.get("steps") or collector_steps_passed(),
                "warn": bool(res.get("warn"))}
    steps = collector_steps_passed()
    warn = "LIMITED" in res                         # signed in, but the account cannot read everything
    if warn:
        steps[-1]["state"] = "warn"
    return {"message": res, "steps": steps, "warn": warn}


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
            personal = profile_for(body.framework or "") == dpdp.PROFILE
            if not personal and for_source(src.code) is None:
                return {"success": True, "ok": None, "reader": False, "message": _NO_READER.format(src.label)}
            if existing is not None:
                _refuse_retarget(existing, fields, body.secret)
            secret = body.secret or (secrets.decrypt(existing.secret_enc) if existing is not None and existing.secret_enc else "")
    except secrets.SecretUnreadable as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        db.close()
    collector = dpdp if personal else for_source(src.code)
    asset = _reader_asset(src, fields, body.asset_id or 0)
    try:
        return {"success": True, "ok": True, **_test_view(collector.test_connection(asset, secret))}
    except CollectorError as exc:
        return {"success": True, **collector_failure(exc)}
    except Exception as exc:
        return {"success": True, "ok": False, "message": f"The test failed: {type(exc).__name__}: {str(exc)[:200]}"}


@router.post("/personal-data/containers")
def api_personal_data_containers(body: TestIn, request: Request):
    """What a DPDP asset holds (tables, collections, folders), so its filter can be set before the discovery."""
    user = _auth(request)
    body.framework = dpdp.PROFILE
    db = SessionLocal()
    try:
        with force_master():
            existing = None
            if body.asset_id:
                existing = _own_asset(db, body.asset_id, user, body.session_id)
            else:
                _session_report(db, body.session_id or "", user)
            src, fields = _validate(db, body, existing=existing, for_test=True)
            if existing is not None:
                _refuse_retarget(existing, fields, body.secret)
            secret = body.secret or (secrets.decrypt(existing.secret_enc) if existing is not None and existing.secret_enc else "")
    except secrets.SecretUnreadable as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        db.close()
    try:
        items = dpdp.containers(_reader_asset(src, fields, body.asset_id or 0), secret)
    except CollectorError as exc:
        raise HTTPException(status_code=400, detail=str(exc) + (f" {exc.fix}" if exc.fix else ""))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Could not list it: {type(exc).__name__}: {str(exc)[:200]}")
    return {"success": True, "items": items[:5000], "total": len(items)}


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
                    "Real-time inventory pulls what the selected framework needs, and only PQC and DPDP have a "
                    "discovery profile so far. Select one of them, or upload evidence files for this framework."))
            _not_while_audit(body.session_id, "discover assets")
            sources, _cats = _lookups(db)
            profile = profile_for(framework)
            assets = _visible_assets(db, body.session_id, profile)
            visible = {a.id for a in assets}
            readable = visible if profile == dpdp.PROFILE else \
                {a.id for a in assets if a.source_id in sources and for_source(sources[a.source_id].code)}
            wanted = [i for i in (body.asset_ids if body.asset_ids is not None else sorted(visible)) if i in visible]
            if not wanted:
                raise HTTPException(status_code=400, detail="No asset to discover. Add an asset first.")
            wanted = [i for i in wanted if i in readable]
            if not wanted:
                raise HTTPException(status_code=400, detail=(
                    "These assets have no automatic reader yet: upload their configuration or a scan as evidence."))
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
def api_status(session_id: str, request: Request, framework: Optional[str] = None):
    user = _auth(request)
    db = SessionLocal()
    try:
        with force_master():
            profile = _profile(_session_report(db, session_id, user), framework)
            assets = _visible_assets(db, session_id, profile)
            latest = jobs.latest_discoveries(db, session_id, [a.id for a in assets], profile)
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
def api_records(session_id: str, asset_id: int, request: Request, framework: Optional[str] = None):
    user = _auth(request)
    db = SessionLocal()
    try:
        with force_master():
            profile = _profile(_session_report(db, session_id, user), framework)
            a = db.query(InventoryAsset).filter(InventoryAsset.id == asset_id).first()
            if a is None or (a.scope == "session" and a.session_id != session_id):
                raise HTTPException(status_code=404, detail="Asset not found.")
            d = (db.query(InventoryDiscovery).filter(InventoryDiscovery.session_id == session_id,
                                                     InventoryDiscovery.asset_id == asset_id, jobs._of(profile),
                                                     InventoryDiscovery.status == "done")
                 .order_by(InventoryDiscovery.id.desc()).first())
            if d is None:
                return {"success": True, "asset": a.name, "records": [], "discovered_at": None}
            summary = json.loads(d.summary_json or "{}")
            records = json.loads(d.records_json or "[]")
            if profile == dpdp.PROFILE:
                return {"success": True, "asset": a.name, "records": records, "discovered_at": _iso(d.finished_at),
                        "notes": summary.get("notes", []), "meta": summary.get("meta", {}),
                        "controls": summary.get("controls", [])}
            from src.backend.vapt.pqc_readiness import readiness
            return {"success": True, "asset": a.name, "records": records,
                    "discovered_at": _iso(d.finished_at), "notes": summary.get("notes", []),
                    "meta": summary.get("meta", {}), "readiness": summary.get("readiness") or readiness(records)}
    finally:
        db.close()


# ── Crypto inventory (CBOM) ───────────────────────────────────────────────────

def _cbom_rows(db, report, session_id: str):
    """The session's crypto inventory: its PQC findings, read back by vapt/pqc_cbom.py."""
    from sqlalchemy import inspect as _sa_inspect
    from src.database.db import Finding
    from src.backend.vapt import pqc_cbom
    fs = []
    cols = [c.key for c in _sa_inspect(Finding).mapper.column_attrs]
    for f in db.query(Finding).filter(Finding.report_id == report.id).all():
        d = {k: getattr(f, k) for k in cols}
        if str(d.get("status") or "").strip().lower() in ("rejected", "deleted", "false positive"):
            continue
        fs.append(d)
    return pqc_cbom.rows(fs, pqc_cbom.inventory_assets(db, session_id))


@router.get("/cbom")
def api_cbom(session_id: str, request: Request, format: str = "table"):
    """table: the rows and their columns; cyclonedx: a CycloneDX 1.6 CBOM file; csv: the table as CSV."""
    from src.backend.vapt import pqc_cbom
    user = _auth(request)
    fmt = (format or "table").strip().lower()
    if fmt not in ("table", "cyclonedx", "csv"):
        raise HTTPException(status_code=400, detail="format is table, cyclonedx or csv.")
    db = SessionLocal()
    try:
        with force_master():
            report = _session_report(db, session_id, user)
            rows = _cbom_rows(db, report, session_id)
            title = report.framework or "PQC Readiness Assessment"
    finally:
        db.close()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
    base = f"cbom_{re.sub(r'[^A-Za-z0-9_-]+', '_', session_id)[:40]}_{stamp}"
    if fmt == "cyclonedx":
        body = json.dumps(pqc_cbom.cyclonedx(rows, title, session_id), indent=2)
        return Response(content=body, media_type="application/vnd.cyclonedx+json",
                        headers={"Content-Disposition": f'attachment; filename="{base}.cdx.json"'})
    if fmt == "csv":
        return Response(content="\ufeff" + pqc_cbom.csv_text(rows), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="{base}.csv"'})
    return {"success": True, "columns": [{"key": k, "label": l} for k, l in pqc_cbom.COLUMNS],
            "rows": pqc_cbom.public_rows(rows), "assets": len({r["asset"] for r in rows})}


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
    current_framework: Optional[str] = None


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
            report = _session_report(db, body.session_id, user)
            # The schedule reads the session's framework, which only an audit start updates:
            # a DPDP session scheduled before its first audit would never run.
            page = profile_for(body.current_framework or "")
            own = profile_for(report.framework)
            if body.mode == "schedule" and page and page != own and dpdp.PROFILE in (page, own):
                report.framework = body.current_framework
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


# ── Import many assets from Excel / CSV ───────────────────────────────────────
#
# template -> preview (nothing saved) -> fix a row -> test -> save the ticked rows.
# Between the steps the rows wait here, in memory, under a random token that only
# the user who uploaded them can use, for IMPORT_TTL seconds. A token or password
# from the file (or typed in the preview) is encrypted the moment it arrives and
# is never sent back to the page: rows go out with has_secret only. The uploaded
# file is read in memory and not stored.

IMPORT_TTL = 30 * 60
IMPORT_TEST_WORKERS = 4
IMPORT_TEST_WAIT = 45            # seconds a row's test may take (GitHub's own timeout is 30)
_imports: dict = {}
_imports_lock = threading.Lock()


def _import_prune():
    now = time.time()
    with _imports_lock:
        for k in [k for k, v in _imports.items() if v["expires"] < now]:
            _imports.pop(k, None)


def _import_get(token: str, user: dict) -> dict:
    _import_prune()
    with _imports_lock:
        job = _imports.get(token or "")
    if job is None or job["user"] != user.get("username"):
        raise HTTPException(status_code=404, detail="This import has expired. Upload the file again.")
    job["expires"] = time.time() + IMPORT_TTL
    return job


def _import_scope(db, user: dict, scope: str, session_id: Optional[str]):
    """('org', None) for an admin's client-wide import, else ('session', id), with the same checks as Add asset."""
    if scope == "org":
        if not _is_admin(user):
            raise HTTPException(status_code=403, detail="Only an admin adds client-wide assets.")
        return "org", None
    report = _session_report(db, session_id or "", user)
    _not_while_audit(report.session_id, "add assets")
    return "session", report.session_id


def _row_body(row: dict) -> AssetIn:
    port = None
    if str(row.get("port") or "").strip():
        port = int(str(row["port"]).strip())
    details = {k: row.get(k) for k in asset_types.DETAIL_KEYS if row.get(k)}
    return AssetIn(name=row.get("name") or "", source=row.get("source") or "", url=row.get("url") or None,
                   branch=row.get("branch") or None, host=row.get("host") or None, port=port,
                   database=row.get("database") or None, username=row.get("username") or None,
                   path=row.get("path") or None, type_label=row.get("type_label") or None,
                   details=details or None,
                   secret="(kept)" if row.get("secret_enc") else None, mfa_disabled=True)


def _place(code, url, branch, host, port, database, path, details, type_label, name) -> tuple:
    ident = (details or {}).get("account") or f"{type_label or ''} {name or ''}"
    return importer.place_key(code, url, branch, host, port, database, path, ident)


def _row_place(db, row: dict) -> tuple:
    src = cat.source_row(db, row.get("source") or "")
    port = row.get("port") or (src.default_port if src else None)
    details = {k: row.get(k) for k in asset_types.DETAIL_KEYS if row.get(k)}
    return _place(row.get("source") or "", row.get("url"), row.get("branch"), row.get("host"), port,
                  row.get("database"), row.get("path"), details, row.get("type_label"), row.get("name"))


def _assess(db, job: dict) -> None:
    """Each row's state: ready / error (with the reason) / exists (an asset reads that place already)."""
    existing = {}
    for a in _visible_assets(db, job["session_id"]):
        src = db.query(InventorySource).filter(InventorySource.id == a.source_id).first()
        if src is None:
            continue
        existing[_place(src.code, a.url, a.branch, a.host, a.port, a.database_name, a.path, _details(a),
                        a.type_label, a.name)] = a
    seen = {}
    for row in job["rows"]:
        row["exists_id"] = None
        row["can_update"] = False
        if row.get("problem"):
            row["state"], row["message"] = "error", row["problem"]
            continue
        if not row.get("source"):
            word = row.get("source_word") or ""
            row["state"], row["message"] = "error", (
                f"Unknown asset type '{word}'." if word
                else "The asset type is empty. Pick one from the list (see the 'Asset types' sheet).")
            continue
        try:
            body = _row_body(row)
        except ValidationError as exc:                          # a value too long for its field
            bad = ", ".join(str(e.get("loc", ("",))[0]) for e in exc.errors())
            row["state"], row["message"] = "error", f"Too long or not valid: {bad}."
            continue
        except (ValueError, TypeError):
            row["state"], row["message"] = "error", "The port must be a number between 1 and 65535."
            continue
        key = _row_place(db, row)
        if not body.secret and getattr(existing.get(key), "secret_enc", None):
            body.secret = "(kept)"              # already saved with one: a blank cell keeps it
        try:
            _validate(db, body, for_test=True)
        except HTTPException as exc:
            row["state"], row["message"] = "error", str(exc.detail)
            continue
        if key in seen:
            row["state"], row["message"] = "error", f"The same asset as {seen[key]}: only the first is added."
            continue
        seen[key] = row["where"]
        a = existing.get(key)
        if a is not None:
            row["exists_id"] = a.id
            row["can_update"] = a.scope == job["scope"]
            row["state"] = "exists"
            row["message"] = (f"Already saved as '{a.name}'." + ("" if row["can_update"] else
                              " It is a client-wide asset from the Admin portal: change it there."))
            continue
        row["state"], row["message"] = "ready", row.get("note") or ""


def _row_view(db, row: dict) -> dict:
    src = cat.source_row(db, row.get("source") or "")
    code = row.get("source") or ""
    details = {k: row.get(k) or "" for k in asset_types.DETAIL_KEYS}
    port = row.get("port") or (src.default_port if src else "")
    location = asset_types.location(code, row.get("url"), row.get("branch"), row.get("path"), row.get("host"),
                                    port, row.get("database"), row.get("type_label"), details)
    label = src.label if src else (row.get("source_word") or "")
    if row.get("type_label") and src:
        label += f" · {row['type_label']}"
    return dict({"id": row["id"], "where": row["where"], "category": row.get("category") or "",
                 "source": code, "source_label": label,
                 "name": row.get("name") or "", "url": row.get("url") or "", "branch": row.get("branch") or "",
                 "host": row.get("host") or "", "port": str(row.get("port") or ""),
                 "database": row.get("database") or "", "path": row.get("path") or "",
                 "type_label": row.get("type_label") or "",
                 "username": row.get("username") or "", "has_secret": bool(row.get("secret_enc")),
                 "reader": bool(src and for_source(src.code)),
                 "network": bool(src and asset_types.reads_network(src.code)),
                 "location": location, "state": row.get("state"), "message": row.get("message") or "",
                 "exists_id": row.get("exists_id"), "can_update": bool(row.get("can_update")),
                 "test": row.get("test")}, **details)


def _import_view(db, token: str, job: dict) -> dict:
    rows = [_row_view(db, r) for r in job["rows"]]
    counts = {s: sum(1 for r in rows if r["state"] == s) for s in ("ready", "error", "exists")}
    return {"success": True, "token": token, "scope": job["scope"], "rows": rows, "counts": counts}


@router.get("/import/template")
def api_import_template(request: Request):
    _auth(request)
    return Response(content=importer.template(),
                    media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": 'attachment; filename="asset_import_template.xlsx"'})


@router.post("/import/preview")
async def api_import_preview(request: Request, file: UploadFile = File(...),
                             session_id: Optional[str] = Form(None), scope: str = Form("session")):
    user = _auth(request)
    data = await file.read(importer.MAX_BYTES + 1)
    try:
        raw = importer.read_rows(file.filename or "", data)
    except importer.ImportFileError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        del data
    db = SessionLocal()
    try:
        with force_master():
            scope, sid = _import_scope(db, user, "org" if scope == "org" else "session", session_id)
            rows = []
            for i, r in enumerate(raw, start=1):
                secret = (r.pop("secret", "") or "").strip()
                r["id"] = i
                r["secret_enc"] = secrets.encrypt(secret) if secret else None
                r["test"] = None
                rows.append(r)
            token = uuid.uuid4().hex
            job = {"user": user.get("username"), "scope": scope, "session_id": sid, "rows": rows,
                   "expires": time.time() + IMPORT_TTL}
            _assess(db, job)
            _import_prune()
            with _imports_lock:
                _imports[token] = job
            return _import_view(db, token, job)
    finally:
        db.close()


def importer_keys() -> tuple:
    return tuple(k for k in asset_types.ALL_KEYS)


class ImportRowIn(BaseModel):
    token: str
    id: int
    name: Optional[str] = Field(None, max_length=_NAME_MAX)
    source: Optional[str] = None
    url: Optional[str] = Field(None, max_length=500)
    branch: Optional[str] = Field(None, max_length=200)
    host: Optional[str] = Field(None, max_length=253)
    port: Optional[str] = Field(None, max_length=10)
    database: Optional[str] = Field(None, max_length=200)
    username: Optional[str] = Field(None, max_length=200)
    path: Optional[str] = Field(None, max_length=500)
    type_label: Optional[str] = Field(None, max_length=200)
    vendor: Optional[str] = Field(None, max_length=200)
    model: Optional[str] = Field(None, max_length=200)
    version: Optional[str] = Field(None, max_length=200)
    protocol: Optional[str] = Field(None, max_length=200)
    region: Optional[str] = Field(None, max_length=200)
    account: Optional[str] = Field(None, max_length=200)
    tenant: Optional[str] = Field(None, max_length=200)
    exposure: Optional[str] = Field(None, max_length=40)
    migration: Optional[str] = Field(None, max_length=40)
    secret: Optional[str] = Field(None, max_length=8192)       # blank keeps what the row has


@router.post("/import/row")
def api_import_row(body: ImportRowIn, request: Request):
    """Fix one row in the preview, or type its missing password / token."""
    user = _auth(request)
    job = _import_get(body.token, user)
    row = next((r for r in job["rows"] if r["id"] == body.id), None)
    if row is None:
        raise HTTPException(status_code=404, detail="Row not found.")
    for k in ("name", "username") + importer_keys():
        v = getattr(body, k)
        if v is not None:
            row[k] = v.strip()
    if body.source is not None:
        row["source_word"] = body.source
        row["source"] = importer.source_code(body.source) or body.source.strip().lower()
        spec = asset_types.spec(row["source"])
        if spec:
            row["category"] = spec["category"]
        row["note"] = ""
    if body.secret:
        row["secret_enc"] = secrets.encrypt(body.secret)
    row["problem"] = ""                     # a formula cell is now typed text
    row["test"] = None
    db = SessionLocal()
    try:
        with force_master():
            _assess(db, job)
            return _import_view(db, body.token, job)
    finally:
        db.close()


class ImportIdsIn(BaseModel):
    token: str
    ids: List[int] = Field(default_factory=list, max_length=importer.MAX_ROWS)


def _test_one(code: str, asset: dict, secret: str) -> dict:
    try:
        view = _test_view(for_source(code).test_connection(asset, secret))
        return dict({"ok": True, "message": view["message"]}, **({"warn": True} if view["warn"] else {}))
    except CollectorError as exc:
        f = collector_failure(exc)
        if f.get("fix"):
            f["message"] = f"{f['message']} Fix: {f['fix']}"
        return f
    except Exception as exc:
        return {"ok": False, "message": f"The test failed: {type(exc).__name__}: {str(exc)[:200]}"}


@router.post("/import/test")
def api_import_test(body: ImportIdsIn, request: Request):
    """Test the chosen rows' connections, IMPORT_TEST_WORKERS at a time."""
    user = _auth(request)
    job = _import_get(body.token, user)
    wanted = set(body.ids)
    db = SessionLocal()
    plans = []
    try:
        with force_master():
            for row in job["rows"]:
                if row["id"] not in wanted or row.get("state") not in ("ready", "exists"):
                    continue
                try:
                    src, fields = _validate(db, _row_body(row), for_test=True)
                    if for_source(src.code) is None:
                        row["test"] = {"ok": None, "message": "No automatic reader yet: nothing to test."}
                        continue
                    secret = secrets.decrypt(row["secret_enc"]) if row.get("secret_enc") else ""
                    if not secret and row.get("exists_id"):
                        a = db.query(InventoryAsset).filter(InventoryAsset.id == row["exists_id"]).first()
                        secret = secrets.decrypt(a.secret_enc) if a is not None and a.secret_enc else ""
                except (HTTPException, secrets.SecretUnreadable, ValueError) as exc:
                    row["test"] = {"ok": False, "message": str(getattr(exc, "detail", exc))}
                    continue
                plans.append((row, src.code, _reader_asset(src, fields), secret))
    finally:
        db.close()
    pool = ThreadPoolExecutor(max_workers=IMPORT_TEST_WORKERS, thread_name_prefix="inv-import-test")
    try:
        futures = [(row, pool.submit(_test_one, code, asset, secret)) for row, code, asset, secret in plans]
        deadline = time.time() + IMPORT_TEST_WAIT * max(1, -(-len(plans) // IMPORT_TEST_WORKERS))
        for row, fut in futures:
            try:
                row["test"] = fut.result(timeout=max(1.0, deadline - time.time()))
            except FutureTimeout:
                row["test"] = {"ok": False, "message": f"No answer within {IMPORT_TEST_WAIT} seconds."}
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    db = SessionLocal()
    try:
        with force_master():
            view = _import_view(db, body.token, job)
            tested = [r for r in view["rows"] if r["id"] in wanted and r["test"]]
            view["tested"] = {"ok": sum(1 for r in tested if r["test"]["ok"] is True),
                              "failed": sum(1 for r in tested if r["test"]["ok"] is False),
                              "no_reader": sum(1 for r in tested if r["test"]["ok"] is None)}
            return view
    finally:
        db.close()


class ImportSaveIn(BaseModel):
    token: str
    ids: List[int] = Field(default_factory=list, max_length=importer.MAX_ROWS)
    update_ids: List[int] = Field(default_factory=list, max_length=importer.MAX_ROWS)
    mfa_disabled: bool = False


@router.post("/import/save")
def api_import_save(body: ImportSaveIn, request: Request):
    """Add the ticked Ready rows; update the ticked Already-exists rows named in update_ids."""
    user = _auth(request)
    job = _import_get(body.token, user)
    wanted, updates = set(body.ids), set(body.update_ids)
    db = SessionLocal()
    try:
        with force_master():
            _import_scope(db, user, job["scope"], job["session_id"])
            _assess(db, job)                    # the session may have changed since the preview
            chosen = [r for r in job["rows"] if r["id"] in wanted]
            if not chosen:
                raise HTTPException(status_code=400, detail="Tick at least one row to save.")
            if not body.mfa_disabled and any(
                    r["state"] in ("ready", "exists")
                    and asset_types.needs_mfa_tick(r.get("source") or "", bool(r.get("secret_enc"))) for r in chosen):
                raise HTTPException(status_code=400, detail=(
                    "Confirm that the accounts in the ticked rows are service accounts with MFA disabled "
                    "(tick the box): discovery runs unattended and cannot answer an MFA prompt."))
            added, updated, skipped = [], [], []
            for row in chosen:
                if row["state"] == "error":
                    skipped.append({"id": row["id"], "where": row["where"], "reason": row["message"]})
                    continue
                if row["state"] == "exists" and not (row["id"] in updates and row["can_update"]):
                    skipped.append({"id": row["id"], "where": row["where"], "reason": row["message"]})
                    continue
                try:
                    b = _row_body(row)
                    b.mfa_disabled = bool(body.mfa_disabled)
                    if row["state"] == "exists":
                        a = _own_asset(db, row["exists_id"], user, job["session_id"])
                        src, fields = _validate(db, b, existing=a)
                        new_secret = secrets.decrypt(row["secret_enc"]) if row.get("secret_enc") else None
                        _refuse_retarget(a, fields, new_secret)
                        _forget_discoveries(db, a, moved=False)
                        for k, v in fields.items():
                            setattr(a, k, v)
                        if row.get("secret_enc"):
                            a.secret_enc = row["secret_enc"]
                        a.updated_at = _now()
                        updated.append(row["id"])
                    else:
                        src, fields = _validate(db, b)
                        db.add(InventoryAsset(scope=job["scope"], session_id=job["session_id"],
                                              created_by=user.get("username"), created_at=_now(),
                                              secret_enc=row.get("secret_enc"), **fields))
                        added.append(row["id"])
                except HTTPException as exc:
                    skipped.append({"id": row["id"], "where": row["where"], "reason": str(exc.detail)})
            db.commit()
    finally:
        db.close()
    with _imports_lock:
        _imports.pop(body.token, None)
    _log.info("Inventory import by %s (%s%s): %d added, %d updated, %d skipped",
              user.get("username"), job["scope"], f" {job['session_id']}" if job["session_id"] else "",
              len(added), len(updated), len(skipped))
    return {"success": True, "added": len(added), "updated": len(updated), "skipped": skipped}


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
                          "weak": summary.get("weak", 0), "profile": d.framework or "PQC",
                          "discovered_at": _iso(d.finished_at)}
    return out
