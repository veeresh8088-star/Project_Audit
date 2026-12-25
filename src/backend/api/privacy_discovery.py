# -*- coding: utf-8 -*-
"""DPDP data discovery API (/api/privacy/discovery): where personal data sits and how it is protected.

    GET    /kinds                     the source kinds, the personal data types (built in + own), defaults
    PUT    /types                     the organisation's own types (auditor / admin)
    PUT    /settings                  retention period used by DPDP-12
    GET    /sources                   every source with its last scan
    POST   /sources                   add a source (its password stored encrypted, never returned)
    PUT    /sources/{id}              change it (a new address needs the password again)
    DELETE /sources/{id}
    POST   /test                      sign in with what the form holds; where it failed and what to fix
    POST   /containers                what the source holds (tables, collections, folders), for the filter
    POST   /sources/{id}/scan         read it through its filter (in the background)
    GET    /scans/{id}                progress
    GET    /sources/{id}/findings     the last scan: findings, settings read, notes
    GET    /overview                  every source's last scan, totals and the DPDP controls answered
    GET    /export?format=csv         the inventory as a spreadsheet

Only auditors and admins use it. A folder on the appliance is read only under the folders named in
DPDP_DISCOVERY_ROOTS (a network share is mounted there), so a source cannot open the appliance's
own files.
"""
import csv
import io
import json
import os
import threading
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field

from src.backend.api import privacy as pvapi
from src.backend.inventory import secrets as sec
from src.backend.inventory.collectors.base import CollectorError, failure, passed
from src.backend.privacy.discovery import controls as ctl
from src.backend.privacy.discovery import detectors as det
from src.backend.privacy.discovery import sources as srcs
from src.backend.shared import paths as _paths
from src.database.db import PvDataFinding, PvDataScan, PvDataSource, PvEvent, force_master

router = APIRouter(prefix="/privacy/discovery", tags=["privacy-discovery"])

_running = {}
_run_lock = threading.Lock()
STALE = timedelta(hours=6)


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _iso(dt) -> Optional[str]:
    return dt.isoformat() + "Z" if dt else None


def _staff(request: Request) -> dict:
    u = pvapi._user(request)
    pvapi._need_staff(u, "use data discovery")
    return u


def roots() -> List[str]:
    env = os.environ.get("DPDP_DISCOVERY_ROOTS", "").strip()
    got = [p for p in env.split(os.pathsep) if p.strip()] if env else \
        [os.path.join(_paths.ROOT_DIR, "data", "shares"), "/mnt", "/media"]
    return [os.path.realpath(p) for p in got]


def _inside_roots(path: str) -> bool:
    real = os.path.realpath(path)
    return any(real == r or real.startswith(r.rstrip(os.sep) + os.sep) for r in roots())


def _event(db, sid: int, action: str, actor: str, **detail):
    db.add(PvEvent(entity="data_source", entity_id=sid, action=action, actor=actor,
                   detail_json=json.dumps(detail) if detail else None))


def _types(db) -> dict:
    custom = []
    for c in pvapi._setting(db, "discovery_types", []):
        try:
            custom.append(det.custom_type(c))
        except det.BadType:
            continue
    return det.catalogue(custom)


def _retention(db) -> int:
    return int((pvapi._setting(db, "discovery_settings", {}) or {}).get("retention_years") or 5)


# ── kinds, types, settings ───────────────────────────────────────────────────
@router.get("/kinds")
def api_kinds(request: Request):
    _staff(request)
    with pvapi._session() as db:
        types = _types(db)
        return {"kinds": [{"key": k, **v} for k, v in srcs.KINDS.items()],
                "types": [{"key": t["key"], "label": t["label"], "category": t.get("category", ""),
                           "high": bool(t.get("high")), "custom": bool(t.get("custom")),
                           "pattern": t.get("value") if t.get("custom") else "", "hints": t.get("hints") or [],
                           "context": t.get("context") or [],
                           "by": "values" if t.get("value") else "column name"} for t in types.values()],
                "defaults": srcs.Filter().__dict__, "retention_years": _retention(db), "roots": roots()}


class TypeIn(BaseModel):
    label: str
    pattern: str = ""
    hints: List[str] = []
    context: List[str] = []
    category: str = ""
    high: bool = False
    key: str = ""


class TypesIn(BaseModel):
    custom: List[TypeIn]


@router.put("/types")
def api_put_types(body: TypesIn, request: Request):
    u = _staff(request)
    out, keys = [], set()
    for t in body.custom:
        try:
            c = det.custom_type(t.model_dump())
        except det.BadType as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        if c["key"] in det.BUILTIN_KEYS or c["key"] in keys:
            raise HTTPException(status_code=400, detail=f"{c['label']}: a type with this name exists already.")
        keys.add(c["key"])
        out.append({"key": c["key"], "label": c["label"], "pattern": c["value"] or "", "hints": c["hints"],
                    "context": c["context"], "category": c["category"], "high": c["high"]})
    with pvapi._session() as db:
        pvapi._put_setting(db, "discovery_types", out, u["username"])
        _event(db, None, "discovery_types_saved", u["username"], n=len(out))
        db.commit()
    return {"ok": True, "custom": out}


class SettingsIn(BaseModel):
    retention_years: int = Field(5, ge=1, le=50)


@router.put("/settings")
def api_put_settings(body: SettingsIn, request: Request):
    u = _staff(request)
    with pvapi._session() as db:
        pvapi._put_setting(db, "discovery_settings", {"retention_years": body.retention_years}, u["username"])
        db.commit()
    return {"ok": True, "retention_years": body.retention_years}


# ── sources ──────────────────────────────────────────────────────────────────
class SourceIn(BaseModel):
    name: str = ""
    kind: str
    host: str = ""
    port: Optional[int] = None
    database: str = ""
    path: str = ""
    username: str = ""
    password: str = ""
    owner: str = ""
    filter: dict = {}
    id: Optional[int] = None          # /test and /containers: use the saved password of this source


def _clean(body: SourceIn) -> dict:
    kind = (body.kind or "").strip()
    if kind not in srcs.KINDS:
        raise HTTPException(status_code=400, detail="Pick the kind of source.")
    k = srcs.KINDS[kind]
    d = {"kind": kind, "name": body.name.strip()[:200], "host": body.host.strip()[:255],
         "port": body.port or k["port"], "database": body.database.strip()[:255], "path": body.path.strip()[:1000],
         "username": body.username.strip()[:255], "owner": body.owner.strip()[:200]}
    if "host" in k["fields"] and not d["host"]:
        raise HTTPException(status_code=400, detail="Give the server's name or address.")
    if d["port"] is not None and not (1 <= int(d["port"]) <= 65535):
        raise HTTPException(status_code=400, detail="The port must be between 1 and 65535.")
    if kind in srcs.LOGIN and not d["username"]:
        raise HTTPException(status_code=400, detail="Give the user ID to sign in with (a read-only account).")
    if kind in ("sftp", "folder") and not d["path"]:
        raise HTTPException(status_code=400, detail="Give the folder's path.")
    if kind == "folder" and not _inside_roots(d["path"]):
        raise HTTPException(status_code=400, detail="A folder on the appliance is read only under: " + ", ".join(roots())
                            + ". Mount the share there (or use 'Server folder (SSH / SFTP)' with a login).")
    if kind == "mssql" and not d["database"]:
        raise HTTPException(status_code=400, detail="Give the database to read (SQL Server reads one database at a time).")
    if not d["name"]:
        d["name"] = f"{k['label']} {d['host'] or d['path']}".strip()[:200]
    try:
        flt = srcs.Filter.of(body.filter)
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="The filter has a value that is not a number.")
    d["filter"] = flt.__dict__
    return d


def _secret_for(db, body: SourceIn, d: dict) -> str:
    if body.password:
        return body.password
    if body.id:
        s = db.query(PvDataSource).filter(PvDataSource.id == body.id, pvapi._not_deleted(PvDataSource.is_deleted)).first()
        if s and s.secret_enc:
            if (s.kind, s.host or "", s.port, s.username or "") != (d["kind"], d["host"], d["port"], d["username"]):
                raise HTTPException(status_code=400, detail="The address or user changed: enter the password again.")
            try:
                return sec.decrypt(s.secret_enc)
            except sec.SecretUnreadable as exc:
                raise HTTPException(status_code=400, detail=str(exc))
    if d["kind"] in srcs.LOGIN:
        raise HTTPException(status_code=400, detail="Enter the password.")
    return ""


def _source_dict(s: PvDataSource) -> dict:
    return {"kind": s.kind, "host": s.host or "", "port": s.port, "database": s.database or "", "path": s.path or "",
            "username": s.username or "", "name": s.name}


def _scan_view(sc: Optional[PvDataScan]) -> Optional[dict]:
    if not sc:
        return None
    st = sc.status
    if st == "running" and sc.started_at and _now() - sc.started_at > STALE and sc.id not in _running:
        st = "failed"
    return {"id": sc.id, "status": st, "progress": sc.progress or 0, "message": sc.message or "",
            "started_by": sc.started_by, "started_at": _iso(sc.started_at), "finished_at": _iso(sc.finished_at),
            "stats": json.loads(sc.stats_json or "{}")}


def _last(db, sid: int, done: bool = False) -> Optional[PvDataScan]:
    q = db.query(PvDataScan).filter(PvDataScan.source_id == sid)
    if done:
        q = q.filter(PvDataScan.status == "done")
    return q.order_by(PvDataScan.id.desc()).first()


def _view(db, s: PvDataSource) -> dict:
    last, done = _last(db, s.id), _last(db, s.id, True)
    found = db.query(PvDataFinding).filter(PvDataFinding.scan_id == done.id).all() if done else []
    return {"id": s.id, "name": s.name, "kind": s.kind, "kind_label": srcs.KINDS[s.kind]["label"],
            "host": s.host or "", "port": s.port, "database": s.database or "", "path": s.path or "",
            "username": s.username or "", "has_password": bool(s.secret_enc), "owner": s.owner or "",
            "filter": json.loads(s.filter_json or "{}"), "created_by": s.created_by, "created_at": _iso(s.created_at),
            "last_scan": _scan_view(last), "last_done": _scan_view(done),
            "found": {"places": len({(f.container) for f in found}), "findings": len(found),
                      "in_clear": sum(1 for f in found if f.high and f.protection == "Plain text"),
                      "types": sorted({f.label for f in found})}}


def _own(db, sid: int) -> PvDataSource:
    s = db.query(PvDataSource).filter(PvDataSource.id == sid, pvapi._not_deleted(PvDataSource.is_deleted)).first()
    if not s:
        raise HTTPException(status_code=404, detail="No such data source.")
    return s


@router.get("/sources")
def api_sources(request: Request):
    _staff(request)
    with pvapi._session() as db:
        rows = db.query(PvDataSource).filter(pvapi._not_deleted(PvDataSource.is_deleted)).order_by(PvDataSource.id).all()
        return {"sources": [_view(db, s) for s in rows]}


@router.post("/sources")
def api_add_source(body: SourceIn, request: Request):
    u = _staff(request)
    d = _clean(body)
    if d["kind"] in srcs.LOGIN and not body.password:
        raise HTTPException(status_code=400, detail="Enter the password.")
    with pvapi._session() as db:
        s = PvDataSource(name=d["name"], kind=d["kind"], host=d["host"], port=d["port"], database=d["database"],
                         path=d["path"], username=d["username"], owner=d["owner"],
                         secret_enc=sec.encrypt(body.password) if body.password else None,
                         filter_json=json.dumps(d["filter"]), created_by=u["username"], created_at=_now())
        db.add(s)
        db.flush()
        _event(db, s.id, "data_source_added", u["username"], name=s.name, kind=s.kind)
        db.commit()
        return _view(db, s)


@router.put("/sources/{sid}")
def api_edit_source(sid: int, body: SourceIn, request: Request):
    u = _staff(request)
    d = _clean(body)
    with pvapi._session() as db:
        s = _own(db, sid)
        moved = (s.kind, s.host or "", s.port, s.username or "") != (d["kind"], d["host"], d["port"], d["username"])
        if moved and s.secret_enc and not body.password:
            raise HTTPException(status_code=400, detail="The address or user changed: enter the password again.")
        for k in ("name", "kind", "host", "port", "database", "path", "username", "owner"):
            setattr(s, k, d[k])
        if body.password:
            s.secret_enc = sec.encrypt(body.password)
        s.filter_json = json.dumps(d["filter"])
        s.updated_at = _now()
        _event(db, s.id, "data_source_changed", u["username"], name=s.name)
        db.commit()
        return _view(db, s)


@router.delete("/sources/{sid}")
def api_delete_source(sid: int, request: Request):
    u = _staff(request)
    with pvapi._session() as db:
        s = _own(db, sid)
        if sid in _running:
            raise HTTPException(status_code=409, detail="A scan of this source is running: wait for it to finish.")
        s.is_deleted, s.secret_enc, s.updated_at = True, None, _now()
        _event(db, s.id, "data_source_removed", u["username"], name=s.name)
        db.commit()
    return {"ok": True}


@router.post("/test")
def api_test(body: SourceIn, request: Request):
    _staff(request)
    d = _clean(body)
    with pvapi._session() as db:
        secret = _secret_for(db, body, d)
    try:
        msg = srcs.test(d, secret)
    except CollectorError as exc:
        return failure(exc)
    except Exception as exc:                                  # an unexpected driver error, shown as it is
        return failure(CollectorError(f"{type(exc).__name__}: {str(exc)[:300]}"))
    return {"ok": True, "message": msg, "steps": passed() if d["kind"] in srcs.LOGIN else []}


@router.post("/containers")
def api_containers(body: SourceIn, request: Request):
    _staff(request)
    d = _clean(body)
    with pvapi._session() as db:
        secret = _secret_for(db, body, d)
    try:
        items = srcs.containers(d, secret)
    except CollectorError as exc:
        raise HTTPException(status_code=400, detail=str(exc) + (f" {exc.fix}" if exc.fix else ""))
    return {"items": items[:5000], "total": len(items)}


# ── scans ────────────────────────────────────────────────────────────────────
def _run_scan(scan_id: int, sid: int, src: dict, secret: str, flt: srcs.Filter, types: dict):
    def say(pct, msg):
        with force_master():
            db = pvapi.SessionLocal()
            try:
                sc = db.get(PvDataScan, scan_id)
                sc.progress, sc.message = max(1, min(99, pct)), msg[:500]
                db.commit()
            finally:
                db.close()

    status, message, res = "done", "", None
    try:
        res = srcs.scan(src, secret, flt, types, say)
        message = f"{len(res.findings)} places with personal data found."
    except CollectorError as exc:
        status, message = "failed", str(exc) + (f" {exc.fix}" if exc.fix else "")
    except Exception as exc:
        status, message = "failed", f"{type(exc).__name__}: {str(exc)[:300]}"
    finally:
        with force_master():
            db = pvapi.SessionLocal()
            try:
                sc = db.get(PvDataScan, scan_id)
                sc.status, sc.message, sc.finished_at = status, message[:500], _now()
                sc.progress = 100 if status == "done" else sc.progress
                if res is not None:
                    sc.facts_json = json.dumps(res.facts)
                    sc.notes_json = json.dumps(res.notes[:500])
                    sc.stats_json = json.dumps(dict(res.stats, findings=len(res.findings)))
                    for f in res.findings:
                        db.add(PvDataFinding(
                            scan_id=scan_id, source_id=sid, container=str(f["container"])[:500],
                            field=str(f.get("field") or "")[:300], kind=f.get("kind"), data_type=f["type"],
                            label=f["label"], category=f.get("category"), high=bool(f.get("high")), method=f["method"],
                            matched=f.get("matched"), sampled=f.get("sampled"), rows=f.get("rows"),
                            estimated=f.get("estimated"), confidence=f.get("confidence"),
                            protection=f.get("protection"), sample=str(f.get("sample") or "")[:60],
                            extra_json=json.dumps({k: f.get(k) for k in ("access", "oldest", "oldest_from", "minors",
                                                                         "public", "encrypted_at_rest", "note")
                                                   if f.get(k) not in (None, "", 0, False)})))
                db.commit()
            finally:
                db.close()
                with _run_lock:
                    _running.pop(sid, None)


@router.post("/sources/{sid}/scan")
def api_scan(sid: int, request: Request):
    u = _staff(request)
    with pvapi._session() as db:
        s = _own(db, sid)
        with _run_lock:
            if sid in _running:
                raise HTTPException(status_code=409, detail="A scan of this source is running already.")
            src = _source_dict(s)
            try:
                secret = sec.decrypt(s.secret_enc) if s.secret_enc else ""
            except sec.SecretUnreadable as exc:
                raise HTTPException(status_code=400, detail=str(exc))
            if s.kind == "folder" and not _inside_roots(s.path or ""):
                raise HTTPException(status_code=400, detail="This folder is outside the folders discovery may read.")
            flt = srcs.Filter.of(json.loads(s.filter_json or "{}"))
            sc = PvDataScan(source_id=sid, status="running", progress=1, message="Starting",
                            filter_json=json.dumps(flt.__dict__), started_by=u["username"], started_at=_now())
            db.add(sc)
            db.flush()
            _event(db, sid, "data_scan_started", u["username"], name=s.name)
            db.commit()
            _running[sid] = sc.id
            types = _types(db)
        threading.Thread(target=_run_scan, args=(sc.id, sid, src, secret, flt, types), daemon=True,
                         name=f"dpdp-scan-{sid}").start()
        return {"scan": _scan_view(sc)}


@router.get("/scans/{scan_id}")
def api_scan_status(scan_id: int, request: Request):
    _staff(request)
    with pvapi._session() as db:
        sc = db.get(PvDataScan, scan_id)
        if not sc:
            raise HTTPException(status_code=404, detail="No such scan.")
        return {"scan": _scan_view(sc)}


def _finding_view(f: PvDataFinding, source_name: str = "") -> dict:
    extra = json.loads(f.extra_json or "{}")
    return {"id": f.id, "source_id": f.source_id, "source_name": source_name, "container": f.container,
            "field": f.field, "kind": f.kind, "type": f.data_type, "label": f.label, "category": f.category,
            "high": bool(f.high), "method": f.method, "matched": f.matched, "sampled": f.sampled, "rows": f.rows,
            "estimated": f.estimated, "confidence": f.confidence, "protection": f.protection, "sample": f.sample,
            **extra}


@router.get("/sources/{sid}/findings")
def api_findings(sid: int, request: Request):
    _staff(request)
    with pvapi._session() as db:
        s = _own(db, sid)
        done = _last(db, sid, True)
        if not done:
            return {"source": _view(db, s), "findings": [], "facts": [], "notes": [], "scan": None}
        rows = db.query(PvDataFinding).filter(PvDataFinding.scan_id == done.id).order_by(PvDataFinding.id).all()
        return {"source": _view(db, s), "scan": _scan_view(done), "findings": [_finding_view(f, s.name) for f in rows],
                "facts": json.loads(done.facts_json or "[]"), "notes": json.loads(done.notes_json or "[]")}


def _all_latest(db):
    findings, facts, per = [], [], []
    for s in db.query(PvDataSource).filter(pvapi._not_deleted(PvDataSource.is_deleted)).order_by(PvDataSource.id).all():
        done = _last(db, s.id, True)
        if not done:
            continue
        fs = [_finding_view(f, s.name) for f in
              db.query(PvDataFinding).filter(PvDataFinding.scan_id == done.id).order_by(PvDataFinding.id).all()]
        findings += fs
        facts += [dict(x, source_name=s.name) for x in json.loads(done.facts_json or "[]")]
        per.append({"id": s.id, "name": s.name, "kind_label": srcs.KINDS[s.kind]["label"],
                    "scanned": _iso(done.finished_at), "findings": len(fs)})
    return findings, facts, per


@router.get("/overview")
def api_overview(request: Request):
    _staff(request)
    with pvapi._session() as db:
        findings, facts, per = _all_latest(db)
        by_type = {}
        for f in findings:
            b = by_type.setdefault(f["label"], {"label": f["label"], "places": 0, "records": 0, "in_clear": 0,
                                                "high": f["high"]})
            b["places"] += 1
            b["records"] += f.get("estimated") or f.get("matched") or 0
            b["in_clear"] += 1 if f["protection"] == "Plain text" else 0
        return {"sources": per, "by_type": sorted(by_type.values(), key=lambda x: (-x["high"], -x["records"])),
                "controls": ctl.evaluate(findings, facts, _retention(db)), "retention_years": _retention(db),
                "findings": len(findings)}


EXPORT_COLUMNS = [("source_name", "Source"), ("container", "Table / file"), ("field", "Column / place"),
                  ("kind", "Data kind"), ("label", "Personal data"), ("category", "Category"),
                  ("method", "Found by"), ("confidence", "Confidence"), ("matched", "Matched"),
                  ("sampled", "Sampled"), ("rows", "Rows"), ("estimated", "Estimated records"),
                  ("protection", "Protection"), ("sample", "Sample (masked)"), ("access", "Who can read"),
                  ("oldest", "Oldest record"), ("minors", "Under 18 (sample)")]


@router.get("/export")
def api_export(request: Request, format: str = "csv"):
    _staff(request)
    if format != "csv":
        raise HTTPException(status_code=400, detail="format must be csv.")
    with pvapi._session() as db:
        findings, _, _ = _all_latest(db)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([h for _, h in EXPORT_COLUMNS])
    for f in findings:
        row = []
        for k, _ in EXPORT_COLUMNS:
            v = f.get(k)
            v = "" if v is None else str(v)
            row.append("'" + v if v[:1] in ("=", "+", "-", "@") else v)
        w.writerow(row)
    name = f"personal_data_inventory_{_now():%Y%m%d}.csv"
    return Response(content="\ufeff" + buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})
