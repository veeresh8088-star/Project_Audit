"""Discovery runs, their progress, and the lock between discovery and the audit.

The brief's two rules, enforced here and in api/audit.py under ONE lock
(jobs/running._bg_lock, the lock /audit/start already takes to reserve a run):
  - while assets are being discovered, assets may still be added, but an audit
    may not start (api/audit.py asks discovery_active_locked());
  - while an audit runs, no discovery starts and no asset is added (start()
    and the API ask the same running set the audit is registered in).
Because both sides check under the same lock, the two can never overlap.

A discovery writes its evidence files and only THEN leaves the running set, so
an audit that starts the moment discovery ends already sees them.
"""
import json
import os
import re
import threading
import time
import traceback
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

from src.backend.jobs.running import _bg_lock, _bg_running
from src.backend.inventory import dpdp
from src.backend.inventory import records as rec
from src.backend.inventory import secrets
from src.backend.inventory.collectors import CollectorError, for_source
from src.backend.inventory.profiles import profile_for
from src.backend.vapt.pqc_readiness import readiness

# session_id -> {asset_id: {"pct", "step", "discovery_id", "started_at"}}
_active: Dict[str, Dict[int, dict]] = {}
MAX_PARALLEL = max(1, int(os.environ.get("INVENTORY_MAX_PARALLEL", "3")))
_slots = threading.BoundedSemaphore(MAX_PARALLEL)
KEEP_RUNS = 5                                               # discoveries kept per asset per session


class AuditRunning(Exception):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


# ── The lock ──────────────────────────────────────────────────────────────────

def audit_running_locked(session_id: str) -> bool:
    return session_id in _bg_running or f"bg_{session_id}" in _bg_running


def audit_running(session_id: str) -> bool:
    with _bg_lock:
        return audit_running_locked(session_id)


def discovery_active_locked(session_id: str) -> bool:
    """For a caller already holding _bg_lock (api/audit.py's /start)."""
    return bool(_active.get(session_id))


def discovery_active(session_id: str) -> bool:
    with _bg_lock:
        return discovery_active_locked(session_id)


def progress_of(session_id: str) -> Dict[int, dict]:
    with _bg_lock:
        return {k: dict(v) for k, v in _active.get(session_id, {}).items()}


def _set_progress(session_id: str, asset_id: int, pct: int, step: str) -> None:
    with _bg_lock:
        entry = _active.get(session_id, {}).get(asset_id)
        if entry is not None:
            entry["pct"] = max(entry.get("pct", 0), min(99, int(pct)))
            entry["step"] = step[:200]


# ── Assets as plain dicts for the collectors ──────────────────────────────────

def asset_dict(a, src=None) -> dict:
    try:
        details = json.loads(getattr(a, "details_json", None) or "{}") or {}
    except ValueError:
        details = {}
    return {"id": a.id, "name": a.name, "url": a.url, "branch": a.branch, "host": a.host, "port": a.port,
            "database": a.database_name, "username": a.username, "path": getattr(a, "path", None),
            "type": src.code if src is not None else "", "source_label": src.label if src is not None else "",
            "type_label": getattr(a, "type_label", None) or "", "details": details}


# ── Starting ──────────────────────────────────────────────────────────────────

def start(session_id: str, report_id: int, asset_ids: List[int], framework: str, actor: str) -> dict:
    """Starts a discovery of each asset not already being discovered in this session."""
    from src.database.db import SessionLocal, force_master, InventoryDiscovery
    profile = profile_for(framework)
    if not profile:
        raise ValueError("Real-time inventory works for PQC and DPDP; this session's framework has no "
                         "discovery profile.")
    started, skipped = [], []
    with _bg_lock:
        if audit_running_locked(session_id):
            raise AuditRunning()
        running = _active.setdefault(session_id, {})
        for aid in asset_ids:
            if aid in running:
                skipped.append(aid)
                continue
            running[aid] = {"pct": 0, "step": "Queued", "discovery_id": None, "started_at": _now().isoformat()}
            started.append(aid)
    db = SessionLocal()
    try:
        with force_master():
            for aid in list(started):
                try:
                    d = InventoryDiscovery(asset_id=aid, session_id=session_id, framework=profile, status="running",
                                           progress=0, step="Queued", started_by=actor, started_at=_now())
                    db.add(d)
                    db.commit()
                    with _bg_lock:
                        _active[session_id][aid]["discovery_id"] = d.id
                    threading.Thread(target=_run_one, args=(session_id, report_id, aid, d.id, profile),
                                     name=f"inventory-{aid}", daemon=True).start()
                except Exception:
                    db.rollback()
                    traceback.print_exc()
                    started.remove(aid)
                    with _bg_lock:
                        _active.get(session_id, {}).pop(aid, None)
    finally:
        db.close()
        with _bg_lock:
            if session_id in _active and not _active[session_id]:
                del _active[session_id]
    return {"started": started, "skipped": skipped}


# ── One discovery ─────────────────────────────────────────────────────────────

def _write_evidence(db, report_id: int, filename: str, text: str) -> int:
    from src.database.db import EvidenceFile
    ev_dir = os.path.normpath(os.path.join(os.getcwd(), "data", "evidence", str(report_id)))
    os.makedirs(ev_dir, exist_ok=True)
    safe = re.sub(r"[^\w\-\.]", "_", filename).lstrip(".")[:200] or "realtime_evidence.txt"
    dest = os.path.join(ev_dir, "auditor_" + safe)
    if not os.path.abspath(dest).startswith(os.path.abspath(ev_dir)):
        raise CollectorError("Refused an evidence file name outside the session folder.")
    data = text.encode("utf-8")
    with open(dest, "wb") as f:
        f.write(data)
    row = db.query(EvidenceFile).filter(EvidenceFile.report_id == report_id, EvidenceFile.filename == safe).first()
    if row is None:
        row = EvidenceFile(report_id=report_id, filename=safe, file_path=os.path.abspath(dest),
                           is_auditor_uploaded=True, status="Completed", uploaded_at=_now())
        db.add(row)
    else:
        row.is_deleted = False
        row.file_path = os.path.abspath(dest)
        row.status = "Completed"
        row.uploaded_at = _now()
    db.commit()
    try:                                                    # text chunks, as an upload gets
        from src.backend.api.audit import _bg_extract_and_chunk
        _bg_extract_and_chunk(safe, data, report_id)
    except Exception as exc:
        print(f"[INVENTORY] chunking {safe} failed (the audit reads the file itself): {exc}", flush=True)
    return row.id


def _retire_old_evidence(db, session_id: str, asset_id: int, keep: List[int], profile: str = "PQC") -> None:
    """Evidence an earlier discovery of this asset wrote that this one did not: no longer on the asset."""
    from src.database.db import EvidenceFile, InventoryDiscovery
    old_ids = set()
    for d in db.query(InventoryDiscovery).filter(InventoryDiscovery.session_id == session_id,
                                                 InventoryDiscovery.asset_id == asset_id, _of(profile),
                                                 InventoryDiscovery.status == "done").all():
        old_ids.update(json.loads(d.evidence_ids or "[]"))
    stale = old_ids - set(keep)
    if stale:
        db.query(EvidenceFile).filter(EvidenceFile.id.in_(list(stale))).update(
            {"is_deleted": True}, synchronize_session=False)
        db.commit()


def _load(session_id: str, asset_id: int):
    """(asset dict, source code, source label, secret) -- read, then the transaction is closed."""
    from src.database.db import SessionLocal, force_master, InventoryAsset, InventorySource
    db = SessionLocal()
    try:
        with force_master():
            a = db.query(InventoryAsset).filter(InventoryAsset.id == asset_id).first()
            if a is None or a.is_deleted:
                raise CollectorError("The asset was removed.")
            src = db.query(InventorySource).filter(InventorySource.id == a.source_id).first()
            return (asset_dict(a, src), src.code if src else "", src.label if src else "This source",
                    a.secret_enc or "")
    finally:
        db.close()


def _run_one(session_id: str, report_id: int, asset_id: int, discovery_id: int, profile: str) -> None:
    from src.database.db import SessionLocal, force_master, InventoryDiscovery
    from src.backend.jobs.runner import log_system_event
    _set_progress(session_id, asset_id, 0, "Waiting for a free discovery slot")
    _slots.acquire()
    status, error, records, summary_extra, evidence_ids = "failed", "", [], {}, []
    name = f"asset {asset_id}"
    try:
        asset, src_code, src_label, secret_enc = _load(session_id, asset_id)
        name = asset["name"]
        collector = None if profile == dpdp.PROFILE else for_source(src_code)
        if collector is None and profile != dpdp.PROFILE:
            raise CollectorError(f"{src_label} cannot be discovered yet.")
        # No database transaction is open while the asset is read: a large
        # repository takes minutes, and an open transaction would hold its
        # snapshot (and a pooled connection) all that time.
        secret = secrets.decrypt(secret_enc) if secret_enc else ""
        say = lambda pct, step: _set_progress(session_id, asset_id, pct, step)          # noqa: E731
        if profile == dpdp.PROFILE:
            got = dpdp.collect(asset, secret, say)
            docs = [(got["filename"], got["text"], got["records"])]
            summary_extra = got["summary"]
        else:
            result = collector.collect(asset, secret, profile, say)
            _set_progress(session_id, asset_id, 95, "Classifying the records")
            docs = [(doc.filename, rec.doc_text(doc), rec.records_for(doc)) for doc in result.docs]
        db = SessionLocal()
        try:
            with force_master():
                for filename, text, doc_records in docs:
                    evidence_ids.append(_write_evidence(db, report_id, filename, text))
                    records.extend(doc_records)
                _retire_old_evidence(db, session_id, asset_id, evidence_ids, profile)
        finally:
            db.close()
        records = records[:rec.MAX_RECORDS]
        if profile != dpdp.PROFILE:
            summary_extra = {"notes": result.notes, "meta": result.meta, "readiness": readiness(records)}
        summary_extra["files"] = len(evidence_ids)
        status = "done"
    except (CollectorError, secrets.SecretUnreadable) as exc:
        error = str(exc) + (f" Fix: {exc.fix}" if getattr(exc, "fix", None) else "")
    except Exception as exc:
        traceback.print_exc()
        error = f"Discovery failed unexpectedly ({type(exc).__name__}: {str(exc)[:200]})."
    finally:
        db = SessionLocal()
        try:
            with force_master():
                d = db.query(InventoryDiscovery).filter(InventoryDiscovery.id == discovery_id).first()
                if d is not None:
                    d.status = status
                    d.progress = 100 if status == "done" else (d.progress or 0)
                    d.step = "Done" if status == "done" else "Failed"
                    d.error = error or None
                    d.records_json = json.dumps(records)
                    d.summary_json = json.dumps({**rec.summary(records), **summary_extra})
                    d.evidence_ids = json.dumps(evidence_ids)
                    d.finished_at = _now()
                    db.commit()
                    # A daily schedule must not grow this table for ever: the page
                    # reads only the newest, and older runs' files were retired.
                    keep = [r[0] for r in db.query(InventoryDiscovery.id).filter(
                        InventoryDiscovery.session_id == session_id, InventoryDiscovery.asset_id == asset_id,
                        _of(profile)).order_by(InventoryDiscovery.id.desc()).limit(KEEP_RUNS).all()]
                    db.query(InventoryDiscovery).filter(
                        InventoryDiscovery.session_id == session_id, InventoryDiscovery.asset_id == asset_id,
                        _of(profile), InventoryDiscovery.id.notin_(keep)).delete(synchronize_session=False)
                    db.commit()
        except Exception:
            db.rollback()
            traceback.print_exc()
        finally:
            db.close()
            _slots.release()
            with _bg_lock:                                  # leave the running set LAST
                _active.get(session_id, {}).pop(asset_id, None)
                if session_id in _active and not _active[session_id]:
                    del _active[session_id]
    try:
        if status == "done":
            s = {**rec.summary(records), **summary_extra}
            said = (f"{s['records']} places with personal data ({s['vulnerable']} sensitive in clear text)"
                    if profile == dpdp.PROFILE else
                    f"{s['records']} records ({s['vulnerable']} vulnerable, {s['weak']} weak)")
            log_system_event("INVENTORY_DISCOVERY", "INFO",
                             f"Discovered '{name}': {said}, {len(evidence_ids)} evidence file(s)", session_id=session_id)
        else:
            log_system_event("INVENTORY_DISCOVERY_FAILED", "WARNING", f"Discovery of '{name}' failed: {error}",
                             session_id=session_id)
    except Exception:
        pass


# ── What the page shows ───────────────────────────────────────────────────────

def _of(profile: str):
    """Discoveries of one profile: what was read for DPDP is not what a PQC session shows, nor the reverse."""
    from sqlalchemy import or_
    from src.database.db import InventoryDiscovery as D
    if profile == dpdp.PROFILE:
        return D.framework == dpdp.PROFILE
    return or_(D.framework.is_(None), D.framework != dpdp.PROFILE)


def latest_discoveries(db, session_id: Optional[str], asset_ids: List[int], profile: str = "PQC") -> Dict[int, object]:
    """The newest discovery of each asset (in this session, or in any session when None)."""
    from src.database.db import InventoryDiscovery
    q = db.query(InventoryDiscovery).filter(InventoryDiscovery.asset_id.in_(asset_ids or [-1]), _of(profile))
    if session_id:
        q = q.filter(InventoryDiscovery.session_id == session_id)
    out: Dict[int, object] = {}
    for d in q.order_by(InventoryDiscovery.id.desc()).all():
        out.setdefault(d.asset_id, d)
    return out


def active_evidence_ids(db, discoveries) -> set:
    """Which evidence files these discoveries wrote are still attached to their session."""
    from src.database.db import EvidenceFile
    ids = set()
    for d in discoveries:
        ids.update(json.loads(d.evidence_ids or "[]"))
    if not ids:
        return set()
    rows = db.query(EvidenceFile.id).filter(
        EvidenceFile.id.in_(list(ids)),
        (EvidenceFile.is_deleted == False) | (EvidenceFile.is_deleted.is_(None))).all()  # noqa: E712
    return {r[0] for r in rows}


def discovery_view(d, live: Optional[dict], attached: Optional[set] = None) -> dict:
    """One asset's discovery state for the page: live progress when running.

    attached: the evidence ids still in the session. An asset whose files were all
    deleted ("Delete All") is not discovered any more: the audit will not read it,
    so the screen must not say it is in.
    """
    if live is not None:
        return {"status": "running", "progress": live.get("pct", 0), "step": live.get("step", ""),
                "started_at": live.get("started_at")}
    if d is None:
        return {"status": "new"}
    summary = json.loads(d.summary_json or "{}")
    status = d.status
    if status == "running":                                 # not running in this process any more
        status, error = "failed", "Interrupted: the appliance restarted during discovery. Discover it again."
    else:
        error = d.error
    if status == "done" and attached is not None:
        written = json.loads(d.evidence_ids or "[]")
        if written and not any(i in attached for i in written):
            return {"status": "removed", "finished_at": d.finished_at.isoformat() + "Z" if d.finished_at else None}
    ready = summary.get("readiness")
    if status == "done" and not ready and summary.get("profile") != dpdp.PROFILE:                      # discovered before readiness was kept
        ready = readiness(json.loads(d.records_json or "[]"))
    return {"status": status, "progress": d.progress or 0, "error": error, "readiness": ready,
            "finished_at": d.finished_at.isoformat() + "Z" if d.finished_at else None,
            "records": summary.get("records", 0), "vulnerable": summary.get("vulnerable", 0),
            "weak": summary.get("weak", 0), "safe": summary.get("safe", 0), "info": summary.get("info", 0),
            "controls": summary.get("controls", []),
            "notes": summary.get("notes", []), "meta": summary.get("meta", {}), "discovery_id": d.id}


# ── Schedules ─────────────────────────────────────────────────────────────────

def next_run(frequency: str, weekday: int, time_hhmm: str, tz_offset: int, after: datetime) -> datetime:
    """The next run after `after` (UTC), in UTC, for a time of day in a zone tz_offset minutes east of UTC."""
    m = re.fullmatch(r"(\d{1,2}):(\d{2})", time_hhmm or "")
    hh, mm = (int(m.group(1)), int(m.group(2))) if m else (2, 0)
    off = timedelta(minutes=int(tz_offset or 0))
    local = after + off
    cand = local.replace(hour=hh, minute=mm, second=0, microsecond=0)
    freq = (frequency or "daily").lower()
    if freq == "weekly":
        cand += timedelta(days=(int(weekday or 0) - cand.weekday()) % 7)
        if cand <= local:
            cand += timedelta(days=7)
    elif freq == "monthly":
        cand = cand.replace(day=1)
        if cand <= local:
            y, mo = (cand.year + 1, 1) if cand.month == 12 else (cand.year, cand.month + 1)
            cand = cand.replace(year=y, month=mo)
    else:
        if cand <= local:
            cand += timedelta(days=1)
    return cand - off


def session_asset_ids(db, session_id: str, profile: str = "PQC") -> List[int]:
    """The session's assets a reader can discover: one kept only as inventory has none to run."""
    from src.database.db import InventoryAsset, InventorySource
    rows = db.query(InventoryAsset).filter(
        (InventoryAsset.is_deleted == False) | (InventoryAsset.is_deleted.is_(None)),  # noqa: E712
        ((InventoryAsset.scope == "org") | (InventoryAsset.session_id == session_id))).all()
    codes = {s.id: s.code for s in db.query(InventorySource).all()}
    if profile == dpdp.PROFILE:
        return [r.id for r in rows if dpdp.supports(codes.get(r.source_id, "")) and r.secret_enc]
    return [r.id for r in rows if for_source(codes.get(r.source_id, "")) is not None]


def scheduler_tick() -> List[str]:
    """Starts every schedule that is due. One waiting on a running audit is tried again next tick."""
    from src.database.db import SessionLocal, force_master, InventorySchedule, AuditReport
    started_for = []
    db = SessionLocal()
    try:
        with force_master():
            now = _now()
            due = db.query(InventorySchedule).filter(InventorySchedule.mode == "schedule",
                                                     InventorySchedule.next_run_at.isnot(None),
                                                     InventorySchedule.next_run_at <= now).all()
            for sch in due:
                if audit_running(sch.session_id) or discovery_active(sch.session_id):
                    continue                                # waits until the scan completes
                report = db.query(AuditReport).filter(AuditReport.session_id == sch.session_id).first()
                old = sch.next_run_at
                new = next_run(sch.frequency, sch.weekday, sch.time_hhmm, sch.tz_offset, now)
                claimed = db.query(InventorySchedule).filter(InventorySchedule.id == sch.id,
                                                             InventorySchedule.next_run_at == old).update(
                    {"next_run_at": new, "last_run_at": now}, synchronize_session=False)
                db.commit()
                # An archived session stays archived: its schedule does not read its
                # assets again (the schedule itself is kept, for a restored session).
                if not claimed or report is None or report.status == "Archived" \
                        or not profile_for(report.framework):
                    continue
                ids = session_asset_ids(db, sch.session_id, profile_for(report.framework))
                if ids:
                    try:
                        start(sch.session_id, report.id, ids, report.framework, "schedule")
                        started_for.append(sch.session_id)
                    except AuditRunning:
                        pass
    except Exception:
        traceback.print_exc()
    finally:
        db.close()
    return started_for


_scheduler_started = False


def start_scheduler(interval: int = 30) -> None:
    global _scheduler_started
    if _scheduler_started or os.environ.get("INVENTORY_SCHEDULER", "1") == "0":
        return
    _scheduler_started = True

    def loop():
        while True:
            time.sleep(interval)
            scheduler_tick()

    threading.Thread(target=loop, name="inventory-scheduler", daemon=True).start()
