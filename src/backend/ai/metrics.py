"""
redis_metrics.py
─────────────────────────────────────────────────────────────────────────────
Redis Live Metrics Helper for AISecurityAuditOps Admin Dashboard.

Stores per-session and global telemetry in Redis so the
"Live Server Metrics (Redis Stream)" KPI panel is truly real-time.

Key schema
──────────
  session:{sid}:tokens        INCRBY    total tokens for this session
  session:{sid}:prompt_tokens INCRBY
  session:{sid}:comp_tokens   INCRBY
  session:{sid}:latency_sec   INCRBYFLOAT  cumulative latency seconds
  session:{sid}:files         SET       file count (integer)
  session:{sid}:file_mb       SET       total file size MB (float string)
  session:{sid}:controls      INCRBY    controls evaluated count
  session:{sid}:errors        INCRBY    error/warning count
  session:{sid}:auditor       SET       auditor username
  session:{sid}:status        SET       "running" | "done" | "error"
  session:{sid}:started_at    SET       ISO timestamp
  session:{sid}:updated_at    SET       ISO timestamp (updated on each write)

  global:tokens               INCRBY    grand total tokens across all sessions
  global:latency_sec          INCRBYFLOAT
  global:files                INCRBY
  global:errors               INCRBY
  global:active_sessions      SADD/SREM   native Redis Set of active session ids
  global:completed_sessions   LPUSH/LTRIM native Redis List, newest-first, capped at 50

TTL: each session key expires after 24 hours automatically.
Falls back silently to no-op if Redis is not reachable.
"""

import os
import logging
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

SESSION_TTL = 86400   # 24 hours

_redis_client = None
_redis_available = False


def _get_redis():
    """Lazy-init Redis client with dual-port fallback (6380 / 6379) and auto-reconnect."""
    global _redis_client, _redis_available
    if _redis_client is not None and _redis_available:
        try:
            _redis_client.ping()
            return _redis_client
        except Exception:
            _redis_available = False
            _redis_client = None

    try:
        import redis
        urls_to_try = [
            os.environ.get("REDIS_URL", "redis://127.0.0.1:6380/0"),
            "redis://127.0.0.1:6379/0",
            "redis://127.0.0.1:6380/0"
        ]
        seen = set()
        urls = [u for u in urls_to_try if not (u in seen or seen.add(u))]

        for url in urls:
            try:
                client = redis.from_url(url, decode_responses=True, protocol=2, socket_timeout=1, socket_connect_timeout=1)
                client.ping()
                _redis_client = client
                _redis_available = True
                logger.info(f"[Redis] Connected to {url}")
                return _redis_client
            except Exception:
                continue
    except Exception as e:
        logger.warning(f"[Redis] Import or connection check failed: {e}")

    _redis_available = False
    _redis_client = None
    return None



def _ts():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def session_start(session_id: str, auditor: str = "SYSTEM", files_count: int = 0, file_mb: float = 0.0):
    """
    Called when an audit session starts.
    Registers the session as 'running' in Redis and adds it to global:active_sessions.
    """
    r = _get_redis()
    if not r:
        return
    try:
        pipe = r.pipeline()
        prefix = f"session:{session_id}"
        pipe.set(f"{prefix}:auditor",    auditor)
        pipe.set(f"{prefix}:status",     "running")
        pipe.set(f"{prefix}:started_at", _ts())
        pipe.set(f"{prefix}:updated_at", _ts())
        pipe.set(f"{prefix}:files",      str(files_count))
        pipe.set(f"{prefix}:file_mb",    str(round(file_mb, 3)))
        pipe.set(f"{prefix}:tokens",     "0")
        pipe.set(f"{prefix}:prompt_tokens", "0")
        pipe.set(f"{prefix}:comp_tokens",   "0")
        pipe.set(f"{prefix}:latency_sec",   "0")
        pipe.set(f"{prefix}:controls",      "0")
        pipe.set(f"{prefix}:errors",        "0")
        for key in [
            f"{prefix}:auditor", f"{prefix}:status", f"{prefix}:started_at",
            f"{prefix}:updated_at", f"{prefix}:files", f"{prefix}:file_mb",
            f"{prefix}:tokens", f"{prefix}:prompt_tokens", f"{prefix}:comp_tokens",
            f"{prefix}:latency_sec", f"{prefix}:controls", f"{prefix}:errors",
        ]:
            pipe.expire(key, SESSION_TTL)

        # Native Redis SET (SADD) — atomic, no read-modify-write race between
        # concurrent sessions starting/finishing at the same time.
        pipe.sadd("global:active_sessions", session_id)
        pipe.expire("global:active_sessions", SESSION_TTL)
        pipe.incrby("global:files", files_count)
        pipe.expire("global:files", SESSION_TTL)
        pipe.execute()
    except Exception as e:
        logger.warning(f"[Redis] session_start failed: {e}")


def push_control_metrics(session_id: str, prompt_tokens: int, comp_tokens: int, latency_sec: float):
    """
    Called after EACH control is evaluated in bg_worker.py.
    Atomically increments per-session AND global Redis counters.
    """
    r = _get_redis()
    if not r:
        return
    try:
        total_tokens = prompt_tokens + comp_tokens
        pipe = r.pipeline()
        prefix = f"session:{session_id}"
        pipe.incrby(f"{prefix}:tokens",        total_tokens)
        pipe.incrby(f"{prefix}:prompt_tokens", prompt_tokens)
        pipe.incrby(f"{prefix}:comp_tokens",   comp_tokens)
        pipe.incrbyfloat(f"{prefix}:latency_sec", latency_sec)
        pipe.incrby(f"{prefix}:controls", 1)
        pipe.set(f"{prefix}:updated_at", _ts())
        for key in [
            f"{prefix}:tokens", f"{prefix}:prompt_tokens", f"{prefix}:comp_tokens",
            f"{prefix}:latency_sec", f"{prefix}:controls", f"{prefix}:updated_at",
        ]:
            pipe.expire(key, SESSION_TTL)
        pipe.incrby("global:tokens", total_tokens)
        pipe.incrbyfloat("global:latency_sec", latency_sec)
        pipe.expire("global:tokens", SESSION_TTL)
        pipe.expire("global:latency_sec", SESSION_TTL)
        pipe.execute()
    except Exception as e:
        logger.warning(f"[Redis] push_control_metrics failed: {e}")


def push_session_usage(session_id: str, prompt_tokens: int, comp_tokens: int, latency_sec: float):
    """Model tokens and time a run spent outside any control: an ISO audit's
    first step (the documents' scope), or a whole VAPT/PQC scan with its AI
    recommendations. Counted in the session's and the global totals, never as a
    control -- "Avg / Control" stays the controls' own time."""
    r = _get_redis()
    if not r:
        return
    try:
        total_tokens = int(prompt_tokens or 0) + int(comp_tokens or 0)
        latency_sec = float(latency_sec or 0.0)
        pipe = r.pipeline()
        prefix = f"session:{session_id}"
        pipe.incrby(f"{prefix}:tokens",        total_tokens)
        pipe.incrby(f"{prefix}:prompt_tokens", int(prompt_tokens or 0))
        pipe.incrby(f"{prefix}:comp_tokens",   int(comp_tokens or 0))
        pipe.incrbyfloat(f"{prefix}:latency_sec", latency_sec)
        pipe.incrbyfloat(f"{prefix}:other_latency_sec", latency_sec)
        pipe.set(f"{prefix}:updated_at", _ts())
        for key in [
            f"{prefix}:tokens", f"{prefix}:prompt_tokens", f"{prefix}:comp_tokens",
            f"{prefix}:latency_sec", f"{prefix}:other_latency_sec", f"{prefix}:updated_at",
        ]:
            pipe.expire(key, SESSION_TTL)
        pipe.incrby("global:tokens", total_tokens)
        pipe.incrbyfloat("global:latency_sec", latency_sec)
        pipe.expire("global:tokens", SESSION_TTL)
        pipe.expire("global:latency_sec", SESSION_TTL)
        pipe.execute()
    except Exception as e:
        logger.warning(f"[Redis] push_session_usage failed: {e}")


def push_error(session_id: str):
    """Increment error counter for this session and globally."""
    r = _get_redis()
    if not r:
        return
    try:
        pipe = r.pipeline()
        pipe.incrby(f"session:{session_id}:errors", 1)
        pipe.expire(f"session:{session_id}:errors", SESSION_TTL)
        pipe.incrby("global:errors", 1)
        pipe.expire("global:errors", SESSION_TTL)
        pipe.execute()
    except Exception as e:
        logger.warning(f"[Redis] push_error failed: {e}")


def session_done(session_id: str, status: str = "done"):
    """Mark session as done/error. Moves from active_sessions to completed_sessions.
    Keeps completed sessions visible in admin for SESSION_TTL seconds."""
    r = _get_redis()
    if not r:
        return
    try:
        pipe = r.pipeline()
        pipe.set(f"session:{session_id}:status",     status)
        pipe.set(f"session:{session_id}:updated_at", _ts())
        pipe.expire(f"session:{session_id}:status",     SESSION_TTL)
        pipe.expire(f"session:{session_id}:updated_at", SESSION_TTL)

        # Move from active -> completed (do NOT delete — admin must still see it).
        # Native atomic Redis ops: SREM needs no prior read, and LREM+LPUSH+LTRIM
        # dedups/prepends/caps the completed list without a read-modify-write race.
        pipe.srem("global:active_sessions", session_id)
        pipe.expire("global:active_sessions", SESSION_TTL)

        pipe.lrem("global:completed_sessions", 0, session_id)
        pipe.lpush("global:completed_sessions", session_id)
        pipe.ltrim("global:completed_sessions", 0, 49)  # keep newest 50
        pipe.expire("global:completed_sessions", SESSION_TTL)
        pipe.execute()
    except Exception as e:
        logger.warning(f"[Redis] session_done failed: {e}")


def _lat_str(sec):
    if sec is None:
        return None
    mins = int(sec // 60)
    secs = round(sec % 60, 1)
    return f"{mins}m {secs}s" if mins > 0 else f"0m {secs}s"


def _live_active_ids(r):
    """The ids of sessions running now, the dead ones pruned.

    Membership is added by session_start() and removed by session_done(). A
    process killed between the two leaves its id behind forever, and the set is
    not just a display: llm_client.py sizes every LLM timeout as
    max(600, len(active)*180). Measured on this box, it had reached 425
    "active" audits with nothing running -- a 21-hour timeout, which means a
    wedged model server is never caught.

    An id is dead if its per-session keys have expired (they carry a TTL, the
    set membership does not), or if its own status says it finished. Pruning
    here keeps the count honest for every reader."""
    active_ids = r.smembers("global:active_sessions") or set()
    stale = set()
    for sid in active_ids:
        st = r.get(f"session:{sid}:status")
        if st is None or str(st).lower() in ("done", "failed", "completed", "stopped", "error", "paused"):
            stale.add(sid)
    if stale:
        try:
            r.srem("global:active_sessions", *stale)
            logger.info(f"[Redis] pruned {len(stale)} stale session id(s) from global:active_sessions")
        except Exception:
            pass
    return active_ids - stale


def get_live_metrics(limit: int = 500) -> dict:
    """The admin's Live Server Metrics (Redis Stream) panel.

    Each session Redis measured (kept 24 h): its model tokens and time, files
    and controls. Then the sessions the database holds that have no measurement
    -- they ran before measurements were kept, over 24 h ago, or while Redis was
    down. Their tokens and time are not known, and are reported as not known
    (is_estimated): a per-finding formula used to fill them in (350 tokens,
    1.5 s), and gave a session never run 350 tokens, 1 control and one file.

    The totals are the measured rows' own, so they add up to what the table
    shows. "Avg / Control" is the controls' model time over the controls: the
    time a run spends outside them (an ISO audit's first scope step, a VAPT
    scan) is in the totals, not in that average -- divided by every row's
    controls, measured or not, it read 1 s for a 137 s control.

    Newest first: the page shows the first 25, and sorted oldest first, the
    session just run was not among them.
    """
    r = _get_redis()
    if not r:
        db_sessions = _fetch_db_completed_sessions(set(), limit=limit)
        db_sessions.sort(key=lambda s: s.get("updated_at", ""), reverse=True)
        return {
            "redis_available": False,
            "global_tokens": None,
            "global_latency_sec": None,
            "global_latency_str": None,
            "avg_latency_per_ctrl_str": None,
            "global_files": None,
            "global_errors": None,
            "active_sessions": db_sessions,
        }
    try:
        active_ids = _live_active_ids(r)
        sessions = []
        seen_sids = set()

        def _build_session_row(sid):
            if sid in seen_sids:
                return None
            seen_sids.add(sid)
            status     = r.get(f"session:{sid}:status") or "unknown"
            auditor    = r.get(f"session:{sid}:auditor") or "SYSTEM"
            tokens     = int(r.get(f"session:{sid}:tokens") or 0)
            latency    = float(r.get(f"session:{sid}:latency_sec") or 0.0)
            other      = float(r.get(f"session:{sid}:other_latency_sec") or 0.0)
            files      = int(r.get(f"session:{sid}:files") or 0)
            file_mb    = float(r.get(f"session:{sid}:file_mb") or 0.0)
            controls   = int(r.get(f"session:{sid}:controls") or 0)
            errors     = int(r.get(f"session:{sid}:errors") or 0)
            updated_at = r.get(f"session:{sid}:updated_at") or ""
            started_at = r.get(f"session:{sid}:started_at") or ""
            return {
                "session_id":  sid,
                "auditor":     auditor,
                "status":      status,
                "tokens":      tokens,
                "latency_sec": round(latency, 1),
                "latency_str": _lat_str(latency),
                "control_latency_sec": round(max(0.0, latency - other), 1),
                "files":       files,
                "file_mb":     round(file_mb, 2),
                "controls":    controls,
                "errors":      errors,
                "updated_at":  updated_at,
                "started_at":  started_at,
                "is_estimated": False,  # a real key was read from Redis, not reconstructed
            }

        for sid in active_ids:
            row = _build_session_row(sid)
            if row:
                sessions.append(row)
        # Completed sessions -- LPUSH prepends, so LRANGE returns newest first.
        for sid in r.lrange("global:completed_sessions", 0, limit - 1) or []:
            row = _build_session_row(sid)
            if row:
                sessions.append(row)

        # The database's sessions with no measurement.
        if len(sessions) < limit:
            sessions.extend(_fetch_db_completed_sessions(seen_sids, limit=limit - len(sessions)))

        # Running first, then the newest.
        sessions.sort(key=lambda s: s.get("updated_at", ""), reverse=True)
        sessions.sort(key=lambda s: 0 if s["status"] == "running" else 1)

        measured = [s for s in sessions if not s.get("is_estimated")]
        total_lat = sum(s["latency_sec"] for s in measured)
        ctrl = sum(s["controls"] for s in measured)
        ctrl_lat = sum(s.get("control_latency_sec", 0.0) for s in measured)
        return {
            "redis_available":          True,
            "global_tokens":            sum(s["tokens"] for s in measured),
            "global_latency_sec":       round(total_lat, 1),
            "global_latency_str":       _lat_str(total_lat),
            "avg_latency_per_ctrl_str": _lat_str(ctrl_lat / ctrl) if ctrl else _lat_str(0.0),
            "global_files":             sum(s["files"] for s in measured),
            "global_errors":            sum(s["errors"] for s in measured),
            "active_sessions":          sessions,
        }
    except Exception as e:
        logger.warning(f"[Redis] get_live_metrics failed: {e}")
        db_sessions = _fetch_db_completed_sessions(set(), limit=limit)
        db_sessions.sort(key=lambda s: s.get("updated_at", ""), reverse=True)
        return {
            "redis_available": False,
            "global_tokens": None,
            "global_latency_sec": None,
            "global_latency_str": None,
            "avg_latency_per_ctrl_str": None,
            "global_files": None,
            "global_errors": None,
            "active_sessions": db_sessions,
        }


def get_running_session_count() -> int:
    """
    Counts audits that are GENUINELY running right now, not the mixed
    running+recently-done list get_live_metrics() returns for the admin
    dashboard's display. Shared by the adaptive timeout (audit_graph.py) and
    the "system busy" warning (bg_worker.py) so both use one tested source of
    truth instead of duplicating the Redis-vs-in-memory fallback logic.

    Read from Redis's own running set: building the admin's list read the
    database for up to 500 sessions, on every model call that worked out a
    timeout. Falls back to the in-memory _bg_running set if Redis is unavailable.
    """
    try:
        r = _get_redis()
        if r:
            return len([sid for sid in _live_active_ids(r)
                        if str(r.get(f"session:{sid}:status") or "").lower() == "running"])
    except Exception:
        pass
    try:
        from src.backend.jobs.running import _bg_running
        return len(_bg_running)
    except Exception:
        return 0


def _fetch_db_completed_sessions(seen_sids: set, limit: int = 500) -> list:
    """The sessions Redis has no measurement for, as the database knows them:
    their evidence files (deleted ones not counted), whether they ran, and for
    an ISO-path session the controls it evaluated. Their tokens and model time
    are not known (is_estimated) and are given as 0, never guessed."""
    db_rows = []
    try:
        from sqlalchemy import func
        from src.database.db import SessionLocal, AuditReport, Finding, EvidenceFile
        db = SessionLocal()
        try:
            reports = db.query(AuditReport).order_by(AuditReport.created_at.desc()).limit(limit * 2).all()
            ids = [r.id for r in reports]
            findings = dict(db.query(Finding.report_id, func.count(Finding.id))
                            .filter(Finding.report_id.in_(ids)).group_by(Finding.report_id).all()) if ids else {}
            files = dict(db.query(EvidenceFile.report_id, func.count(EvidenceFile.id))
                         .filter(EvidenceFile.report_id.in_(ids))
                         .filter((EvidenceFile.is_deleted == False) | (EvidenceFile.is_deleted.is_(None)))  # noqa: E712
                         .group_by(EvidenceFile.report_id).all()) if ids else {}
            for r in reports:
                if not r.session_id or r.session_id in seen_sids:
                    continue
                seen_sids.add(r.session_id)
                n_find = int(findings.get(r.id, 0))
                ran = n_find > 0 or str(r.status or "Draft").strip().lower() != "draft"
                fw = str(r.framework or "").upper()
                is_scan = "VAPT" in fw or "PQC" in fw
                created_str = r.created_at.strftime("%Y-%m-%dT%H:%M:%SZ") if r.created_at else _ts()
                db_rows.append({
                    "session_id":  r.session_id,
                    "auditor":     r.created_by or r.assigned_auditor_username or "Auditor",
                    "status":      "done" if ran else "not run",
                    "tokens":      0,
                    "latency_sec": 0.0,
                    "latency_str": None,
                    "control_latency_sec": 0.0,
                    "files":       int(files.get(r.id, 0)),
                    "file_mb":     None,
                    "controls":    0 if is_scan else n_find,
                    "errors":      0,
                    "updated_at":  created_str,
                    "started_at":  created_str,
                    "is_estimated": True,
                })
                if len(db_rows) >= limit:
                    break
        finally:
            db.close()
    except Exception as db_err:
        logger.warning(f"[Redis] _fetch_db_completed_sessions failed: {db_err}")
    return db_rows
