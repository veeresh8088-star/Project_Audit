# -*- coding: utf-8 -*-
"""What the privacy modules do by themselves, and the figures they compute.

tick() runs every few minutes (api/privacy.py starts it; PRIVACY_SCHEDULER=0 turns it off):
  - a scheduled assessment whose next run is due starts again, pre-filled from the last one;
  - respondents are reminded when a due date is near, once a day;
  - an overdue assessment is escalated to its owner, approver and reviewers, once a day;
  - a published policy whose review date is near is brought to its owner's attention.

dpia_recommendations() says which purposes need a DPIA and why; dpia_metrics() gives time to
complete, the top risk domains and how much the mitigations reduced the risks.
"""
import calendar
import json
import statistics
from datetime import date, datetime, timedelta
from typing import Callable, Dict, Iterable, List, Optional

from src.database.db import (PvAnswer, PvAssessment, PvAssignment, PvEvent, PvLink, PvNotification, PvPolicy,
                             PvRegister, PvRisk)

from . import risk as rk

OPEN_STATUSES = ("sent", "in_progress", "returned")
WAITING_STATUSES = ("submitted", "in_review")
RECURRENCE_MONTHS = {"monthly": 1, "quarterly": 3, "half_yearly": 6, "yearly": 12}
RECURRENCE_LABELS = {"none": "None", "monthly": "Every month", "quarterly": "Every quarter",
                     "half_yearly": "Every six months", "yearly": "Every year"}


def log(db, entity: str, entity_id, action: str, actor: Optional[str], detail=None, now: datetime = None):
    db.add(PvEvent(entity=entity, entity_id=entity_id, action=action, actor=actor,
                   detail_json=json.dumps(detail) if detail is not None else None, at=now or datetime.utcnow()))


def notify(db, recipients: Iterable[str], kind: str, message: str, entity: str = None, entity_id: int = None,
           now: datetime = None, skip: Optional[str] = None) -> int:
    sent = 0
    for r in sorted({str(x).strip() for x in recipients if x and str(x).strip()}):
        if skip and r == skip:
            continue
        db.add(PvNotification(recipient=r, kind=kind, message=message[:500], entity=entity, entity_id=entity_id,
                              created_at=now or datetime.utcnow()))
        sent += 1
    return sent


def add_months(d: datetime, months: int) -> datetime:
    m = d.month - 1 + months
    y, m = d.year + m // 12, m % 12 + 1
    return d.replace(year=y, month=m, day=min(d.day, calendar.monthrange(y, m)[1]))


def next_run(base: datetime, recurrence: str) -> Optional[datetime]:
    months = RECURRENCE_MONTHS.get(recurrence or "none")
    return add_months(base, months) if months else None


def parse_day(s: Optional[str]) -> Optional[date]:
    try:
        return datetime.strptime(s, "%Y-%m-%d").date() if s else None
    except ValueError:
        return None


def reviewers_of(a: PvAssessment) -> List[dict]:
    try:
        return json.loads(a.reviewers_json or "[]")
    except ValueError:
        return []


def people_to_escalate(a: PvAssessment) -> List[str]:
    return [a.owner, a.approver] + [r.get("username") for r in reviewers_of(a)]


def tick(db, now: datetime, cfg: dict, start_next: Callable[[object, PvAssessment, datetime], PvAssessment]) -> Dict[str, int]:
    """One pass of the scheduler. start_next(db, previous, now) creates the next run of a schedule."""
    today = now.date()
    out = {"started": 0, "reminded": 0, "escalated": 0, "policy_reviews": 0}

    for a in (db.query(PvAssessment).filter(PvAssessment.next_run_at.isnot(None), PvAssessment.next_run_at <= now,
                                           PvAssessment.spawned_id.is_(None),
                                           (PvAssessment.is_deleted == False) | (PvAssessment.is_deleted.is_(None)))  # noqa: E712
              .all()):
        new = start_next(db, a, now)
        a.spawned_id, a.next_run_at = new.id, None
        log(db, "assessment", a.id, "next_run_started", "schedule", {"new_id": new.id}, now)
        notify(db, [a.owner], "scheduled", f"The scheduled {a.kind.upper() if a.kind == 'dpia' else a.kind} "
               f"\"{a.title}\" has started again (#{new.id}), pre-filled from the last answers.",
               "assessment", new.id, now)
        out["started"] += 1

    live = (db.query(PvAssessment).filter(PvAssessment.status.in_(OPEN_STATUSES + WAITING_STATUSES),
                                          PvAssessment.due_date.isnot(None),
                                          (PvAssessment.is_deleted == False) | (PvAssessment.is_deleted.is_(None)))  # noqa: E712
            .all())
    for a in live:
        due = parse_day(a.due_date)
        if due is None or a.last_reminder_on == today.isoformat():
            continue
        days_left = (due - today).days
        if a.status in OPEN_STATUSES and 0 <= days_left <= cfg["reminder_days"]:
            assignees = [x.assignee for x in db.query(PvAssignment).filter(PvAssignment.assessment_id == a.id)]
            when = "today" if days_left == 0 else f"in {days_left} day(s)"
            notify(db, assignees or [a.owner], "reminder", f"Reminder: \"{a.title}\" is due {when} ({a.due_date}).",
                   "assessment", a.id, now)
            a.last_reminder_on = today.isoformat()
            log(db, "assessment", a.id, "reminder_sent", "schedule", {"due": a.due_date}, now)
            out["reminded"] += 1
        elif days_left < 0 and -days_left >= cfg["escalate_after_days"]:
            waiting = "waiting for review" if a.status in WAITING_STATUSES else "not yet submitted"
            notify(db, people_to_escalate(a), "escalation",
                   f"Escalation: \"{a.title}\" is {-days_left} day(s) overdue (due {a.due_date}) and {waiting}.",
                   "assessment", a.id, now)
            a.last_reminder_on = today.isoformat()
            a.escalations = (a.escalations or 0) + 1
            log(db, "assessment", a.id, "escalated", "schedule", {"days_overdue": -days_left}, now)
            out["escalated"] += 1

    for p in db.query(PvPolicy).filter(PvPolicy.status == "published", PvPolicy.next_review_date.isnot(None),
                                       (PvPolicy.is_deleted == False) | (PvPolicy.is_deleted.is_(None))).all():  # noqa: E712
        due = parse_day(p.next_review_date)
        if due is None or (due - today).days > 7:
            continue
        start = datetime.combine(today, datetime.min.time())
        if db.query(PvNotification).filter(PvNotification.kind == "policy_review", PvNotification.entity_id == p.id,
                                           PvNotification.created_at >= start).first():
            continue
        state = "is overdue" if due < today else f"is due on {p.next_review_date}"
        notify(db, [p.owner or p.created_by], "policy_review", f"The review of \"{p.title}\" {state}.",
               "policy", p.id, now)
        out["policy_reviews"] += 1
    return out


def flag_for_review(db, assessments: Iterable[PvAssessment], reason: str, actor: str, now: datetime) -> int:
    n = 0
    for a in assessments:
        if a.status != "approved" or a.needs_review:
            continue
        a.needs_review, a.review_reason, a.updated_at = True, reason[:300], now
        log(db, "assessment", a.id, "flagged_for_review", actor, {"reason": reason[:300]}, now)
        notify(db, [a.owner], "review_needed", f"\"{a.title}\" needs re-assessment: {reason[:300]}",
               "assessment", a.id, now)
        n += 1
    return n


# ── DPIA ─────────────────────────────────────────────────────────────────────
PURPOSE_FLAGS = {
    "sensitive_data": "involves sensitive personal data (government IDs, financial, biometric or health data)",
    "profiling": "involves profiling or automated decisions about people",
    "children": "involves children's personal data",
    "large_scale": "is large scale",
    "new_technology": "uses technology not used before (e.g. AI)",
    "cross_border": "transfers personal data outside India",
    "tracking": "tracks or monitors behaviour",
}
STRONG_FLAGS = ("sensitive_data", "profiling", "children")


def attrs(r: PvRegister) -> dict:
    try:
        return json.loads(r.attrs_json or "{}")
    except ValueError:
        return {}


def dpia_recommendations(db, org: dict, now: datetime) -> List[dict]:
    """For each purpose: whether a DPIA is needed and why, and whether one covers it.

    Needed when the purpose involves sensitive data, profiling or children, or two of the other
    risk signs; and for every purpose of a Significant Data Fiduciary (Section 10(2)(c), Rule 13:
    a DPIA every twelve months). Covered by a DPIA linked to the purpose and approved in the
    last 12 months."""
    purposes = (db.query(PvRegister).filter(PvRegister.kind == "purpose",
                                            (PvRegister.is_deleted == False) | (PvRegister.is_deleted.is_(None)))  # noqa: E712
                .order_by(PvRegister.name).all())
    out = []
    for p in purposes:
        at = attrs(p)
        flags = [k for k in PURPOSE_FLAGS if at.get(k)]
        reasons = [f"It {PURPOSE_FLAGS[k]}." for k in flags]
        needed = any(k in STRONG_FLAGS for k in flags) or len(flags) >= 2
        if org.get("sdf"):
            needed = True
            reasons.append("The organisation is a Significant Data Fiduciary: a DPIA every 12 months "
                           "(Section 10(2)(c), Rule 13).")
        ids = [l.assessment_id for l in db.query(PvLink).filter(PvLink.register_id == p.id)]
        dpias = (db.query(PvAssessment).filter(PvAssessment.id.in_(ids), PvAssessment.kind == "dpia",
                                               (PvAssessment.is_deleted == False) | (PvAssessment.is_deleted.is_(None)))  # noqa: E712
                 .all()) if ids else []
        fresh = [d for d in dpias if d.status == "approved" and d.approved_at and (now - d.approved_at).days <= 365
                 and not d.needs_review]
        open_ = [d for d in dpias if d.status not in ("approved", "cancelled")]
        state = ("covered" if fresh else "in_progress" if open_ else "needed") if needed else "not_needed"
        last = max((d.approved_at for d in dpias if d.approved_at), default=None)
        out.append({"purpose_id": p.id, "purpose": p.name, "needed": needed, "state": state, "reasons": reasons,
                    "dpias": [{"id": d.id, "title": d.title, "status": d.status} for d in dpias],
                    "last_approved_at": last.isoformat() + "Z" if last else None,
                    "consent_ref": at.get("consent_ref") or ""})
    return out


def dpia_metrics(db, cfg: dict) -> dict:
    dpias = (db.query(PvAssessment).filter(PvAssessment.kind == "dpia",
                                           (PvAssessment.is_deleted == False) | (PvAssessment.is_deleted.is_(None)))  # noqa: E712
             .all())
    by_status: Dict[str, int] = {}
    for d in dpias:
        by_status[d.status] = by_status.get(d.status, 0) + 1
    days = [max(0.0, (d.approved_at - d.created_at).total_seconds() / 86400) for d in dpias
            if d.status == "approved" and d.approved_at and d.created_at]
    to_submit = [max(0.0, (d.submitted_at - d.created_at).total_seconds() / 86400) for d in dpias
                 if d.submitted_at and d.created_at]
    ids = [d.id for d in dpias]
    risks = (db.query(PvRisk).filter(PvRisk.assessment_id.in_(ids),
                                     (PvRisk.is_deleted == False) | (PvRisk.is_deleted.is_(None)))  # noqa: E712
             .all()) if ids else []
    domains: Dict[str, dict] = {}
    for r in risks:
        k = r.category or "Uncategorised"
        res = rk.residual(r) or r.inherent_score
        d = domains.setdefault(k, {"domain": k, "risks": 0, "inherent_total": 0, "residual_total": 0, "top": 0})
        d["risks"] += 1
        d["inherent_total"] += r.inherent_score
        d["residual_total"] += res
        d["top"] = max(d["top"], res)
    top = sorted(domains.values(), key=lambda x: (-x["residual_total"], -x["top"], x["domain"]))[:5]
    for d in top:
        d["avg_inherent"] = round(d["inherent_total"] / d["risks"], 1)
        d["avg_residual"] = round(d["residual_total"] / d["risks"], 1)
        d["top_level"] = rk.level(d["top"], cfg)["name"]
    treated = [r for r in risks if rk.residual(r) is not None]
    reduced_level = sum(1 for r in treated
                        if [lv["name"] for lv in cfg["levels"]].index(rk.level(rk.residual(r), cfg)["name"])
                        < [lv["name"] for lv in cfg["levels"]].index(rk.level(r.inherent_score, cfg)["name"]))
    avg_in = round(statistics.mean(r.inherent_score for r in treated), 1) if treated else None
    avg_res = round(statistics.mean(rk.residual(r) for r in treated), 1) if treated else None
    return {
        "dpias": len(dpias), "by_status": by_status,
        "time_to_complete_days": {"approved": len(days),
                                  "average": round(statistics.mean(days), 1) if days else None,
                                  "median": round(statistics.median(days), 1) if days else None,
                                  "fastest": round(min(days), 1) if days else None,
                                  "slowest": round(max(days), 1) if days else None},
        "time_to_submit_days": {"average": round(statistics.mean(to_submit), 1) if to_submit else None},
        "top_risk_domains": top,
        "mitigation": {"risks": len(risks), "treated": len(treated), "avg_inherent": avg_in, "avg_residual": avg_res,
                       "reduction_percent": round(100 * (avg_in - avg_res) / avg_in, 1) if treated and avg_in else None,
                       "reduced_a_level": reduced_level,
                       "closed_or_accepted": sum(1 for r in risks if r.status in ("closed", "accepted"))},
    }
