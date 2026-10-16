# -*- coding: utf-8 -*-
"""Remember a VAPT finding the auditor threw out, and carry that decision forward
to later scans of the same session.

WHY THIS EXISTS

Rejecting a false positive in a VAPT session changed nothing about the next scan.
The knowledge loop that learns from rejections is wired into the ISO path only
(audit_graph, retrieval), and _run_fast_technical_vapt_bg never reads auditor
feedback -- so re-scanning the same target reported the same false positive
again, and the auditor dismissed it again.

WHY ONLY THE SAME SESSION

The memory used to be global: a rejection in one session suppressed the same
issue on the same address in every later session. Clients reuse private
addresses -- 10.0.0.5 is a server at many of them -- so one client's false
positive would have been filed away as rejected in another client's audit, and
left out of that client's report. A decision is now remembered for the session
it was made in (its rescans and retest versions) and nowhere else. The key
stored is "<session id>|<dedup_key>"; rows from before that carry no session
and are never matched again.

HOW IT DECIDES, AND WHY IT IS CAREFUL

Identity is the parser's own dedup_key: CVE, plugin id or tool + title, joined to
the TARGET. The same issue on another host is a different key and is never
suppressed by this one.

That only holds while the target is specific. A finding recovered from a
screenshot is given the placeholder target "Web Application Endpoint", so every
screenshot XSS on every application shares one key. Suppressing on that key would
mean rejecting one screenshot's XSS silently hid every screenshot XSS after it --
a real vulnerability hidden, which is worse than any false positive. Findings
whose target is a placeholder are therefore never suppressed.

A suppressed finding is not dropped. It is still saved and still listed, marked
with the status the auditor chose and a note saying why (the reason and comment
from the Reject window), who decided it and when. The report leaves it out by the
same rule as any other rejected finding, and restoring it clears the suppression
so later scans report it again. Nothing disappears without a record an auditor
can see and undo.

FRAMEWORK AUDITS (ISO 27001, NIST, SOC 2, DPDP ...)

The same memory serves them, per session as well. A rerun of an ISO session
deleted the findings and wrote new ones, so a result the auditor had rejected
came back, and was rejected again. The key is the control, the verdict the
audit reached and the control's wording (control_key): a rerun that reaches the
same verdict on the same control repeats the result the auditor threw out and
is carried forward; a different verdict is a new result and is shown. The model
is not told about rejections at all (src/backend/iso/feedback.py).
"""
import hashlib
from datetime import datetime, timezone

from src.backend.shared.finding_status import is_thrown_out  # noqa: F401  (re-exported)

# Targets that say where a finding was, without saying which system. A key built
# on one of these identifies a CLASS of finding, not an instance of it.
_PLACEHOLDER_TARGETS = frozenset((
    "", "web application endpoint", "n/a", "na", "none", "unknown",
    "localhost", "target", "host", "-",
    # What the parsers write when a report names no host.
    "not recorded", "scoped target systems",
))


def target_of(dedup_key):
    """The target part of a dedup key, lower-cased, or '' if it has none."""
    key = str(dedup_key or "")
    marker = "|target:"
    return key[key.rfind(marker) + len(marker):].strip().lower() if marker in key else ""


def control_key(control_id, verdict, name=""):
    """The memory key of a framework audit's finding: its control, the verdict
    the audit reached, and the control's wording -- for a Checklist item that
    is the question itself, so Q1 of one checklist is not Q1 of another."""
    cid = str(control_id or "").strip()
    verdict = str(verdict or "").strip().upper()
    if not cid or not verdict:
        return ""
    words = hashlib.sha1(str(name or "").strip().lower().encode("utf-8")).hexdigest()[:12]
    return f"control:{cid}|verdict:{verdict}|name:{words}"


def is_suppressible(dedup_key):
    """True when the key identifies one instance: a VAPT finding on a specific
    target, or a framework audit's result on one control."""
    if not dedup_key:
        return False
    if str(dedup_key).startswith("control:"):
        return True
    return target_of(dedup_key) not in _PLACEHOLDER_TARGETS


def _scoped(session_id, dedup_key):
    return (f"{session_id}|{dedup_key}")[:500]


def record(db, dedup_key, status, title="", decided_by="", source_session="", reason="", comment=""):
    """Remember, for this session, that this finding was thrown out. Returns True if recorded."""
    from src.database.db import VaptSuppression
    if not source_session or not is_suppressible(dedup_key) or not is_thrown_out(status):
        return False
    key = _scoped(source_session, dedup_key)
    row = db.query(VaptSuppression).filter(VaptSuppression.dedup_key == key).first()
    if row is None:
        row = VaptSuppression(dedup_key=key)
        db.add(row)
    row.status = str(status)[:50]
    row.title = (title or "")[:1000]
    row.decided_by = (decided_by or "")[:100]
    row.source_session = (source_session or "")[:100]
    row.reason = (reason or "")[:50] or None
    row.comment = (comment or "") or None
    row.created_at = datetime.now(timezone.utc).replace(tzinfo=None)
    return True


def clear(db, dedup_key, source_session=""):
    """Forget a suppression -- the auditor has restored the finding."""
    from src.database.db import VaptSuppression
    if not dedup_key or not source_session:
        return 0
    return db.query(VaptSuppression).filter(
        VaptSuppression.dedup_key == _scoped(source_session, dedup_key)).delete()


def clear_control(db, control_id, source_session=""):
    """Forget every decision on this control in this session, whatever verdict
    it was made on -- the auditor has restored or changed the finding."""
    from src.database.db import VaptSuppression
    if not control_id or not source_session:
        return 0
    prefix = f"{source_session}|control:{str(control_id).strip()}|"
    return db.query(VaptSuppression).filter(
        VaptSuppression.dedup_key.startswith(prefix, autoescape=True)).delete(synchronize_session=False)


def clear_control(db, control_id, source_session=""):
    """Forget every decision on this control in this session, whatever verdict
    it was made on -- the auditor has restored or changed the finding."""
    from src.database.db import VaptSuppression
    if not control_id or not source_session:
        return 0
    prefix = f"{source_session}|control:{str(control_id).strip()}|"
    return db.query(VaptSuppression).filter(
        VaptSuppression.dedup_key.startswith(prefix, autoescape=True)).delete(synchronize_session=False)


def load(db, session_id):
    """This session's suppressions, keyed by the parser's dedup_key."""
    from src.database.db import VaptSuppression
    if not session_id:
        return {}
    prefix = f"{session_id}|"
    rows = db.query(VaptSuppression).filter(VaptSuppression.dedup_key.startswith(prefix, autoescape=True)).all()
    return {r.dedup_key[len(prefix):]: r for r in rows}


def note_for(s, run="scan"):
    """What a carried-forward finding says about the decision behind it."""
    when = s.created_at.strftime("%d %b %Y") if getattr(s, "created_at", None) else "an earlier scan"
    who = getattr(s, "decided_by", "") or "an auditor"
    why = f" as {s.reason.lower()}" if getattr(s, "reason", None) else ""
    said = f': "{s.comment}"' if getattr(s, "comment", None) else ""
    return (f"Carried forward: rejected in an earlier {run} of this session{why} by {who} on {when}{said}. "
            f"It is left out of the report. Restore it to report it again.")


def apply(findings, suppressions):
    """Carry each remembered decision onto this scan's matching findings.

    `findings` are the worker's dicts, changed in place; `suppressions` is what
    load() returned for the same session. Returns how many were carried
    forward. A finding is matched only on its exact key, and only when that key
    names a specific target.
    """
    carried = 0
    for f in findings:
        key = f.get("dedup_key")
        if not is_suppressible(key):
            continue
        s = suppressions.get(key)
        if s is None:
            continue
        f["status"] = s.status or "Rejected"
        f["reject_reason"] = getattr(s, "reason", None) or None
        # An auditor made this decision; it is carried, not re-asked. The note is
        # what makes that auditable.
        f["human_verified"] = True
        f["is_saved_to_shakthi"] = True
        f["review_note"] = note_for(s)
        carried += 1
    return carried
