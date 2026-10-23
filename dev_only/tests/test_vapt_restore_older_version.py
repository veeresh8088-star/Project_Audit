# -*- coding: utf-8 -*-
"""An older VAPT version: its count, and Restore into the latest version.

    pytest dev_only/tests/test_vapt_restore_older_version.py -v

A session scanned once (35 findings), reviewed and saved, then run again on the
same file showed "v1 · first scan · 0 found": a re-run skips the findings the
session already holds, and v1 was recorded as the rows that run wrote. v1 is
now every finding the session holds after the run.

A finding rejected in v1 and found again unchanged stays out of every later
version, and v1 is read only -- so there was no way to undo the rejection from
the version where it was made. Restore to the latest version (one finding, or
several ticked) now puts it back into the latest version, open and marked
"Restored from v1" for review, and lifts the session's memory of the rejection
so later versions do not keep it out again. v1 keeps showing it as rejected
then, with the reason, the comment and who decided.
"""
import io
import json
import os

from src.backend.vapt import dismissed
from src.database.db import Finding

from dev_only.tests.test_vapt_retest_flow import (  # noqa: F401  (env is a fixture)
    _evidence, _nessus, _report, _scan, _session, env)
import src.backend.api.audit as audit_ep

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
JS = io.open(os.path.join(ROOT, "src", "frontend", "app.js"), encoding="utf-8").read()
HTML = io.open(os.path.join(ROOT, "src", "frontend", "index.html"), encoding="utf-8").read()

SWEET32 = "SSL Medium Strength Cipher Suites Supported (SWEET32)"
CERT = "SSL Self-Signed Certificate"
SCAN = _nessus([("10.20.30.40", 443, "www", 42873, SWEET32, 3, "CVE-2016-2183"),
                ("10.20.30.40", 443, "www", 57582, CERT, 2, "")])


def _put(fid, **kw):
    return audit_ep.api_update_finding(fid, audit_ep.UpdateFindingRequest(**kw), object())


def _rows(S, rid):
    s = S()
    try:
        return {r.control_name: r for r in s.query(Finding).filter(Finding.report_id == rid).all()}
    finally:
        s.close()


def _rounds(S, rid):
    return json.loads(_report(S, rid).vapt_rounds_json)


# ── v1's count after a re-run ────────────────────────────────────────────────

def test_a_rerun_of_a_saved_session_keeps_v1s_count(env):
    S = env["S"]
    rid = _session(S, "rerun")
    files = [_evidence(env, rid, "scan.nessus", SCAN)]
    _scan("rerun", files)
    assert _rounds(S, rid)[0]["found"] == 2
    rows = _rows(S, rid)
    _put(rows[SWEET32].id, status="Rejected", reject_reason="Out of scope", comment="lab host")
    _put(rows[CERT].id, status="Accepted")                           # both saved now
    _scan("rerun", files)                                            # Run again, same file
    assert len(_rows(S, rid)) == 2                                   # nothing duplicated
    assert _rounds(S, rid) and _rounds(S, rid)[0]["found"] == 2, "v1 was recorded as 0 found"


# ── Restore from v1 into the latest version ──────────────────────────────────

def _retested(env, sid):
    """v1 scanned; SWEET32 rejected, the certificate accepted (saved); v2 finds
    both again unchanged, so SWEET32 stays out of v2."""
    S = env["S"]
    rid = _session(S, sid)
    _scan(sid, [_evidence(env, rid, "v1.nessus", SCAN)])
    rows = _rows(S, rid)
    _put(rows[SWEET32].id, status="Rejected", reject_reason="False positive", comment="3DES off at the LB")
    _put(rows[CERT].id, status="Accepted")
    _scan(sid, [_evidence(env, rid, "v2.nessus", SCAN)], retest=True)
    sweet = _rows(S, rid)[SWEET32]
    assert sweet.status == "Rejected" and _rounds(S, rid)[-1]["counts"]["excluded"] == 1
    return rid, sweet.id


def _restore(env, fid, **body):
    payload = {"from_round": 1, "status": "Non-Compliant"}
    payload.update(body)
    return env["client"].post(f"/api/audit/findings/{fid}/restore-to-latest", json=payload)


def test_restore_puts_it_back_into_the_latest_version_for_review(env):
    S = env["S"]
    rid, fid = _retested(env, "restore")
    r = _restore(env, fid)
    assert r.status_code == 200 and r.json()["latest"] == 2
    row = _rows(S, rid)[SWEET32]
    assert row.status == "Non-Compliant" and row.reject_reason is None and row.requires_human_review
    hist = {int(h["round"]): h for h in json.loads(row.retest_history)}
    # v1 keeps the decision as it was ...
    assert hist[1]["status"] == "Rejected"
    assert hist[1]["decision"]["reason"] == "False positive" and hist[1]["decision"]["comment"] == "3DES off at the LB"
    assert hist[1]["decision"]["by"] == "a"
    # ... v2 has it back, marked where it came from.
    assert hist[2]["status"] == "Non-Compliant"
    came = hist[2]["restored_from"]
    assert came["round"] == 1 and came["reason"] == "False positive" and came["restored_by"] == "a"


def test_the_session_no_longer_keeps_it_out_of_later_versions(env):
    S = env["S"]
    rid, fid = _retested(env, "restore-v3")
    s = S()
    remembered = len(dismissed.load(s, "restore-v3"))
    s.close()
    assert remembered >= 1                                              # the rejection is remembered
    assert _restore(env, fid).status_code == 200
    s = S()
    assert len(dismissed.load(s, "restore-v3")) == remembered - 1, "restore left the rejection remembered"
    s.close()
    _scan("restore-v3", [_evidence(env, rid, "v3.nessus", SCAN)], retest=True)
    sweet = [r for r in _rows(S, rid).values() if r.control_name == SWEET32]
    assert sweet and sweet[0].status not in ("Rejected",)
    assert _rounds(S, rid)[-1]["counts"].get("excluded", 0) == 0, "v3 kept the restored finding out again"


def test_restore_is_refused_when_it_cannot_apply(env):
    S = env["S"]
    rid, fid = _retested(env, "restore-refused")
    assert _restore(env, fid, from_round=2).status_code == 400            # v2 is the latest, not an older one
    assert _restore(env, fid, status="Rejected").status_code == 400       # restore to a rejection
    assert _restore(env, fid).status_code == 200
    assert _restore(env, fid).status_code == 409                          # already back
    assert _rows(S, rid)[SWEET32].status == "Non-Compliant"


# ── the page ─────────────────────────────────────────────────────────────────

def _fn(name):
    start = JS.index(f"function {name}(")
    return JS[start:JS.index("\n}\n", start)]


def test_an_older_version_keeps_the_decision_and_offers_no_second_restore():
    asof = _fn("vaptFindingsAsOf")
    assert "const d = best && best.decision;" in asof and "reject_reason: d.reason" in asof
    assert "best = { round: r, status: h.status, decision: h.decision };" in asof   # the pick carries it
    assert "view._restored_later = vaptRestoredFrom(f)" in asof


def test_a_rejected_card_in_an_older_version_restores_to_the_latest():
    banner = _fn("rejectedBannerHtml")
    assert "restoreToLatestVersion([" in banner and "Restore to v${vaptLatestRound()}" in banner
    assert "Restored to v${vaptLatestRound()}" in banner                    # once restored: said, not offered
    restore = _fn("restoreToLatestVersion")
    assert "confirm(" in restore and "/restore-to-latest" in restore and "statusBeforeReview(f)" in restore
    assert "await loadFindings();" in restore


def test_several_can_be_ticked_and_restored_together_in_an_older_version():
    render = _fn("renderFindingsList")
    # A card's strip is only "Select" now (no "Select all like this" anywhere).
    assert "else if (_readOnly && _rejected && !f._restored_later) card.prepend(findingSelectStrip(f));" in render
    assert "isRejectedFinding(c.originalFinding) && !c.originalFinding._restored_later" in render
    assert 'id="bulk-restore-latest"' in HTML and "bulkRestoreSelectedToLatest()" in HTML
    assert 'class="btn-secondary bulk-latest-only"' in HTML                # Accept all: latest only
    assert "selectedFindingIds.clear();" in _fn("setVaptViewRound")      # ticks stay with their version


def test_the_latest_version_says_where_a_restored_finding_came_from():
    note = _fn("restoredFromHtml")
    assert "Restored from v" in note and "Review it" in note
    assert "restoredFromHtml(f)" in _fn("renderFindingsList")


def test_the_version_bar_counts_a_restored_finding_as_back_not_kept_out():
    bar = _fn("renderVaptRetestBar")
    assert "const kept = Math.max(0, (Number(((cur.counts || {}).excluded)) || 0) - restored);" in bar
    assert "restored into v${viewing}" in bar
