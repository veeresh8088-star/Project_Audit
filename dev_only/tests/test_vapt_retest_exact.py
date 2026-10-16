# -*- coding: utf-8 -*-
"""A VAPT finding the auditor rejected is kept out of a later version only when
that version reports it EXACTLY as it was decided on: issue, CVEs, host / port,
CVSS score and vector, severity. If anything changed it is shown again -- a new
finding of the version, flagged for review, carrying the earlier decision and
what changed -- and the rejected row keeps its decision.

And a retest waits until the latest version is saved to Shakthi DB: the next
version is compared with the decisions saved for this one.
"""
import json

from src.backend.vapt import retest as rt
from src.database.db import Finding

from dev_only.tests.test_vapt_retest_flow import (  # noqa: F401  (env is a fixture)
    _evidence, _nessus, _report, _scan, _session, env)
import src.backend.api.audit as audit_ep

HOST = "10.20.30.40:443/tcp (www)"
SWEET32 = "SSL Medium Strength Cipher Suites Supported (SWEET32)"


def _f(**kw):
    d = {"title": SWEET32, "target": HOST, "cve_list": ["CVE-2016-2183"], "severity": "High",
         "severity_score": 7.5, "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
         "status": "Non-Compliant", "dedup_key": "nessus:42873|target:10.20.30.40:443/tcp",
         "evidence_snippet": "Medium Strength Ciphers: DES-CBC3-SHA"}
    d.update(kw)
    return d


def _rejected(**kw):
    d = _f(id=1, status="Rejected", reject_reason="False positive", review_note="3DES off at the load balancer",
           verified_by="lead.auditor", verified_date="15 Oct 2026", final_result=None, first_round=None,
           retest_status=None, history=[])
    d["cve_list"] = "CVE-2016-2183"          # as saved: the column is a comma list
    d.update(kw)
    return d


# ── what counts as a change ──────────────────────────────────────────────────

def test_reported_exactly_as_before_is_no_change():
    assert rt.what_changed(_rejected(), _f()) == []


def test_the_scanners_evidence_text_is_not_compared():
    """It changes between two scans of the same thing."""
    assert rt.what_changed(_rejected(), _f(evidence_snippet="scanned 16 Oct 10:04: DES-CBC3-SHA")) == []


def test_each_field_is_compared():
    before = _rejected()
    assert rt.what_changed(before, _f(severity_score=9.8)) == ["CVSS 7.5 → 9.8"]
    assert rt.what_changed(before, _f(severity="Critical")) == ["severity High → Critical"]
    assert rt.what_changed(before, _f(target="10.20.30.41:443/tcp (www)")) == [
        "host / port 10.20.30.40:443 → 10.20.30.41:443"]
    assert rt.what_changed(before, _f(target="10.20.30.40:8443/tcp (www)"))[0].startswith("host / port")
    assert rt.what_changed(before, _f(cve_list=["CVE-2016-2183", "CVE-2016-6329"])) == ["CVE added CVE-2016-6329"]
    assert rt.what_changed(before, _f(cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"))[0].startswith("CVSS vector")
    assert rt.what_changed(before, _f(title="SSL Weak Cipher Suites Supported (SWEET32)"))[0].startswith("issue")


# ── the comparison ───────────────────────────────────────────────────────────

def test_the_same_finding_stays_out():
    plan = rt.compare([_rejected()], [_f()], 2)
    assert plan["new"] == [] and plan["counts"]["excluded"] == 1 and "changed" not in plan["counts"]


def test_a_changed_one_is_shown_again_with_the_decision_and_the_change():
    plan = rt.compare([_rejected()], [_f(severity_score=9.8)], 2)
    assert plan["counts"]["new"] == 1 and plan["counts"]["changed"] == 1 and "excluded" not in plan["counts"]
    (shown,) = plan["new"]
    before = shown["history"][0]["rejected_before"]
    assert (before["reason"], before["comment"], before["by"], before["on"], before["changes"]) == (
        "False positive", "3DES off at the load balancer", "lead.auditor", "15 Oct 2026", ["CVSS 7.5 → 9.8"])
    assert shown["requires_human_review"] is True
    # The rejected row keeps its decision; its history says it was reported differently.
    assert plan["updates"] == {}
    last = plan["excluded_updates"][1]["history"][-1]
    assert (last["round"], last["state"], last["status"], last["changes"]) == (2, "changed", "Rejected", ["CVSS 7.5 → 9.8"])


def test_two_rejections_never_claim_the_same_finding():
    plan = rt.compare([_rejected(id=1), _rejected(id=2)], [_f()], 2)
    assert plan["counts"]["excluded"] == 1 and plan["new"] == []


# ── through the real worker ──────────────────────────────────────────────────

V1 = _nessus([("10.20.30.40", 443, "www", 42873, SWEET32, 3, "CVE-2016-2183"),
              ("10.20.30.40", 443, "www", 57582, "SSL Self-Signed Certificate", 2, "")])
# v2: SWEET32 as it was; the certificate now High (severity 3), so it changed.
V2 = _nessus([("10.20.30.40", 443, "www", 42873, SWEET32, 3, "CVE-2016-2183"),
              ("10.20.30.40", 443, "www", 57582, "SSL Self-Signed Certificate", 3, "")])


def _put(fid, **kw):
    return audit_ep.api_update_finding(fid, audit_ep.UpdateFindingRequest(**kw), object())


def _rows(S, rid):
    s = S()
    try:
        return s.query(Finding).filter(Finding.report_id == rid).order_by(Finding.id).all()
    finally:
        s.close()


def test_v2_filters_the_unchanged_rejection_and_shows_the_changed_one(env):
    S = env["S"]
    rid = _session(S, "exact")
    _scan("exact", [_evidence(env, rid, "v1.nessus", V1)])
    rows = {r.control_name: r for r in _rows(S, rid)}
    _put(rows[SWEET32].id, status="Rejected", reject_reason="False positive", comment="3DES off at the load balancer")
    _put(rows["SSL Self-Signed Certificate"].id, status="Rejected", reject_reason="Out of scope",
         comment="internal test host")
    _scan("exact", [_evidence(env, rid, "v2.nessus", V2)], retest=True)

    after = _rows(S, rid)
    sweet = [r for r in after if r.control_name == SWEET32]
    certs = [r for r in after if r.control_name == "SSL Self-Signed Certificate"]
    assert len(sweet) == 1 and sweet[0].status == "Rejected", "the unchanged rejection was not kept out"
    assert len(certs) == 2, "the changed certificate was not shown again"
    old, new = certs
    assert old.status == "Rejected" and old.reject_reason == "Out of scope"
    assert new.status not in ("Rejected",) and new.first_round == 2 and new.requires_human_review
    before = json.loads(new.retest_history)[0]["rejected_before"]
    assert before["reason"] == "Out of scope" and before["comment"] == "internal test host"
    assert before["by"] == "a" and any(c.startswith("severity") for c in before["changes"])
    counts = json.loads(_report(S, rid).vapt_rounds_json)[-1]["counts"]
    assert counts["excluded"] == 1 and counts["changed"] == 1 and counts["new"] == 1


# ── save before the next version ─────────────────────────────────────────────

def _start(client, sid):
    return client.post("/api/audit/start", json={
        "session_id": sid, "selected_sls": [1], "model_choice": "x", "audit_mode": "Technical findings only",
        "current_framework": "VAPT Framework Controls", "vapt_retest": True})


def test_a_retest_waits_until_the_version_is_saved(env, monkeypatch):
    S = env["S"]
    rid = _session(S, "save-first")
    _scan("save-first", [_evidence(env, rid, "v1.nessus", V1)])
    _evidence(env, rid, "v2.nessus", V2)
    info = env["client"].get("/api/audit/vapt/retest-info?session_id=save-first").json()
    assert info["unsaved"] == 2

    r = _start(env["client"], "save-first")
    assert r.status_code == 409 and r.json()["detail"].startswith("Save v1 to Shakthi DB first: 2 finding(s)")
    assert len(_rows(S, rid)) == 2, "refusing changed something"

    s = S()
    for f in s.query(Finding).filter(Finding.report_id == rid).all():
        f.is_saved_to_shakthi = True
    s.commit()
    s.close()
    started = []
    monkeypatch.setattr(audit_ep, "_run_fast_technical_vapt_bg", lambda *a, **k: started.append(k))
    from src.backend.ai.slots import port_pool_manager
    monkeypatch.setattr(port_pool_manager, "get_capacity_snapshot", lambda *a, **k: None)
    r = _start(env["client"], "save-first")
    assert r.status_code == 200, r.text
    for _ in range(50):
        if started:
            break
        import time
        time.sleep(0.1)
    assert started and started[0]["retest"] is True
    with audit_ep._bg_lock:
        audit_ep._bg_running.discard("save-first")
        for _keys in audit_ep._auditor_sessions.values():
            _keys.discard("save-first")


def test_a_new_session_asks_for_retest_info_without_an_error(env):
    assert env["client"].get("/api/audit/vapt/retest-info?session_id=never-saved").json() == {"vapt": False}


# ── the page ─────────────────────────────────────────────────────────────────

def _js():
    import os
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    return open(os.path.join(root, "src", "frontend", "app.js"), encoding="utf-8").read().replace("\r\n", "\n")


def _fn(js, name):
    start = js.index(f"function {name}(")
    return js[start:js.index("\n}\n", start)]


def test_the_page_shows_the_decision_the_change_and_the_save_warning():
    js = _js()
    assert "const _before = rejectedBeforeHtml(f);" in _fn(js, "renderFindingsList")
    before = _fn(js, "rejectedBeforeHtml")
    assert "rejected_before" in before and "Reported differently in v" in before
    assert "vaptDecisionsNote(viewing)" in _fn(js, "renderVaptRetestBar")
    assert "reject_reason" in _fn(js, "vaptDecisionsNote")
    why = _fn(js, "rejectWhyHtml")
    assert 'h.state === "changed"' in why and "Number(h.round) <= upto" in why
    assert 'id="vapt-retest-unsaved"' in js and "info.unsaved" in js
