# -*- coding: utf-8 -*-
"""A VAPT retest and the findings the auditor rejected in an earlier version.

A finding thrown out in v1 (false positive, false negative, out of scope) was
left out of the version comparison, so when v2 found it again it came back as
a New finding: a duplicate the auditor had to reject a second time, with
nothing saying it had been decided. It is now matched to that decision: no new
row, it stays out of the report, the version counts it as "kept out", and the
auditor's reason and comment are what the page shows for it.
"""
import json

from src.backend.vapt import retest as rt
from src.database.db import Finding

from dev_only.tests.test_vapt_retest_flow import (  # noqa: F401  (env is a fixture)
    V1_NESSUS, V2_NESSUS, _evidence, _report, _scan, _session, env)
import src.backend.api.audit as audit_ep

SHOP = "https://ginandjuice.shop"
TLS10 = "TLS Version 1.0 Protocol Detection"
TERRAPIN = "SSH Terrapin Prefix Truncation Weakness"


def _prev(i, title, target, status="Non-Compliant", key=None, **kw):
    d = {"id": i, "title": title, "target": target, "status": status, "final_result": None,
         "severity": "HIGH", "dedup_key": key or f"burp:{title.lower()}|target:{target.lower()}",
         "cve_list": [], "first_round": None, "retest_status": None, "history": []}
    d.update(kw)
    return d


def _cur(title, target, key=None):
    return {"title": title, "target": target, "status": "Non-Compliant", "severity": "HIGH",
            "dedup_key": key or f"burp:{title.lower()}|target:{target.lower()}", "cve_list": []}


# ── the comparison ───────────────────────────────────────────────────────────

def test_a_rejected_finding_found_again_is_not_new_and_says_why():
    prev = [_prev(1, "Reflected XSS", SHOP + "/a", status="Rejected",
                  reject_reason="False positive", review_note="input is encoded; scanner misread")]
    plan = rt.compare(prev, [_cur("Reflected XSS", SHOP + "/a")], 2)
    assert plan["new"] == []
    assert plan["counts"]["new"] == 0 and plan["counts"]["excluded"] == 1
    (ex,) = plan["excluded"]
    assert (ex["id"], ex["reason"], ex["comment"]) == (1, "False positive", "input is encoded; scanner misread")
    assert plan["updates"] == {}                         # its status is the auditor's, untouched
    assert plan["excluded_updates"][1]["history"][-1] == {
        "round": 2, "state": "found", "status": "Rejected", "date": plan["excluded_updates"][1]["history"][-1]["date"]}


def test_it_is_matched_by_place_when_the_export_names_it_differently():
    prev = [_prev(1, "Reflected XSS", SHOP + "/a", status="Out of scope", key="burp:old-id")]
    plan = rt.compare(prev, [_cur("Reflected XSS", SHOP + "/a", key="zap:new-id")], 2)
    assert plan["new"] == [] and plan["counts"]["excluded"] == 1


def test_the_same_issue_somewhere_else_is_still_new():
    prev = [_prev(1, "Reflected XSS", SHOP + "/a", status="Rejected")]
    plan = rt.compare(prev, [_cur("Reflected XSS", SHOP + "/b")], 2)
    assert len(plan["new"]) == 1 and "excluded" not in plan["counts"]


def test_a_rejected_finding_not_found_again_is_left_alone():
    prev = [_prev(1, "Reflected XSS", SHOP + "/a", status="Rejected")]
    plan = rt.compare(prev, [_cur("Other", SHOP + "/b")], 2)
    assert plan["excluded"] == [] and plan["excluded_updates"] == {} and plan["updates"] == {}


def test_an_open_finding_takes_the_match_before_a_rejected_one():
    """The same issue rejected on one row and open on another: the open one is it."""
    prev = [_prev(1, "Reflected XSS", SHOP + "/a", status="Rejected"),
            _prev(2, "Reflected XSS", SHOP + "/a", key="k2")]
    plan = rt.compare(prev, [_cur("Reflected XSS", SHOP + "/a", key="k2")], 2)
    assert plan["updates"][2]["retest_status"] == "still_open"
    assert plan["excluded"] == []


# ── through the real worker ──────────────────────────────────────────────────

def test_v2_keeps_the_v1_rejection_with_its_reason(env):
    S = env["S"]
    rid = _session(S, "retest-rejected")
    _scan("retest-rejected", [_evidence(env, rid, "v1.nessus", V1_NESSUS)])
    s = S()
    tls = s.query(Finding).filter(Finding.report_id == rid, Finding.control_name == TLS10).one()
    tls_id = tls.id
    s.close()
    audit_ep.api_update_finding(tls_id, audit_ep.UpdateFindingRequest(
        status="Rejected", reject_reason="False positive",
        comment="TLS 1.0 only on the internal admin port, accepted by the client"), object())

    _scan("retest-rejected", [_evidence(env, rid, "v2.nessus", V2_NESSUS)], retest=True)

    s = S()
    rows = s.query(Finding).filter(Finding.report_id == rid).all()
    s.close()
    tls_rows = [r for r in rows if r.control_name == TLS10]
    assert len(tls_rows) == 1, "v2 brought the rejected finding back as a new row"
    tls = tls_rows[0]
    assert tls.status == "Rejected" and tls.reject_reason == "False positive"
    assert "internal admin port" in (tls.review_note or "")
    assert json.loads(tls.retest_history)[-1]["round"] == 2
    v2 = json.loads(_report(S, rid).vapt_rounds_json)[-1]
    assert v2["round"] == 2 and v2["counts"]["excluded"] == 1
    assert v2["counts"]["new"] == 1 and any(r.control_name == TERRAPIN for r in rows)
