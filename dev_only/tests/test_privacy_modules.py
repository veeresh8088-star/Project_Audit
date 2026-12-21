# -*- coding: utf-8 -*-
"""The three DPDP modules of the APGB RFP (Annexure N), one test per requirement, through the API:

  Assessments            #212-#233
  DPIA                   #174-#184
  Privacy notice/policy  #185-#188

Each test is named after the item it proves (test_212_..., test_174_...). SQLite in a temp folder;
sign-in replaced by a chosen user (auditor aud1/aud2, admin adm, auditees ali/bob/cat).
"""
import csv
import io
import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from src.backend.api import privacy as pv
from src.backend.privacy import exports, questionnaire as qn
from src.backend.shared import paths
from src.database import db as dbmod

USERS = {"aud1": "auditor", "aud2": "auditor", "adm": "admin", "ali": "auditee", "bob": "auditee", "cat": "auditee"}
API = "/api/privacy"


@pytest.fixture
def env(tmp_path, monkeypatch):
    eng = create_engine("sqlite:///" + str(tmp_path / "pv.db"), connect_args={"check_same_thread": False})
    dbmod.Base.metadata.create_all(eng)
    S = sessionmaker(bind=eng)
    monkeypatch.setattr(pv, "SessionLocal", S)
    monkeypatch.setattr(paths, "PRIVACY_DIR", str(tmp_path / "privacy"))
    with S() as s:
        for n, r in USERS.items():
            s.add(dbmod.User(username=n, password_hash="x", role=r))
        s.commit()
    who = {"u": "aud1"}

    def auth(_r):
        if who["u"] is None:
            raise HTTPException(status_code=401, detail="Not signed in")
        return {"username": who["u"], "role": USERS[who["u"]]}
    monkeypatch.setattr(pv, "_require_auth", auth)
    app = FastAPI()
    app.include_router(pv.router, prefix="/api")
    client = TestClient(app)

    class C:
        def as_(self, name):
            who["u"] = name
            return client

        def ok(self, method, url, name="aud1", status=200, **kw):
            r = getattr(self.as_(name), method)(API + url, **kw)
            assert r.status_code == status, (r.status_code, r.text[:400])
            return r.json() if r.headers.get("content-type", "").startswith("application/json") else r

    yield C()


# ── helpers ──────────────────────────────────────────────────────────────────
def tpl(c, code):
    return next(t for t in c.ok("get", "/templates")["templates"] if t["code"] == code)


def reg(c, kind, name, **attrs):
    return c.ok("post", "/registers", json={"kind": kind, "name": name, "attrs": attrs})["id"]


ALL_TYPES = {"sections": [
    {"key": "a", "title": "About the system", "questions": [
        {"key": "has_pd", "text": "Does the system hold personal data?", "type": "yes_no",
         "options": [{"value": "yes", "label": "Yes", "weight": 10,
                      "risk": {"title": "Personal data held in the system", "category": "Data", "likelihood": 2, "impact": 3}},
                     {"value": "no", "label": "No", "weight": 0}]},
        {"key": "kind", "text": "What kind of system is it?", "type": "single", "show_if": {"question": "has_pd", "in": ["yes"]},
         "options": [{"value": "core", "label": "Core banking", "weight": 10}, {"value": "crm", "label": "CRM", "weight": 2}]},
        {"key": "chan", "text": "Which channels use it?", "type": "multi", "options": ["Branch", "Mobile app", "Internet banking"]},
    ]},
    {"key": "b", "title": "Details", "questions": [
        {"key": "desc", "text": "Describe the system", "type": "text"},
        {"key": "users", "text": "How many users?", "type": "number", "min": 0, "max": 100000},
        {"key": "golive", "text": "Go-live date", "type": "date"},
        {"key": "diagram", "text": "Upload the architecture diagram", "type": "file", "required": False},
    ]},
]}
ALL_ANSWERS = {"has_pd": "yes", "kind": "core", "chan": ["branch", "mobile_app"], "desc": "Loan origination system",
               "users": 1200, "golive": "2026-04-01"}


def custom(c, name="System privacy check", content=None, kind="assessment"):
    t = c.ok("post", "/templates", json={"name": name, "kind": kind, "content": content or ALL_TYPES})
    return c.ok("post", f"/templates/{t['id']}/publish", json={"note": "first"})


def start(c, template_id, title="Loan system", **kw):
    return c.ok("post", "/assessments", json={"template_id": template_id, "title": title, **kw})


def answer(c, aid, answers, name="aud1", status=200):
    return c.ok("post", f"/assessments/{aid}/answers", name=name, status=status, json={"answers": answers})


DPIA_ANSWERS = {
    "purpose_desc": "Assess loan eligibility from bureau and bank statement data", "ground": "consent",
    "principals": ["customers"], "data_types": ["identity", "financial", "credit"], "volume": "1l_10l",
    "methods": ["profiling", "processors"], "minimal": "yes", "retention": "partly", "accuracy": "yes", "notice": "yes",
    "harm_likelihood": "4", "harm_severity": "4", "encryption": "yes", "access_control": "yes", "breach_plan": "yes",
    "processor_contract": "yes", "rights_supported": "yes", "grievance": "yes", "withdrawal": "yes",
}


def dpia(c, title="Loan eligibility scoring", reviewers=None, links=None, recurrence="none", answers=True):
    t = tpl(c, "dpia-dpdp")
    links = links if links is not None else [reg(c, "process", f"Process for {title}")]
    d = start(c, t["id"], title, link_ids=links, reviewers=reviewers or [], recurrence=recurrence)
    if answers:
        answer(c, d["id"], DPIA_ANSWERS)
    return d


def approve_flow(c, aid, submitter="aud1", approver="aud2"):
    c.ok("post", f"/assessments/{aid}/submit", name=submitter)
    return c.ok("post", f"/assessments/{aid}/approve", name=approver)


def notes(c, name):
    return c.ok("get", "/notifications", name=name)["items"]


# ═════════════════════════════ Assessments #212-#233 ════════════════════════════
def test_212_prebuilt_templates_map_to_the_law(env):
    ts = {t["code"]: t for t in env.ok("get", "/templates")["templates"]}
    assert {"dpdp-readiness", "gdpr-readiness", "dpia-dpdp", "vendor-privacy-check"} <= set(ts)
    assert ts["dpdp-readiness"]["regulation"] == "DPDP" and ts["gdpr-readiness"]["regulation"] == "GDPR"
    assert all(ts[k]["built_in"] and ts[k]["version"] == 1 for k in ts)
    dpdp = env.ok("get", f"/templates/{ts['dpdp-readiness']['id']}")["draft"]
    refs = [q["reference"] for _, q in qn.questions(dpdp)]
    assert all(("Section" in r or "Rule" in r) for r in refs), refs         # every DPDP question cites the Act
    assert any("DPDP-23" in r and "Rule 13" in r for r in refs)
    gdpr = env.ok("get", f"/templates/{ts['gdpr-readiness']['id']}")["draft"]
    assert all("Art" in q["reference"] for _, q in qn.questions(gdpr))
    # a shipped template is read-only: copy it to change it
    env.ok("put", f"/templates/{ts['dpdp-readiness']['id']}", status=403, json={"name": "Mine"})
    copy = env.ok("post", f"/templates/{ts['dpdp-readiness']['id']}/copy", json={"name": "DPDP readiness - bank"})
    assert not copy["built_in"] and copy["version"] == 1 and copy["questions"] == ts["dpdp-readiness"]["questions"]


def test_213_import_existing_questionnaires(env):
    sheet = ("Domain,Question,Answer type,Choices,Mandatory,Clause\n"
             "Consent,Is consent recorded for every purpose?,Yes/No,,Yes,Section 6\n"
             "Consent,How is consent taken?,Dropdown,Paper; Web form; Mobile app,yes,Section 6\n"
             "Retention,How long are loan records kept (years)?,Number,,no,Section 8(7)\n")
    r = env.ok("post", "/templates/import", files={"file": ("bank_privacy_q.csv", sheet.encode(), "text/csv")},
               data={"name": "Bank privacy questionnaire"})
    assert r["version"] == 1 and r["questions"] == 3 and r["sections"] == 2
    qs = {q["text"]: q for _, q in qn.questions(r["draft"])}
    assert qs["How is consent taken?"]["type"] == "single"
    assert [o["label"] for o in qs["How is consent taken?"]["options"]] == ["Paper", "Web form", "Mobile app"]
    assert qs["How long are loan records kept (years)?"]["required"] is False
    # Excel exported from one install imports into another unchanged (rules, weights, show_if)
    src = tpl(env, "dpdp-readiness")
    xlsx = env.ok("get", f"/templates/{src['id']}/export?format=xlsx&version=1").content
    r2 = env.ok("post", "/templates/import", files={"file": ("dpdp.xlsx", xlsx, "application/octet-stream")})
    assert r2["draft"]["sections"] == env.ok("get", f"/templates/{src['id']}")["draft"]["sections"]
    bad = env.as_("aud1").post(API + "/templates/import", files={"file": ("x.pdf", b"%PDF", "application/pdf")})
    assert bad.status_code == 400 and "Excel" in bad.json()["detail"]
    assert env.as_("ali").post(API + "/templates/import", files={"file": ("q.csv", sheet.encode(), "text/csv")}).status_code == 403


def test_214_workflow_send_answer_submit_review_approve(env):
    t = custom(env)
    a = start(env, t["id"], approver="aud2", due_date="2027-01-31")
    aid = a["id"]
    assert a["status"] == "draft"
    env.ok("post", f"/assessments/{aid}/send", status=400)                     # nobody to send it to
    env.ok("put", f"/assessments/{aid}/assignments", json={"assignments": [
        {"scope": "section", "key": "a", "assignee": "ali"}, {"scope": "section", "key": "b", "assignee": "ali"}]})
    assert env.ok("post", f"/assessments/{aid}/send")["status"] == "sent"
    assert any("Please answer" in n["message"] for n in notes(env, "ali"))
    assert answer(env, aid, {"has_pd": "yes"}, name="ali")["status"] == "in_progress"
    miss = env.as_("ali").post(f"{API}/assessments/{aid}/submit")
    assert miss.status_code == 400 and "kind" in miss.json()["detail"]["missing"]
    answer(env, aid, ALL_ANSWERS, name="ali")
    d = env.ok("post", f"/assessments/{aid}/submit", name="ali")
    assert d["status"] == "submitted" and d["submitted_by"] == "ali"
    assert any("submitted by ali" in n["message"] for n in notes(env, "aud2"))
    answer(env, aid, {"desc": "changed"}, name="ali", status=409)               # locked once submitted
    assert env.ok("post", f"/assessments/{aid}/start-review", name="aud2")["status"] == "in_review"
    r = env.ok("post", f"/assessments/{aid}/return", name="aud2", json={"reason": "Give the real user count"})
    assert r["status"] == "returned"
    assert any("Give the real user count" in n["message"] for n in notes(env, "ali"))
    answer(env, aid, {"users": 1350}, name="ali")
    env.ok("post", f"/assessments/{aid}/submit", name="ali")
    done = env.ok("post", f"/assessments/{aid}/approve", name="aud2")
    assert done["status"] == "approved" and done["approved_at"]
    acts = [e["action"] for e in env.ok("get", f"/assessments/{aid}/events")["events"]]
    for x in ("created", "assigned", "sent", "answered", "submitted", "review_started", "returned", "approved", "fully_approved"):
        assert x in acts, x


def test_215_no_limit_on_assessments(env):
    t = custom(env)
    for i in range(40):
        start(env, t["id"], f"Branch {i:02d} check")
    items = env.ok("get", "/assessments?q=Branch")["items"]
    assert len(items) == 40 and env.ok("get", "/assessments")["counts"]["total"] == 40


def test_216_versions_and_audit_trail(env):
    t = custom(env)
    a = start(env, t["id"], "On version 1")
    content = json.loads(json.dumps(ALL_TYPES))
    content["sections"][1]["questions"].append({"key": "vendor", "text": "Who supports the system?", "type": "text"})
    saved = env.ok("put", f"/templates/{t['id']}", json={"content": content})
    assert saved["unpublished_changes"] and saved["version"] == 1
    v2 = env.ok("post", f"/templates/{t['id']}/publish", json={"note": "added vendor question"})
    assert v2["version"] == 2 and [v["version"] for v in v2["versions"]] == [2, 1]
    env.ok("post", f"/templates/{t['id']}/publish", status=409, json={"note": "again"})   # nothing changed
    old = env.ok("get", f"/assessments/{a['id']}")
    assert old["template"]["version"] == 1 and "vendor" not in qn.question_map(old["content"])
    b = start(env, t["id"], "On version 2")
    assert b["template"]["version"] == 2 and "vendor" in qn.question_map(b["content"])
    v1 = env.ok("get", f"/templates/{t['id']}/versions/1")
    assert "vendor" not in qn.question_map(v1["content"])
    tacts = [e["action"] for e in env.ok("get", f"/templates/{t['id']}")["events"]]
    assert tacts.count("published") == 2 and "created" in tacts and "draft_saved" in tacts
    # a completed assessment keeps a frozen copy at submission and at approval
    answer(env, a["id"], ALL_ANSWERS)
    approve_flow(env, a["id"])
    d = env.ok("get", f"/assessments/{a['id']}")
    assert [v["version"] for v in d["versions"]] == [2, 1]
    snap = env.ok("get", f"/assessments/{a['id']}/versions/1")
    assert snap["answers"]["desc"] == "Loan origination system"
    assert snap["status"] == "submitted"
    ev = env.ok("get", f"/assessments/{a['id']}/events")["events"]
    assert all(e["at"] and e["actor"] for e in ev)


def test_217_response_types(env):
    t = custom(env)
    aid = start(env, t["id"])["id"]
    d = answer(env, aid, ALL_ANSWERS)
    assert d["answers"]["chan"]["value"] == ["branch", "mobile_app"] and d["answers"]["users"]["value"] == 1200
    for bad in ({"has_pd": "maybe"}, {"kind": "erp"}, {"chan": ["fax"]}, {"users": "many"}, {"users": -1},
                {"golive": "01/04/2026"}, {"diagram": "x.png"}, {"nope": "x"}):
        answer(env, aid, bad, status=400)
    types = {q["type"] for _, q in qn.questions(d["content"])}
    assert types == set(qn.QTYPES)
    r = env.as_("aud1").post(f"{API}/assessments/{aid}/attachments", files={"file": ("arch.png", b"\x89PNG..", "image/png")},
                             data={"question_key": "diagram"})
    assert r.status_code == 200 and r.json()["progress"]["answered"] == 7


def test_218_status_and_assignment_of_items(env):
    t = custom(env)
    aid = start(env, t["id"], approver="aud2")["id"]
    d = env.ok("put", f"/assessments/{aid}/assignments", json={"assignments": [
        {"scope": "section", "key": "a", "assignee": "ali"}, {"scope": "question", "key": "desc", "assignee": "bob"},
        {"scope": "question", "key": "users", "assignee": "bob"}]})
    assert d["assignees"]["has_pd"] == ["ali"] and d["assignees"]["desc"] == ["bob"] and "golive" not in d["assignees"]
    env.ok("put", f"/assessments/{aid}/assignments", status=400,
           json={"assignments": [{"scope": "question", "key": "zzz", "assignee": "ali"}]})
    env.ok("post", f"/assessments/{aid}/send")
    answer(env, aid, {"has_pd": "no"}, name="ali")
    row = env.ok("get", "/assessments")["items"][0]
    assert row["status"] == "in_progress" and row["status_label"] == "In progress"
    assert row["progress"]["answered"] == 1 and row["progress"]["total"] == 6     # 7 less "kind", hidden by has_pd=no
    answer(env, aid, ALL_ANSWERS | {"has_pd": "no", "kind": None})
    env.ok("post", f"/assessments/{aid}/submit")
    d = env.ok("post", f"/assessments/{aid}/review-items", name="aud2", json={"keys": ["has_pd", "desc"]})
    assert d["answers"]["has_pd"]["reviewed_by"] == "aud2" and d["answers"]["users"]["reviewed_by"] is None


def test_219_custom_questionnaire_built_in_the_app(env):
    bad = json.loads(json.dumps(ALL_TYPES))
    bad["sections"][0]["questions"][1]["show_if"] = {"question": "desc", "in": ["x"]}   # a later, text question
    r = env.as_("aud1").post(API + "/templates", json={"name": "Broken", "content": bad})
    assert r.status_code == 400 and "EARLIER" in r.json()["detail"]
    t = env.ok("post", "/templates", json={"name": "Branch CCTV privacy", "description": "Cameras in branches"})
    assert t["version"] == 0 and t["questions"] == 1                               # starter question
    env.ok("post", "/assessments", status=409, json={"template_id": t["id"], "title": "Not yet"})   # not published
    env.ok("put", f"/templates/{t['id']}", json={"content": ALL_TYPES})
    t = env.ok("post", f"/templates/{t['id']}/publish", json={"note": "ready"})
    assert t["version"] == 1 and t["questions"] == 7
    assert env.as_("ali").post(API + "/templates", json={"name": "Mine"}).status_code == 403


def test_220_prefill_from_previous_assessment(env):
    t = custom(env)
    a = start(env, t["id"], "FY 2025-26")
    answer(env, a["id"], ALL_ANSWERS)
    approve_flow(env, a["id"])
    b = start(env, t["id"], "FY 2026-27", prefill_from=a["id"])
    assert {k: v["value"] for k, v in b["answers"].items()} == ALL_ANSWERS
    assert all(v["source"] == "previous" for v in b["answers"].values())
    assert b["previous_id"] == a["id"] and b["status"] == "draft"
    assert any(e["action"] == "prefilled" for e in env.ok("get", f"/assessments/{b['id']}/events")["events"])


def test_221_conditional_logic_scores_and_risks(env):
    t = custom(env)
    aid = start(env, t["id"])["id"]
    d = answer(env, aid, {"has_pd": "no"})
    assert "kind" not in d["visible"] and "kind" not in d["missing"] and d["score"] == 0
    d = answer(env, aid, {"has_pd": "yes"})
    assert "kind" in d["visible"] and "kind" in d["missing"]
    d = answer(env, aid, {"kind": "crm"})
    assert d["score"] == pytest.approx(100 * 12 / 20, abs=0.1) and d["score_level"] == "High"
    d = answer(env, aid, {"kind": "core"})
    assert d["score"] == 100 and d["score_level"] == "Critical"
    answer(env, aid, ALL_ANSWERS)
    d = env.ok("post", f"/assessments/{aid}/submit")
    assert [r["title"] for r in d["risks"]] == ["Personal data held in the system"]
    assert d["risks"][0]["inherent"] == 6 and d["risks"][0]["auto"]


def test_222_several_respondents_on_one_questionnaire(env):
    t = custom(env)
    aid = start(env, t["id"])["id"]
    env.ok("put", f"/assessments/{aid}/assignments", json={"assignments": [
        {"scope": "section", "key": "a", "assignee": "ali"}, {"scope": "section", "key": "b", "assignee": "bob"}]})
    env.ok("post", f"/assessments/{aid}/send")
    answer(env, aid, {"has_pd": "yes", "kind": "crm", "chan": ["branch"]}, name="ali")
    answer(env, aid, {"desc": "Bob's part"}, name="ali", status=403)            # someone else's question
    answer(env, aid, {"desc": "CRM for branches", "users": 40, "golive": "2025-01-10"}, name="bob")
    d = env.ok("get", f"/assessments/{aid}", name="bob")
    assert d["answers"]["has_pd"]["answered_by"] == "ali" and d["answers"]["desc"]["answered_by"] == "bob"
    assert sorted(d["permissions"]["answer"]) == ["desc", "diagram", "golive", "users"]
    assert env.as_("cat").get(f"{API}/assessments/{aid}").status_code == 403     # not a respondent
    mine = env.ok("get", "/assessments", name="bob")["items"]
    assert [i["id"] for i in mine] == [aid] and env.ok("get", "/assessments", name="cat")["items"] == []
    env.ok("post", f"/assessments/{aid}/comments", name="ali", json={"question_key": "desc", "body": "Bob, add the vendor"})
    assert any("Bob, add the vendor" in n["message"] for n in notes(env, "bob"))


def test_223_answers_trigger_further_assessments(env):
    t = tpl(env, "dpdp-readiness")
    aid = start(env, t["id"], "Retail banking DPDP readiness")["id"]
    ans = {k: "yes" for k in [f"dpdp_{i}" for i in (1, 2, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 18, 19, 20)]}
    ans.update({"uses_cm": "no", "uses_processors": "yes", "children": "no", "disability": "no", "abroad": "no", "sdf": "no"})
    answer(env, aid, ans)
    d = env.ok("post", f"/assessments/{aid}/submit")
    assert len(d["children"]) == 1 and d["children"][0]["kind"] == "vendor"
    child = env.ok("get", f"/assessments/{d['children'][0]['id']}")
    assert child["parent_id"] == aid and "Data Processor" in child["trigger_reason"] + child["template"]["name"]
    env.ok("post", f"/assessments/{aid}/return", name="aud2", json={"reason": "check again"})
    d = env.ok("post", f"/assessments/{aid}/submit")
    assert len(d["children"]) == 1                                              # not started twice
    manual = env.ok("post", f"/assessments/{aid}/trigger",
                    json={"template_id": tpl(env, "dpia-dpdp")["id"], "reason": "Profiling found in review"})
    assert manual["kind"] == "dpia" and manual["parent_id"] == aid and manual["trigger_reason"] == "Profiling found in review"


def test_224_risk_lifecycle(env):
    t = custom(env)
    aid = start(env, t["id"])["id"]
    answer(env, aid, ALL_ANSWERS)
    r = env.ok("post", f"/assessments/{aid}/submit")["risks"][0]
    assert r["status"] == "open"
    env.ok("delete", f"/risks/{r['id']}", status=409)                             # raised by an answer: close it instead
    env.ok("put", f"/risks/{r['id']}", status=400, json={"status": "closed"})     # no treatment recorded yet
    r = env.ok("put", f"/risks/{r['id']}", json={"status": "in_treatment", "mitigation": "Mask PAN in the CRM",
                                                 "owner": "aud2", "due_date": "2027-03-31"})
    assert r["status_label"] == "In treatment" and r["owner"] == "aud2"
    r = env.ok("put", f"/risks/{r['id']}", json={"residual_likelihood": 1, "residual_impact": 2})
    assert r["residual"] == 2 and r["residual_level"] == "Low"
    env.ok("put", f"/risks/{r['id']}", status=400, json={"status": "accepted"})   # acceptance needs a reason
    r = env.ok("put", f"/risks/{r['id']}", json={"status": "accepted", "acceptance_note": "Residual low; CISO accepts"})
    assert r["status"] == "accepted" and r["closed_at"]
    r = env.ok("put", f"/risks/{r['id']}", json={"status": "closed"})
    assert r["status_label"] == "Closed"
    extra = env.ok("post", f"/assessments/{aid}/risks", json={"title": "Shared admin account", "likelihood": 3, "impact": 4})
    assert extra["inherent"] == 12 and extra["inherent_level"] == "High" and not extra["auto"]
    env.ok("delete", f"/risks/{extra['id']}")
    acts = [e["action"] for e in env.ok("get", f"/assessments/{aid}/events")["events"]]
    assert acts.count("risk_updated") >= 4 and "risk_added" in acts and "risk_removed" in acts


def test_225_risk_scoring_is_configurable(env):
    cfg = env.ok("get", "/settings")["risk"]
    cfg["levels"] = [{"name": "Low", "max": 6, "color": "#22c55e"}, {"name": "Medium", "max": 14, "color": "#eab308"},
                     {"name": "High", "max": 25, "color": "#ef4444"}]
    cfg["score_levels"] = [{"name": "Acceptable", "max": 40, "color": "#22c55e"}, {"name": "Review", "max": 100, "color": "#ef4444"}]
    env.ok("put", "/settings/risk", json=cfg)
    bad = dict(cfg, levels=[{"name": "Low", "max": 6, "color": "#22c55e"}, {"name": "High", "max": 20, "color": "#ef4444"}])
    assert "end at 25" in env.ok("put", "/settings/risk", status=400, json=bad)["detail"]
    env.ok("put", "/settings/risk", name="ali", status=403, json=cfg)
    t = custom(env)
    aid = start(env, t["id"])["id"]
    d = answer(env, aid, ALL_ANSWERS | {"kind": "crm"})
    assert d["score_level"] == "Review"
    r = env.ok("post", f"/assessments/{aid}/risks", json={"title": "Weak passwords", "likelihood": 3, "impact": 4})
    assert r["inherent"] == 12 and r["inherent_level"] == "Medium"               # 12 is High under the defaults
    # the template's weights are the bank's own: a lighter weight lowers the score
    lighter = json.loads(json.dumps(ALL_TYPES))
    lighter["sections"][0]["questions"][0]["options"][0]["weight"] = 1
    t2 = custom(env, "Lighter", lighter)
    d2 = answer(env, start(env, t2["id"])["id"], ALL_ANSWERS | {"kind": "crm"})
    assert d2["score"] < d["score"]


def test_226_heat_map_and_labels(env):
    cfg = env.ok("get", "/settings")["risk"]
    cfg["likelihood_labels"] = ["Once in 10 years", "Once in 5 years", "Yearly", "Monthly", "Weekly"]
    cfg["impact_labels"] = ["Trivial", "Low", "Medium", "High", "Severe"]
    env.ok("put", "/settings/risk", json=cfg)
    t = custom(env)
    aid = start(env, t["id"])["id"]
    a = env.ok("post", f"/assessments/{aid}/risks", json={"title": "R1", "likelihood": 4, "impact": 5})
    env.ok("post", f"/assessments/{aid}/risks", json={"title": "R2", "likelihood": 4, "impact": 5})
    env.ok("post", f"/assessments/{aid}/risks", json={"title": "R3", "likelihood": 1, "impact": 2})
    env.ok("put", f"/risks/{a['id']}", json={"mitigation": "DLP", "residual_likelihood": 2, "residual_impact": 3})
    reg_ = env.ok("get", "/risks")
    assert reg_["heat_inherent"][4][3] == 2 and reg_["heat_inherent"][1][0] == 1     # [impact-1][likelihood-1]
    assert reg_["heat_residual"][4][3] == 1 and reg_["heat_residual"][2][1] == 1
    assert reg_["config"]["likelihood_labels"][4] == "Weekly" and reg_["config"]["impact_labels"][0] == "Trivial"
    assert reg_["summary"]["inherent"]["Critical"] == 2 and reg_["summary"]["residual"]["Critical"] == 1
    assert len(env.ok("get", "/risks?level=Critical")["risks"]) == 1                  # residual level counts once treated


def test_227_comments_per_question_while_reviewing(env):
    t = custom(env)
    aid = start(env, t["id"], approver="aud2")["id"]
    env.ok("put", f"/assessments/{aid}/assignments", json={"assignments": [{"scope": "section", "key": "b", "assignee": "bob"}]})
    answer(env, aid, ALL_ANSWERS)
    env.ok("post", f"/assessments/{aid}/submit")
    env.ok("post", f"/assessments/{aid}/start-review", name="aud2")
    env.ok("post", f"/assessments/{aid}/comments", name="aud2", json={"question_key": "users", "body": "Count includes vendors?"})
    env.ok("post", f"/assessments/{aid}/comments", name="bob", json={"question_key": "users", "body": "Yes, 200 of them"})
    env.ok("post", f"/assessments/{aid}/comments", name="aud2", json={"body": "Overall fine"})
    env.ok("post", f"/assessments/{aid}/comments", name="aud2", status=400, json={"question_key": "zzz", "body": "x"})
    cs = env.ok("get", f"/assessments/{aid}/comments?question_key=users", name="bob")["comments"]
    assert [c["author"] for c in cs] == ["aud2", "bob"]
    d = env.ok("get", f"/assessments/{aid}")
    assert d["comment_counts"] == {"users": 2, "_": 1}
    assert any("Count includes vendors?" in n["message"] for n in notes(env, "bob"))


def test_228_attachments(env):
    t = custom(env)
    aid = start(env, t["id"])["id"]
    env.ok("put", f"/assessments/{aid}/assignments", json={"assignments": [{"scope": "section", "key": "b", "assignee": "bob"}]})
    env.ok("post", f"/assessments/{aid}/send")
    c = env.as_("bob")
    r = c.post(f"{API}/assessments/{aid}/attachments", files={"file": ("CRM-architecture.pdf", b"%PDF-1.4 arch", "application/pdf")},
               data={"question_key": "diagram"})
    assert r.status_code == 200
    f = r.json()["attachments"][0]
    assert f["filename"] == "CRM-architecture.pdf" and f["uploaded_by"] == "bob" and f["question_key"] == "diagram"
    assert c.get(f"{API}/attachments/{f['id']}").content == b"%PDF-1.4 arch"
    assert c.post(f"{API}/assessments/{aid}/attachments", files={"file": ("run.exe", b"MZ", "application/x-msdownload")}).status_code == 400
    assert c.post(f"{API}/assessments/{aid}/attachments", files={"file": ("x.pdf", b"%PDF", "application/pdf")},
                  data={"question_key": "has_pd"}).status_code == 403            # not bob's question
    assert env.as_("cat").get(f"{API}/attachments/{f['id']}").status_code == 403
    answer(env, aid, ALL_ANSWERS)
    env.ok("post", f"/assessments/{aid}/submit")
    assert c.delete(f"{API}/attachments/{f['id']}").status_code == 409           # stays once submitted


def test_229_scheduled_assessments_reminders_escalations(env):
    t = custom(env)
    a = start(env, t["id"], "Quarterly CRM check", recurrence="quarterly", approver="aud2")
    answer(env, a["id"], ALL_ANSWERS)
    done = approve_flow(env, a["id"])
    nxt = datetime.fromisoformat(done["next_run_at"].rstrip("Z"))
    appr = datetime.fromisoformat(done["approved_at"].rstrip("Z"))
    assert 89 <= (nxt - appr).days <= 92
    assert pv.run_tick(now=nxt - timedelta(days=1))["started"] == 0
    assert pv.run_tick(now=nxt + timedelta(minutes=1))["started"] == 1
    again = env.ok("get", f"/assessments/{a['id']}")
    new = env.ok("get", f"/assessments/{again['spawned_id']}")
    assert new["previous_id"] == a["id"] and new["recurrence"] == "quarterly" and new["created_by"] == "schedule"
    assert {k: v["value"] for k, v in new["answers"].items()} == ALL_ANSWERS
    assert pv.run_tick(now=nxt + timedelta(days=1))["started"] == 0              # started once
    # reminders before the due date, escalation after it, once a day each
    today = datetime.now(timezone.utc).replace(tzinfo=None)
    soon = start(env, t["id"], "Due soon", due_date=(today + timedelta(days=2)).date().isoformat())
    late = start(env, t["id"], "Overdue", approver="aud2", due_date=(today - timedelta(days=3)).date().isoformat())
    for x in (soon, late):
        env.ok("put", f"/assessments/{x['id']}/assignments", json={"assignments": [{"scope": "section", "key": "a", "assignee": "ali"}]})
        env.ok("post", f"/assessments/{x['id']}/send")
    out = pv.run_tick(now=today)
    assert out["reminded"] == 1 and out["escalated"] == 1
    assert any("Due soon" in n["message"] and n["kind"] == "reminder" for n in notes(env, "ali"))
    assert any("Overdue" in n["message"] and n["kind"] == "escalation" for n in notes(env, "aud2"))
    assert pv.run_tick(now=today + timedelta(minutes=5)) == {"started": 0, "reminded": 0, "escalated": 0, "policy_reviews": 0}
    assert env.ok("get", "/assessments?overdue=true")["items"][0]["title"] == "Overdue"


def test_230_dashboard_sorting_and_filtering(env):
    t = custom(env)
    for title, owner in (("Zeta branch", "aud1"), ("alpha branch", "aud2"), ("Mid branch", "adm")):
        start(env, t["id"], title, owner=owner)
    d = dpia(env, "Card fraud analytics")
    answer(env, d["id"], {"methods": ["profiling"]})                              # no processor: no vendor follow-up
    env.ok("post", f"/assessments/{d['id']}/submit")
    all_ = env.ok("get", "/assessments")
    assert all_["counts"]["by_kind"] == {"assessment": 3, "dpia": 1} and all_["counts"]["by_status"]["submitted"] == 1
    titles = [i["title"] for i in env.ok("get", "/assessments?sort=title&order=asc")["items"]]
    assert titles == ["alpha branch", "Card fraud analytics", "Mid branch", "Zeta branch"]
    assert [i["title"] for i in env.ok("get", "/assessments?kind=dpia")["items"]] == ["Card fraud analytics"]
    assert [i["owner"] for i in env.ok("get", "/assessments?owner=aud2")["items"]] == ["aud2"]
    assert len(env.ok("get", "/assessments?status=draft")["items"]) == 3
    assert [i["title"] for i in env.ok("get", "/assessments?q=MID")["items"]] == ["Mid branch"]
    by_risk = env.ok("get", "/assessments?sort=open_risks&order=desc")["items"]
    assert by_risk[0]["title"] == "Card fraud analytics" and by_risk[0]["worst_open_risk"]


def test_231_export_templates(env):
    t = tpl(env, "dpia-dpdp")
    js = env.as_("aud1").get(f"{API}/templates/{t['id']}/export?format=json&version=1")
    assert js.status_code == 200 and "attachment" in js.headers["content-disposition"]
    obj = json.loads(js.content)
    assert obj["name"] == t["name"] and obj["content"]["derived_risks"][0]["key"] == "harm"
    back = env.ok("post", "/templates/import", files={"file": ("dpia.json", js.content, "application/json")})
    assert back["kind"] == "dpia" and back["draft"] == env.ok("get", f"/templates/{t['id']}")["draft"]
    x = env.ok("get", f"/templates/{t['id']}/export?format=xlsx")
    assert x.content[:2] == b"PK" and "attachment" in x.headers["content-disposition"]
    from openpyxl import load_workbook
    ws = load_workbook(io.BytesIO(x.content))["Questions"]
    assert [c.value for c in ws[1]] == qn.SHEET_COLUMNS and ws.max_row - 1 == t["questions"]


def test_232_export_assessment_pdf_csv_word(env):
    t = custom(env)
    aid = start(env, t["id"], "CRM privacy check", approver="aud2")["id"]
    answer(env, aid, ALL_ANSWERS)
    approve_flow(env, aid)
    pdf = env.ok("get", f"/assessments/{aid}/export?format=pdf").content
    assert pdf[:5] == b"%PDF-"
    import pdfplumber
    with pdfplumber.open(io.BytesIO(pdf)) as doc:
        text = "\n".join(p.extract_text() or "" for p in doc.pages)
    for needle in ("CRM privacy check", "Questions and answers", "Risk register", "Heat map - inherent risk",
                   "Audit trail", "Loan origination system", "Personal data held in the system"):
        assert needle in text, needle
    raw = env.ok("get", f"/assessments/{aid}/export?format=csv").content
    rows = list(csv.reader(io.StringIO(raw.decode("utf-8-sig"))))
    assert rows[0] == exports.CSV_COLUMNS and len(rows) == 1 + 7 + 1
    assert [r for r in rows if r[0] == "answer" and r[2] == "chan"][0][5] == "Branch; Mobile app"
    from docx import Document
    doc = Document(io.BytesIO(env.ok("get", f"/assessments/{aid}/export?format=docx").content))
    assert "CRM privacy check" in [p.text for p in doc.paragraphs]
    assert sum(1 for e in env.ok("get", f"/assessments/{aid}/events")["events"] if e["action"] == "exported") == 3


def test_233_open_api_for_assessments(env):
    spec = env.ok("get", "/openapi.json")
    paths_ = spec["paths"]
    assert spec["servers"] == [{"url": "/api"}]
    for p in ("/privacy/assessments", "/privacy/assessments/{aid}/answers", "/privacy/assessments/{aid}/submit",
              "/privacy/assessments/{aid}/export", "/privacy/templates/import", "/privacy/risks", "/privacy/policies"):
        assert p in paths_, p
    ops = sum(len(v) for v in paths_.values())
    assert ops >= 60, ops
    env.as_(None)
    assert env.as_(None).get(API + "/openapi.json").status_code == 401
    assert env.as_(None).get(API + "/assessments").status_code == 401


# ═════════════════════════════════ DPIA #174-#184 ════════════════════════════════
def test_174_guided_dpia_on_data_type_processing_and_harm(env):
    t = tpl(env, "dpia-dpdp")
    full = env.ok("get", f"/templates/{t['id']}")["draft"]
    keys = set(qn.question_map(full))
    assert {"data_types", "methods", "harm_likelihood", "harm_severity"} <= keys
    d = dpia(env)
    assert "children_consent" not in d["visible"]                                 # no children in this processing
    d2 = answer(env, d["id"], {"principals": ["customers", "children"]})
    assert "children_consent" in d2["visible"] and "children_consent" in d2["missing"]
    answer(env, d["id"], {"principals": ["customers"]})
    s = env.ok("post", f"/assessments/{d['id']}/submit")
    titles = {r["title"]: r for r in s["risks"]}
    harm = titles["Harm to Data Principals from a breach or misuse of this data"]
    assert (harm["likelihood"], harm["impact"], harm["inherent_level"]) == (4, 4, "High")
    assert len(s["risks"]) >= 3 and s["score"] is not None


def test_175_dpia_tagged_with_business_process(env):
    t = tpl(env, "dpia-dpdp")
    purpose = reg(env, "purpose", "Credit scoring")
    r = env.as_("aud1").post(API + "/assessments", json={"template_id": t["id"], "title": "No process", "link_ids": [purpose]})
    assert r.status_code == 400 and "business process" in r.json()["detail"]
    proc = reg(env, "process", "Retail loan origination", owner="Head - Retail Loans", department="Retail")
    d = start(env, t["id"], "Loan DPIA", link_ids=[proc, purpose])
    assert {(l["kind"], l["name"]) for l in d["links"]} == {("process", "Retail loan origination"), ("purpose", "Credit scoring")}
    procs = env.ok("get", "/registers?kind=process")["items"]
    assert procs[0]["attrs"]["department"] == "Retail" and procs[0]["linked"] == 1


def test_176_dpia_recommended_for_high_risk_purposes(env):
    sens = reg(env, "purpose", "KYC with Aadhaar", sensitive_data=True)
    prof = reg(env, "purpose", "Cross-sell offers", profiling=True)
    one = reg(env, "purpose", "Branch footfall", large_scale=True)
    two = reg(env, "purpose", "Chatbot", large_scale=True, new_technology=True)
    rec = {x["purpose"]: x for x in env.ok("get", "/dpia/recommendations")["items"]}
    assert rec["KYC with Aadhaar"]["state"] == "needed" and "sensitive" in rec["KYC with Aadhaar"]["reasons"][0]
    assert rec["Cross-sell offers"]["state"] == "needed" and rec["Chatbot"]["state"] == "needed"
    assert rec["Branch footfall"]["state"] == "not_needed"
    d = dpia(env, "KYC DPIA", links=[reg(env, "process", "Account opening"), sens])
    rec = {x["purpose"]: x for x in env.ok("get", "/dpia/recommendations")["items"]}
    assert rec["KYC with Aadhaar"]["state"] == "in_progress"
    approve_flow(env, d["id"])
    rec = {x["purpose"]: x for x in env.ok("get", "/dpia/recommendations")["items"]}
    assert rec["KYC with Aadhaar"]["state"] == "covered" and rec["KYC with Aadhaar"]["dpias"][0]["id"] == d["id"]
    env.ok("put", "/settings/org", json={"organisation": "Bank", "sdf": True})
    rec = {x["purpose"]: x for x in env.ok("get", "/dpia/recommendations")["items"]}
    assert rec["Branch footfall"]["state"] == "needed" and "Significant Data Fiduciary" in rec["Branch footfall"]["reasons"][-1]
    assert prof and one and two


def test_177_residual_risk_after_mitigation(env):
    d = dpia(env)
    s = env.ok("post", f"/assessments/{d['id']}/submit")
    harm = next(r for r in s["risks"] if r["category"] == "Harm to Data Principals")
    assert harm["residual"] is None and harm["inherent"] == 16
    r = env.ok("put", f"/risks/{harm['id']}", json={"mitigation": "Tokenise bureau data; quarterly access review",
                                                    "residual_likelihood": 2, "residual_impact": 3, "status": "in_treatment"})
    assert (r["residual"], r["residual_level"], r["inherent_level"]) == (6, "Medium", "High")
    full = env.ok("get", f"/assessments/{d['id']}")
    assert full["risk_summary"]["residual"]["Medium"] >= 1


def test_178_role_based_reviews_comments_approvals(env):
    d = dpia(env, reviewers=[{"username": "aud2", "role": "DPO"}, {"username": "adm", "role": "Legal"},
                             {"username": "aud1", "role": "Business owner"}])
    aid = d["id"]
    env.ok("post", f"/assessments/{aid}/submit", name="aud1")
    env.ok("post", f"/assessments/{aid}/approve", name="aud1", status=403)        # maker-checker
    env.ok("post", f"/assessments/{aid}/approve", name="cat", status=403)         # not a reviewer
    env.ok("post", f"/assessments/{aid}/start-review", name="aud2")
    env.ok("post", f"/assessments/{aid}/comments", name="aud2", json={"question_key": "retention", "body": "Which retention rule?"})
    x = env.ok("post", f"/assessments/{aid}/approve", name="aud2")
    assert x["status"] == "in_review" and x["approvals"][0]["role"] == "DPO"
    assert any("waits for your approval" in n["message"] for n in notes(env, "adm"))
    env.ok("post", f"/assessments/{aid}/approve", name="aud2", status=409)        # once each
    y = env.ok("post", f"/assessments/{aid}/approve", name="adm")
    assert y["status"] == "approved" and [a["role"] for a in y["approvals"]] == ["DPO", "Legal"]
    assert env.ok("get", f"/assessments/{aid}", name="adm")["comment_counts"]["retention"] == 1


def test_179_trace_dpias_behind_a_consented_activity(env):
    purpose = reg(env, "purpose", "Personal loan marketing", consent_ref="CNS-2026-0042", profiling=True)
    d = dpia(env, "Loan marketing DPIA", links=[reg(env, "process", "Loan marketing"), purpose])
    env.ok("put", f"/assessments/{d['id']}", json={"consent_ref": "CNS-2026-0042"})
    approve_flow(env, d["id"])
    tr = env.ok("get", f"/registers/{purpose}/trace")
    assert tr["consent_ref"] == "CNS-2026-0042"
    a = tr["assessments"][0]
    assert a["id"] == d["id"] and a["status"] == "approved" and a["residual_level"] == "High" and a["consent_ref"] == "CNS-2026-0042"


def test_180_link_pii_processors_purposes(env):
    links = [reg(env, "process", "Card issuance"), reg(env, "data_element", "PAN", category="gov_id", sensitivity="sensitive"),
             reg(env, "data_element", "Mobile number", category="contact"),
             reg(env, "processor", "Card personalisation vendor", country="India", contract_ref="CTR-77"),
             reg(env, "purpose", "Issue debit card")]
    d = dpia(env, "Card DPIA", links=links)
    assert sorted(l["kind"] for l in d["links"]) == ["data_element", "data_element", "process", "processor", "purpose"]
    env.ok("post", "/registers", status=400, json={"kind": "data_element", "name": "Xy", "attrs": {"category": "dna"}})
    d = env.ok("put", f"/assessments/{d['id']}/links", json={"register_ids": links[:2]})
    assert len(d["links"]) == 2
    t = custom(env)
    a = start(env, t["id"], "Plain assessment with links", link_ids=links[3:])
    assert {l["kind"] for l in a["links"]} == {"processor", "purpose"}


def test_181_supporting_documents(env):
    d = dpia(env)
    for name, data in (("architecture.png", b"\x89PNG\r\n"), ("Retention-policy.pdf", b"%PDF-1.7"),
                       ("Vendor-contract.docx", b"PK\x03\x04"), ("dataflow.vsdx", b"PK\x03\x04")):
        r = env.as_("aud1").post(f"{API}/assessments/{d['id']}/attachments", files={"file": (name, data, "application/octet-stream")})
        assert r.status_code == 200, r.text
    files = env.ok("get", f"/assessments/{d['id']}")["attachments"]
    assert [f["filename"] for f in files] == ["architecture.png", "Retention-policy.pdf", "Vendor-contract.docx", "dataflow.vsdx"]
    big = b"0" * (20 * 1024 * 1024 + 1)
    assert env.as_("aud1").post(f"{API}/assessments/{d['id']}/attachments", files={"file": ("big.pdf", big, "application/pdf")}).status_code == 413


def test_182_dpia_metrics(env):
    d1 = dpia(env, "DPIA one")
    s = env.ok("post", f"/assessments/{d1['id']}/submit")
    harm = next(r for r in s["risks"] if r["category"] == "Harm to Data Principals")
    env.ok("put", f"/risks/{harm['id']}", json={"mitigation": "Encrypt", "residual_likelihood": 1, "residual_impact": 4})
    env.ok("post", f"/assessments/{d1['id']}/approve", name="aud2")
    dpia(env, "DPIA two (open)")
    m = env.ok("get", "/dpia/metrics")
    assert m["dpias"] == 2 and m["by_status"] == {"approved": 1, "draft": 1}
    assert m["time_to_complete_days"]["approved"] == 1 and m["time_to_complete_days"]["average"] is not None
    assert m["top_risk_domains"][0]["domain"]
    mit = m["mitigation"]
    assert mit["treated"] == 1 and mit["avg_inherent"] == 16 and mit["avg_residual"] == 4
    assert mit["reduction_percent"] == 75.0 and mit["reduced_a_level"] == 1


def test_183_export_dpia_report_for_the_board_or_auditors(env):
    d = dpia(env, "Loan eligibility scoring", reviewers=[{"username": "aud2", "role": "DPO"}])
    approve_flow(env, d["id"])
    r = env.ok("get", f"/assessments/{d['id']}/export?format=pdf")
    assert r.content[:5] == b"%PDF-" and "DPIA-" in r.headers["content-disposition"]
    import pdfplumber
    with pdfplumber.open(io.BytesIO(r.content)) as doc:
        text = "\n".join(p.extract_text() or "" for p in doc.pages)
    for needle in ("Data Protection Impact Assessment report", "Processing covered", "Reviews and approvals", "DPO",
                   "Heat map - residual risk"):
        assert needle in text, needle
    assert env.ok("get", f"/assessments/{d['id']}/export?format=docx").content[:2] == b"PK"


def test_184_reassessment_on_change_of_processing_or_law(env):
    proc = reg(env, "process", "Loan origination")
    d = dpia(env, "Loan DPIA", links=[proc], recurrence="yearly")
    done = approve_flow(env, d["id"])
    assert done["next_run_at"]                                                     # periodic: every year
    # a change in processing flags the approved DPIA
    r = env.ok("put", f"/registers/{proc}", json={"kind": "process", "name": "Loan origination",
                                                  "description": "Now also uses an AI credit model"})
    assert r["flagged_for_review"] == 1
    x = env.ok("get", f"/assessments/{d['id']}")
    assert x["needs_review"] and "changed" in x["review_reason"]
    assert any("needs re-assessment" in n["message"] for n in notes(env, "aud1"))
    # a change in the law flags DPIAs too
    d2 = dpia(env, "Second DPIA")
    approve_flow(env, d2["id"])
    assert env.ok("post", "/dpia/flag-review", json={"reason": "DPDP Rules amended (notification of 2027)"})["flagged"] == 1
    assert env.ok("get", "/assessments?needs_review=true")["counts"]["needs_review"] == 2
    # re-assess: a new DPIA pre-filled from the last one; approving it clears the flag
    new = env.ok("post", f"/assessments/{d['id']}/reassess")
    assert new["previous_id"] == d["id"] and new["answers"]["harm_likelihood"]["value"] == "4"
    assert [l["name"] for l in new["links"]] == ["Loan origination"]
    approve_flow(env, new["id"])
    old = env.ok("get", f"/assessments/{d['id']}")
    assert not old["needs_review"] and old["review_reason"] == f"Re-assessed in #{new['id']}"


# ═════════════════════════ Privacy notice & policy #185-#188 ════════════════════════
ORG = {"organisation": "Andhra Pradesh Grameena Bank", "address": "Head Office, Kadapa", "website": "https://example.bank",
       "contact_person": "DPO Office", "contact_email": "dpo@example.bank", "contact_phone": "1800-000-000",
       "grievance_officer": "Grievance Officer", "grievance_email": "grievance@example.bank", "dpo_name": "Data Protection Officer"}


def test_185_create_manage_publish_notices_for_websites_and_apps(env):
    p = env.ok("post", "/policies", json={"title": "Privacy notice - mobile app", "template_code": "dpdp-notice",
                                          "channels": ["Website", "Mobile app"], "subscribers": ["ali"]})
    assert p["status"] == "draft" and p["versions"][0]["source"] == "template"
    assert "organisation" in p["placeholders"]                                    # profile not filled yet
    assert "{{organisation}}" in env.ok("post", f"/policies/{p['id']}/submit", status=400)["detail"]
    env.ok("put", "/settings/org", json=ORG)
    body = p["versions"][0]["body"]
    from src.backend.privacy import policies as pol
    filled = pol.fill(body, ORG)
    p = env.ok("post", f"/policies/{p['id']}/versions", json={"body": filled, "change_summary": "First version"})
    assert p["placeholders"] == [] and p["latest_version"] == 1
    env.ok("post", f"/policies/{p['id']}/submit")
    env.ok("post", f"/policies/{p['id']}/approve", status=403)                      # the author cannot approve
    env.ok("post", f"/policies/{p['id']}/approve", name="aud2")
    p = env.ok("post", f"/policies/{p['id']}/publish", name="aud2")
    assert p["status"] == "published" and p["published_version"] == 1 and p["channels"] == ["Website", "Mobile app"]
    slug = p["public_path"].rsplit("/", 1)[1]
    assert env.as_(None).get(f"{API}/public/{slug}").status_code == 404             # link off by default
    env.ok("put", f"/policies/{p['id']}", json={"public_enabled": True})
    page = env.as_(None).get(f"{API}/public/{slug}")
    assert page.status_code == 200 and "Andhra Pradesh Grameena Bank" in page.text and "<h1>" in page.text
    html = env.ok("get", f"/policies/{p['id']}/export?format=html").content.decode()
    assert "version 1" in html and "Andhra Pradesh Grameena Bank" in html
    assert env.ok("get", f"/policies/{p['id']}/export?format=pdf").content[:5] == b"%PDF-"
    assert env.ok("get", f"/policies/{p['id']}/export?format=docx").content[:2] == b"PK"
    retired = env.ok("post", f"/policies/{p['id']}/retire")
    assert retired["status"] == "retired" and env.as_(None).get(f"{API}/public/{slug}").status_code == 404


def test_186_version_history_and_change_notifications(env):
    env.ok("put", "/settings/org", json=ORG)
    p = env.ok("post", "/policies", json={"title": "Retention policy", "template_code": "retention-policy",
                                          "subscribers": ["ali", "bob"]})
    pid = p["id"]
    for step, who in (("submit", "aud1"), ("approve", "aud2"), ("publish", "aud2")):
        env.ok("post", f"/policies/{pid}/{step}", name=who, json={} if step == "publish" else None)
    v1 = env.ok("get", f"/policies/{pid}")["versions"][0]["body"]
    v2 = v1.replace("eight years", "ten years") + "\n## Change log\n\nRetention of loan files raised.\n"
    p = env.ok("post", f"/policies/{pid}/versions", name="adm", json={"body": v2, "change_summary": "Loan files kept longer"})
    assert p["latest_version"] == 2 and p["published_version"] == 1 and p["status"] == "draft"
    env.ok("post", f"/policies/{pid}/submit", name="adm")
    env.ok("post", f"/policies/{pid}/approve", name="adm", status=403)            # edited it: cannot approve
    env.ok("post", f"/policies/{pid}/approve", name="aud1")
    p = env.ok("post", f"/policies/{pid}/publish", name="aud1", json={})
    assert [(v["version"], v["status"]) for v in p["versions"]] == [(2, "published"), (1, "superseded")]
    for user in ("ali", "bob"):
        assert any("version 2 is published" in n["message"] and "Loan files kept longer" in n["message"]
                   for n in notes(env, user)), user
    df = env.ok("get", f"/policies/{pid}/diff?a=1&b=2")
    assert df["added"] >= 2 and any(b["op"] != "equal" for b in df["blocks"])
    cn = env.ok("get", f"/policies/{pid}/change-notice").content.decode()
    assert "Version 2 was published" in cn and "replaces version 1" in cn and "Change log" in cn
    acts = [e["action"] for e in p["events"]]
    assert acts.count("published") == 2 and acts.count("approved") == 2


def test_187_template_library(env):
    lib = env.ok("get", "/policy-templates")
    codes = {t["code"]: t for t in lib["templates"]}
    assert {"dpdp-notice", "privacy-policy", "retention-policy", "grievance-policy", "cookie-policy",
            "processor-addendum"} <= set(codes)
    assert "Section 5" in codes["dpdp-notice"]["body"] and "Rule 3" in codes["dpdp-notice"]["body"]
    assert all(t["kind"] in lib["kinds"] for t in lib["templates"])
    for t in lib["templates"]:
        p = env.ok("post", "/policies", json={"title": t["title"][:150], "template_code": t["code"]})
        assert p["kind"] == t["kind"] and p["versions"][0]["body"].startswith("# ")


def test_188_import_and_maintain_existing_policies(env):
    from docx import Document
    doc = Document()
    doc.add_heading("Customer Privacy Policy", level=1)
    doc.add_paragraph("We collect your name, address and account details to open and service your account.")
    doc.add_heading("Your rights", level=2)
    doc.add_paragraph("Access a summary of your personal data", style="List Bullet")
    doc.add_paragraph("Correct or erase your personal data", style="List Bullet")
    buf = io.BytesIO()
    doc.save(buf)
    p = env.ok("post", "/policies/import", files={"file": ("Customer Privacy Policy.docx", buf.getvalue(), "application/octet-stream")},
               data={"kind": "privacy_policy"})
    v = p["versions"][0]
    assert p["title"] == "Customer Privacy Policy" and v["source"] == "import" and v["source_filename"] == "Customer Privacy Policy.docx"
    assert "# Customer Privacy Policy" in v["body"] and "## Your rights" in v["body"] and "- Correct or erase" in v["body"]
    # a PDF policy too
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas
    pb = io.BytesIO()
    cv = canvas.Canvas(pb, pagesize=A4)
    cv.drawString(72, 760, "Cookie Policy of the Bank")
    cv.drawString(72, 740, "We use strictly necessary cookies only.")
    cv.save()
    q = env.ok("post", "/policies/import", files={"file": ("cookies.pdf", pb.getvalue(), "application/pdf")},
               data={"kind": "cookie_policy", "title": "Cookie policy"})
    assert "strictly necessary cookies" in q["versions"][0]["body"]
    assert env.as_("aud1").post(f"{API}/policies/import", files={"file": ("x.exe", b"MZ", "x")}).status_code == 400
    # maintained here from then on: edit, review, publish
    env.ok("post", f"/policies/{p['id']}/versions", json={"body": v["body"] + "\n## Contact\n\nWrite to the DPO.\n"})
    env.ok("post", f"/policies/{p['id']}/submit")
    env.ok("post", f"/policies/{p['id']}/approve", name="aud2")
    out = env.ok("post", f"/policies/{p['id']}/publish", name="aud2", json={})
    assert out["published_version"] == 1 and "Write to the DPO." in out["versions"][0]["body"]


# ═════════════════════════════════ access rules ══════════════════════════════════
def test_auditee_sees_only_their_own_and_cannot_manage(env):
    t = custom(env)
    aid = start(env, t["id"])["id"]
    for method, url, body in (("post", "/templates", {"name": "Mine"}), ("post", "/assessments", {"template_id": t["id"], "title": "Mine"}),
                              ("get", "/risks", None), ("get", "/dpia/metrics", None), ("post", "/policies", {"title": "Mine", "body": "x"}),
                              ("post", "/tick", None), ("get", "/users", None)):
        r = getattr(env.as_("ali"), method)(API + url, **({"json": body} if body else {}))
        assert r.status_code == 403, (url, r.status_code)
    assert env.as_("ali").get(f"{API}/assessments/{aid}").status_code == 403
    assert env.ok("get", "/assessments", name="ali")["items"] == []
