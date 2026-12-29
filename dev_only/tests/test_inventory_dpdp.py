# -*- coding: utf-8 -*-
"""Real-time inventory for DPDP (src/backend/inventory/dpdp.py): personal data, on PQC's switch.

Pinned here:
  - DPDP offers only the types personal data is read from; PQC's catalog is as before
  - a DPDP asset needs a login and keeps its filter, also when another form saves the asset
  - a DPDP discovery writes one evidence file with places, counts and masked samples, and the
    PQC scanner never judges it; PQC and DPDP do not show each other's discoveries
  - the locks and the schedule are the ones PQC has
  - the page: the switch for DPDP, the Privacy tab hidden, everything else still there
"""
import json
import re
import time
from pathlib import Path

import pytest

import src.database.db as dbmod
from src.backend.inventory import dpdp, jobs
from src.backend.inventory.profiles import profile_for
from src.backend.jobs.running import _bg_lock, _bg_running
from src.backend.privacy.discovery import detectors as det
from src.backend.privacy.discovery import sources as srcs
from dev_only.tests.test_inventory_realtime import SID, _pg_body, _report, _wait_idle, env  # noqa: F401

ROOT = Path(__file__).resolve().parents[2]
FW = "DPDP"


def _body(**kw):
    return _pg_body(**{"framework": FW, "pd_filter": {"types": ["aadhaar", "pan"], "include": ["public.customers"]}, **kw})


def _hit(label, field, high, protection, **kw):
    return dict({"type": "aadhaar", "label": label, "category": "Government ID", "high": high, "method": "values",
                 "matched": 98, "sampled": 100, "rows": 1200, "estimated": 1176, "confidence": "High",
                 "protection": protection, "sample": "XXXXXXXX1234", "minors": 0, "container": "public.customers",
                 "field": field, "kind": "Structured", "access": "", "oldest": "2012-04-01", "note": ""}, **kw)


@pytest.fixture
def lab(env, monkeypatch):  # noqa: F811
    seen = {}

    def scan(src, secret, flt, types, say=None):
        seen.update(src=src, secret=secret, flt=flt)
        say(50, "Reading public.customers")
        r = srcs.Result()
        r.findings = [_hit("Aadhaar number", "col7", True, "Plain text"),
                      _hit("PAN", "pan_enc", True, "Encrypted or hashed", sample=""),
                      _hit("Mobile number", "phone", False, "Plain text")]
        r.facts = [srcs.fact("tls", "Connection encrypted (TLS)", "off", "bad")]
        r.stats.update(containers=1, fields=9)
        return r
    monkeypatch.setattr(srcs, "scan", scan)
    monkeypatch.setattr(dpdp, "settings", lambda: (det.catalogue([]), 5))
    env["seen"] = seen
    return env


def _add(c, **kw):
    r = c.post("/api/inventory/assets", json=_body(**kw))
    assert r.status_code == 200, r.text
    return r.json()["asset"]


def _discover(c, framework=FW, ids=None):
    return c.post("/api/inventory/discover", json={"session_id": SID, "asset_ids": ids, "current_framework": framework})


def test_profiles():
    assert profile_for("DPDP") == "DPDP" and profile_for("PQC — Post-Quantum Cryptography Readiness") == "PQC"
    assert profile_for("ISO27001") is None and profile_for("VAPT") is None and profile_for("ISO42001") is None


def test_the_catalog_is_cut_for_dpdp_only(env):  # noqa: F811
    c = env["client"]
    full = c.get("/api/inventory/catalog").json()["categories"]
    assert len(full) == 14 and full == c.get("/api/inventory/catalog?framework=PQC").json()["categories"]
    cut = c.get("/api/inventory/catalog?framework=DPDP").json()["categories"]
    assert {s["code"] for x in cut for s in x["sources"]} == set(dpdp.KIND_OF)
    lin = next(s for x in cut for s in x["sources"] if s["code"] == "linux_server")
    assert next(f for f in lin["fields"] if f["key"] == "path")["required"]


@pytest.mark.parametrize("kw,needle", [
    ({"username": "", "secret": ""}, "without a login"),
    ({"source": "mssql", "database": ""}, "one database at a time"),
    ({"source": "linux_server", "path": ""}, "folder to read"),
    ({"source": "github", "url": "https://github.com/a/b", "username": None}, "Personal data is read from"),
    ({"pd_filter": {"types": []}}, "at least one kind"),
    ({"pd_filter": {"types": ["pan"], "sample_rows": "many"}}, "not a number"),
])
def test_what_a_dpdp_asset_needs(env, kw, needle):  # noqa: F811
    _report(env["S"], framework=FW)
    r = env["client"].post("/api/inventory/assets", json=_body(**kw))
    assert r.status_code == 400 and needle in r.json()["detail"]


def test_the_filter_is_kept_and_a_pqc_save_does_not_drop_it(env):  # noqa: F811
    _report(env["S"], framework=FW)
    c = env["client"]
    a = _add(c)
    assert a["pd_filter"]["types"] == ["aadhaar", "pan"] and "pd_filter" not in a["details"]
    r = c.put(f"/api/inventory/assets/{a['id']}", json=_pg_body(secret=None, details=a["details"]))
    assert r.status_code == 200 and r.json()["asset"]["pd_filter"]["include"] == ["public.customers"]


def test_discovery_writes_masked_evidence_and_its_records(lab):
    rid = _report(lab["S"], framework=FW)
    c = lab["client"]
    a = _add(c)
    assert _discover(c).json()["started"] == [a["id"]]
    _wait_idle()
    assert lab["seen"]["src"]["kind"] == "postgres" and lab["seen"]["secret"] == "S3cret!pw"
    assert lab["seen"]["flt"].types == ["aadhaar", "pan"] and lab["seen"]["flt"].include == ["public.customers"]
    d = c.get(f"/api/inventory/assets?session_id={SID}&framework=DPDP").json()["assets"][0]["discovery"]
    assert (d["status"], d["records"], d["vulnerable"], d["weak"], d["safe"]) == ("done", 3, 1, 1, 1), d
    assert d["readiness"] is None and d["controls"][0]["control"] == "DPDP-10" and d["controls"][0]["state"] == "Not met"
    rec = c.get(f"/api/inventory/records?session_id={SID}&asset_id={a['id']}&framework=DPDP").json()
    assert rec["records"][0]["word"] == "IN CLEAR TEXT" and "about 1,176 records" in rec["records"][0]["what"]
    assert "readiness" not in rec
    s = lab["S"]()
    ev = s.query(dbmod.EvidenceFile).filter(dbmod.EvidenceFile.report_id == rid).one()
    s.close()
    text = open(ev.file_path, encoding="utf-8").read()
    assert ev.filename.startswith(f"realtime_a{a['id']}_") and ev.filename.endswith("personal-data.txt")
    assert "Aadhaar number in public.customers / col7: about 1,176 records (98 of 100 sampled), stored in clear text" in text
    assert "XXXXXXXX1234" in text and "S3cret" not in text and not re.search(r"\b\d{12}\b", text)
    assert "Dates of birth were not among the personal data looked for" in text
    assert "DPDP-10 Reasonable security safeguards" in text and "Discovery check (rule-based): Not met" in text


def test_pqc_and_dpdp_do_not_show_each_others_discoveries(lab):
    _report(lab["S"], framework=FW)
    c = lab["client"]
    a = _add(c)
    _discover(c)
    _wait_idle()
    get = lambda fw: c.get("/api/inventory/assets", params={"session_id": SID, "framework": fw}).json()["assets"]  # noqa: E731
    assert get("DPDP")[0]["discovery"]["status"] == "done"
    assert get("PQC")[0]["discovery"]["status"] == "new"
    gh = c.post("/api/inventory/assets", json={"session_id": SID, "name": "repo", "source": "github",
                                               "url": "https://github.com/a/b"}).json()["asset"]
    assert [x["id"] for x in get("DPDP")] == [a["id"]] and {x["id"] for x in get("PQC")} == {a["id"], gh["id"]}


def test_a_failed_discovery_says_why(lab, monkeypatch):
    _report(lab["S"], framework=FW)
    c = lab["client"]
    _add(c)

    def scan(*a, **k):
        raise dpdp.CollectorError("The password was refused.", "login", "Type it again.")
    monkeypatch.setattr(srcs, "scan", scan)
    _discover(c)
    _wait_idle()
    d = c.get(f"/api/inventory/status?session_id={SID}&framework=DPDP").json()["assets"][0]["discovery"]
    assert d["status"] == "failed" and "refused" in d["error"] and "Type it again" in d["error"]


def test_the_locks_are_pqcs(lab):
    _report(lab["S"], framework=FW)
    c = lab["client"]
    _add(c)
    with _bg_lock:
        _bg_running.add(SID)
    assert _discover(c).status_code == 409
    assert c.post("/api/inventory/assets", json=_body(name="two")).status_code == 409


def test_a_schedule_set_before_the_first_audit_runs(lab):
    _report(lab["S"], framework="ISO27001")             # what a new session holds until an audit starts
    c = lab["client"]
    _add(c)
    r = c.put("/api/inventory/schedule", json={"session_id": SID, "mode": "schedule", "time": "02:00", "current_framework": FW})
    assert r.status_code == 200
    s = lab["S"]()
    assert s.query(dbmod.AuditReport).one().framework == FW
    s.query(dbmod.InventorySchedule).one().next_run_at = jobs._now() - jobs.timedelta(minutes=1)
    s.commit()
    s.close()
    assert jobs.scheduler_tick() == [SID]
    _wait_idle()
    assert lab["seen"]["src"]["kind"] == "postgres"


def test_a_pqc_schedule_leaves_the_sessions_framework(env):  # noqa: F811
    _report(env["S"], framework="ISO27001")
    env["client"].put("/api/inventory/schedule", json={"session_id": SID, "mode": "schedule", "current_framework": "PQC"})
    s = env["S"]()
    assert s.query(dbmod.AuditReport).one().framework == "ISO27001"
    s.close()


def test_other_frameworks_still_cannot_discover(env):  # noqa: F811
    _report(env["S"], framework="ISO27001")
    for fw in ("ISO27001", "VAPT", "ISO42001"):
        assert _discover(env["client"], fw).status_code == 400


def test_what_a_source_holds(lab, monkeypatch):
    _report(lab["S"], framework=FW)
    monkeypatch.setattr(srcs, "containers", lambda src, secret: [{"name": "public.customers", "rows": 5, "readable": True}])
    r = lab["client"].post("/api/inventory/personal-data/containers", json=_body(asset_id=None))
    assert r.status_code == 200 and r.json()["items"][0]["name"] == "public.customers"
    lab["user"]["role"] = "auditee"
    assert lab["client"].post("/api/inventory/personal-data/containers", json=_body()).status_code == 403


def test_a_pqc_mongo_assets_auth_database_is_not_read_as_data():
    a = {"type": "mongodb", "host": "h", "database": "admin", "username": "u"}
    assert dpdp.source_dict(a)["database"] == "" and dpdp.source_dict(dict(a, database="crm"))["database"] == "crm"


def test_the_page():
    app = (ROOT / "src/frontend/app.js").read_text(encoding="utf-8")
    assert "const SHOW_PRIVACY_TAB = false;" in app
    assert 'if (!SHOW_PRIVACY_TAB) tabs = tabs.filter(t => t.id !== "tab-privacy");' in app
    inv = (ROOT / "src/frontend/inventory.js").read_text(encoding="utf-8")
    assert 'f.includes("PQC") ? "PQC" : (f.includes("DPDP") ? "DPDP" : "")' in inv
    assert "window.pvOpenDataTypes" in (ROOT / "src/frontend/privacy.js").read_text(encoding="utf-8")


def test_a_discovery_report_is_never_the_customers_policy():
    from src.backend.iso.checker import classify_content_and_modality as kind
    q = "Access logging: log_statement = none. Reads of personal data are not logged. [gap]"
    f = "realtime_a16_core-banking_personal-data.txt"
    assert kind(q, "notes.txt")["content_type"] == "PROCEDURE"            # any other file: judged as before
    assert kind(q, f)["content_type"] == "SYSTEM_OUTPUT" == kind("Data must be encrypted.", f)["content_type"]
    assert kind("Data must be encrypted.", f + ", Privacy_Policy.docx")["content_type"] == "POLICY"
    assert kind("Data must be encrypted.", "realtime_a1_repo_nginx.conf")["content_type"] == "POLICY"


@pytest.mark.parametrize("with_policy", [False, True])
def test_discovery_alone_never_passes_a_control_that_needs_a_policy(with_policy):
    from types import SimpleNamespace
    from src.backend.iso.checker import post_process
    q = "Aadhaar number in public.customers / aadhaar_enc: about 300 records (300 of 300 sampled), protected: Encrypted or hashed."
    pol = "The Bank encrypts personal data at rest and in transit and reviews access every quarter."
    ch = [SimpleNamespace(id=1, filename="realtime_a1_bank_personal-data.txt", content=q, embedding=None, metadata_json=None, chunk_index=0, report_id=1)]
    if with_policy:
        ch.append(SimpleNamespace(id=2, filename="Privacy_Policy.docx", content=pol, embedding=None, metadata_json=None, chunk_index=0, report_id=1))
    f = {"control_id": "DPDP-10 Reasonable security safeguards", "status": "COMPLIANT", "final_result": "COMPLIANT",
         "evidence_quote": q, "evidence_snippet": q, "evidence_status": "FOUND", "evidence_assessment": "COMPLIANT",
         "evidence_relevance": "DIRECT", "policy_status": "FOUND", "policy_assessment": "COMPLIANT",
         "policy_finding": pol, "reasoning": "Yes, personal data is encrypted."}
    r = post_process(f, "\n".join(c.content for c in ch), None, ch)
    assert r["evidence_status"] == "FOUND"
    assert r["policy_status"] == ("FOUND" if with_policy else "NOT_FOUND")
    assert r["final_result"] == ("COMPLIANT" if with_policy else "NON_COMPLIANT")


def test_a_picked_name_is_matched_as_it_is_listed():
    from src.backend.privacy.discovery.sources import Filter
    f = Filter.of({"include": ["public.odd[1]"]})
    assert f.wanted("public.odd[1]") and not f.wanted("public.odd1")
    top = Filter.of({"include": ["(top folder)"]})
    assert top.wanted("list.csv") and not top.wanted("kyc/list.csv")
    assert Filter.of({"include": ["kyc"]}).wanted("kyc/2026/a.pdf")


def test_all_tables_is_not_cut_at_500():
    assert dpdp.clean_filter({"types": ["aadhaar"], "max_tables": 5000})["max_tables"] == 5000
