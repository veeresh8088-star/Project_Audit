# -*- coding: utf-8 -*-
"""A VAPT scan run severity by severity, and "Others" -- severities the tool set.

    pytest dev_only/tests/test_vapt_severity_runs.py -v

Clicking Run on a VAPT session asks which severities the run brings in (all
ticked). A run can be added to the version under review ("Add to v1"): what
the version holds stays as it is, and only severities -- and, in v1, files --
it does not hold yet come in. A retest compares every finding of the new file
whatever is ticked, so an unticked Medium is never closed as fixed. Audit
Records' "Others" lists the findings whose severity the tool set because the
report gave none (nmap, OCR, a CVSS score only); the reports never say so.
The rules are in src/backend/vapt/severities.py.
"""
import io
import json
import os
import re

import pytest
from docx import Document
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import src.backend.api.audit as audit_ep
import src.backend.jobs.runner as worker
from src.backend.vapt import severities as sv
from src.backend.vapt.parsers.finding_schema import Finding as ParsedFinding
from src.database.db import AuditReport, Base, EvidenceFile, Finding

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _nessus(items):
    hosts = {}
    for host, port, svc, pid, name, sev in items:
        hosts.setdefault(host, []).append(
            f'<ReportItem port="{port}" svc_name="{svc}" protocol="tcp" severity="{sev}" pluginID="{pid}" '
            f'pluginName="{name}" pluginFamily="General">'
            f"<risk_factor>{['None', 'Low', 'Medium', 'High', 'Critical'][sev]}</risk_factor>"
            f"<description>{name}.</description><solution>Fix it.</solution>"
            f"<plugin_output>{name} observed.</plugin_output></ReportItem>")
    body = "".join(f'<ReportHost name="{h}"><HostProperties><tag name="host-ip">{h}</tag></HostProperties>'
                   f'{"".join(its)}</ReportHost>' for h, its in hosts.items())
    return ('<?xml version="1.0" ?><NessusClientData_v2><Report name="scan">' + body +
            "</Report></NessusClientData_v2>").encode()


CRIT = "Apache Tomcat AJP Connector Request Injection (Ghostcat)"
HIGH = "SSL Medium Strength Cipher Suites Supported (SWEET32)"
MED = "TLS Version 1.0 Protocol Detection"
LOW = "SSH Weak MAC Algorithms Enabled"
INFO = "Nessus SYN scanner"
SMB = "SMB Signing not required"

V1 = _nessus([
    ("10.0.0.5", 8009, "ajp13", 134862, CRIT, 4),
    ("10.0.0.5", 443, "www", 42873, HIGH, 3),
    ("10.0.0.5", 443, "www", 104743, MED, 2),
    ("10.0.0.5", 22, "ssh", 71049, LOW, 1),
    ("10.0.0.5", 443, "www", 11219, INFO, 0),
])
# A second file of the same scan, uploaded before v1 is saved.
V1_MORE = _nessus([("10.0.0.6", 445, "cifs", 57608, SMB, 2)])
# The retest: Ghostcat fixed; SWEET32, TLS 1.0 and the weak MACs still there;
# two new findings, a Critical and a Medium.
NEW_CRIT = "Apache Log4j Remote Code Execution (Log4Shell)"
NEW_MED = "SSL Certificate Cannot Be Trusted"
V2 = _nessus([
    ("10.0.0.5", 443, "www", 42873, HIGH, 3),
    ("10.0.0.5", 443, "www", 104743, MED, 2),
    ("10.0.0.5", 22, "ssh", 71049, LOW, 1),
    ("10.0.0.5", 443, "www", 11219, INFO, 0),
    ("10.0.0.5", 8080, "www", 156032, NEW_CRIT, 4),
    ("10.0.0.5", 443, "www", 51192, NEW_MED, 2),
])

NMAP = """# Nmap 7.92 scan initiated Mon Jun 23 10:00:00 2025 as: nmap -sV 10.0.0.7
Nmap scan report for web03 (10.0.0.7)
Host is up (0.0010s latency).
PORT    STATE SERVICE  VERSION
21/tcp  open  ftp      vsftpd 2.3.4 (Backdoor CVE-2011-2523)
23/tcp  open  telnet   Linux telnetd
# Nmap done at Mon Jun 23 10:05:00 2025 -- 1 IP address (1 host up) scanned in 30.00 seconds
"""


@pytest.fixture
def env(tmp_path, monkeypatch):
    eng = create_engine("sqlite:///" + str(tmp_path / "sev.db"))
    Base.metadata.create_all(eng)
    S = sessionmaker(bind=eng)
    monkeypatch.setattr(worker, "SessionLocal", S)
    monkeypatch.setattr(audit_ep, "SessionLocal", S)
    monkeypatch.setattr(audit_ep, "_require_auth", lambda _r: {"username": "a", "role": "admin"})
    monkeypatch.setattr(audit_ep, "_assert_session_access", lambda *a, **k: None)
    monkeypatch.setattr(audit_ep, "log_system_event", lambda *a, **k: None)
    app = FastAPI()
    app.include_router(audit_ep.router, prefix="/api")
    return {"S": S, "client": TestClient(app), "tmp": tmp_path}


def _session(S, sid, framework="VAPT Framework Controls"):
    s = S()
    rep = AuditReport(session_id=sid, session_title=sid, framework=framework, created_by="a")
    s.add(rep)
    s.commit()
    rid = rep.id
    s.close()
    return rid


def _evidence(env, rid, name, data):
    path = env["tmp"] / name
    path.write_bytes(data)
    s = env["S"]()
    ev = EvidenceFile(report_id=rid, filename=name, file_path=str(path), is_deleted=False)
    s.add(ev)
    s.commit()
    eid = ev.id
    s.close()
    return {"id": eid, "name": name, "bytes": data}


def _scan(sid, files, **kw):
    """The worker as /audit/start runs it for a VAPT session (evidence ids on)."""
    worker._run_fast_technical_vapt_bg(
        sid, [{"name": f["name"], "bytes": f["bytes"], "text": None, "evidence_id": f["id"]} for f in files],
        set(), {}, framework=kw.pop("framework", "VAPT Framework Controls"), ai_recommendations=False,
        evidence_files=[{"id": f["id"], "name": f["name"]} for f in files], **kw)
    with worker._bg_lock:
        return worker._bg_results.pop(sid, None)


def _rows(S, rid):
    s = S()
    try:
        return s.query(Finding).filter(Finding.report_id == rid).order_by(Finding.id).all()
    finally:
        s.close()


def _by_name(S, rid):
    return {r.control_name: r for r in _rows(S, rid)}


def _rounds(S, rid):
    s = S()
    try:
        return json.loads(s.query(AuditReport).filter(AuditReport.id == rid).first().vapt_rounds_json or "[]")
    finally:
        s.close()


def _edit(S, fid, **cols):
    s = S()
    row = s.query(Finding).filter(Finding.id == fid).first()
    for k, v in cols.items():
        setattr(row, k, v)
    s.commit()
    s.close()


def _delete(S, fid):
    s = S()
    s.query(Finding).filter(Finding.id == fid).delete()
    s.commit()
    s.close()


def _save_all(S, rid):
    s = S()
    for f in s.query(Finding).filter(Finding.report_id == rid).all():
        f.is_saved_to_shakthi = True
    s.commit()
    s.close()


# ── the rules (vapt/severities.py) ───────────────────────────────────────────

def test_a_run_is_every_severity_unless_some_are_ticked():
    assert sv.chosen(None) is None
    assert sv.chosen(["Critical", "High", "Medium", "Low", "Informational", "Others"]) is None   # all = as before
    # Without Others, the tool-rated findings are left out.
    assert sv.chosen(["Critical", "High", "Medium", "Low", "Informational"]) == sv.SEVERITIES
    assert sv.chosen(["informational", "HIGH"]) == ("HIGH", "INFO")                    # report order
    with pytest.raises(ValueError, match="Tick at least one severity"):
        sv.chosen([])
    with pytest.raises(ValueError):
        sv.chosen(["Closed"])


def test_a_version_holds_what_it_scanned():
    legacy = {"round": 1, "files": ["a.nessus"], "file_ids": [7], "found": 3}
    assert sv.covered_of(legacy) == {"7": set(sv.TICKS)}, "a version from before held every severity"
    by_name = {"round": 1, "files": ["a.nessus"], "file_ids": [], "found": 3}
    assert sv.with_ids(sv.covered_of(by_name), [(7, "a.nessus")])["7"] == set(sv.TICKS)
    cov = sv.merge_covered({}, ["7"], ("CRITICAL", "HIGH"))
    assert sv.keep("High", "7", None, cov) is False                  # held already
    assert sv.keep("MEDIUM", "7", ("MEDIUM",), cov) is True
    assert sv.keep("LOW", "7", ("MEDIUM",), cov) is False            # not ticked
    assert sv.keep("INFO", "8", None, cov) is True                   # another file holds nothing yet
    assert sv.held_by_all(cov, ["7"]) == ["CRITICAL", "HIGH"]
    assert sv.anything_to_add(cov, ["7"], ("HIGH",)) is False
    assert sv.anything_to_add(cov, ["7", "8"], ("HIGH",)) is True


def test_a_finding_saved_before_is_read_by_its_tool():
    assert sv.severity_source_of(None, "Nmap") == sv.tool_rated("Nmap")
    assert sv.severity_source_of(None, "Nessus") == ""
    assert sv.severity_source_of(None, "Burp Suite", "Request ... 200 OK") == sv.OCR     # read from a screenshot
    assert sv.severity_source_of(None, "Visual OCR") == sv.OCR
    assert sv.severity_source_of("", "Nmap") == "", "an empty value is the report's (or the auditor's) own"


# ── where the severity came from ─────────────────────────────────────────────

def test_nmap_rates_nothing_so_its_findings_are_others():
    from src.backend.vapt.parsers.nmap_parser import NmapParser
    found = NmapParser().parse("scan.txt", NMAP)[0]
    assert found and all(f.severity_source == sv.tool_rated("Nmap") for f in found)


def test_a_scanners_own_severity_is_not_others():
    from src.backend.vapt.parsers.nessus_parser import NessusParser
    act, info = NessusParser().parse("v1.nessus", V1.decode())
    assert act and all(f.severity_source == "" for f in act + (info or []))


def test_testssl_console_is_others_and_its_json_is_not():
    from src.backend.vapt.parsers.tls_scan_parser import TlsScanParser as TLSScanParser
    console = ("testssl.sh 3.0.8\nStart 2025-06-23 10:00:00 -->> 10.0.0.5:443 (web01) <<--\n"
               " SSLv3      offered (NOT ok)\n")
    found = TLSScanParser().parse("t.txt", console)[0]
    assert found and all("testssl.sh's console output gives no severity" in f.severity_source for f in found)
    js = json.dumps([{"id": "SSLv3", "fqdn/ip": "web01/10.0.0.5", "port": "443", "severity": "HIGH",
                      "finding": "offered"}])
    found = TLSScanParser().parse("t.json", js)[0]
    assert found and all(f.severity_source == "" for f in found)


def test_no_severity_given_is_informational_by_the_tool():
    for raw in ("", None, "UNKNOWN"):
        f = ParsedFinding(title="x", severity=raw)
        assert f.severity == "INFO" and f.severity_source == sv.NO_SEVERITY
    assert ParsedFinding(title="x", severity="Informational").severity_source == ""


def test_a_written_row_with_only_a_cvss_score_is_others():
    from src.backend.vapt import manual_report as mr
    csv = ("Vulnerability,Severity,CVSS Score,Host / URL\n"
           "Stored XSS in comments,,7.4,https://portal.test/blog\n"
           "SQL Injection in login,High,8.8,https://portal.test/login\n").encode()
    got = {f["title"]: f for f in mr.read_report("findings.csv", csv)["findings"]}
    assert got["Stored XSS in comments"]["severity"] == "HIGH"
    assert got["Stored XSS in comments"]["severity_source"] == sv.from_cvss(7.4)
    assert got["SQL Injection in login"]["severity_source"] == ""


# ── runs by severity, through the worker ─────────────────────────────────────

def test_a_run_brings_in_only_the_ticked_severities(env):
    S = env["S"]
    rid = _session(S, "sev-1")
    f1 = _evidence(env, rid, "v1.nessus", V1)
    res = _scan("sev-1", [f1], severities=("CRITICAL", "HIGH"))
    assert res["error"] is None
    assert set(_by_name(S, rid)) == {CRIT, HIGH}
    (v1,) = _rounds(S, rid)
    assert v1["round"] == 1 and v1["found"] == 2
    assert v1["severities"] == ["CRITICAL", "HIGH"]
    assert v1["covered"] == {str(f1["id"]): ["CRITICAL", "HIGH"]}


def test_an_added_run_brings_in_the_rest_and_keeps_what_v1_holds(env):
    S = env["S"]
    rid = _session(S, "sev-2")
    f1 = _evidence(env, rid, "v1.nessus", V1)
    _scan("sev-2", [f1], severities=("CRITICAL", "HIGH"))
    rows = _by_name(S, rid)
    _edit(S, rows[CRIT].id, description="Checked by hand: AJP open to the LAN.")
    _delete(S, rows[HIGH].id)                                    # the auditor removed it from the draft

    _scan("sev-2", [f1], severities=("MEDIUM",), add_round=1)
    rows = _by_name(S, rid)
    assert set(rows) == {CRIT, MED}, "HIGH is held by v1: deleted from the draft, it does not come back"
    assert rows[CRIT].description == "Checked by hand: AJP open to the LAN."

    _scan("sev-2", [f1], add_round=1)                            # every severity ticked: only the rest comes in
    rows = _by_name(S, rid)
    assert set(rows) == {CRIT, MED, LOW, INFO}
    assert len(_rows(S, rid)) == 4, "nothing is brought in twice"
    (v1,) = _rounds(S, rid)
    assert v1["round"] == 1 and v1["found"] == 4
    assert v1["severities"] == list(sv.TICKS)
    assert all(r.retest_status is None and r.first_round is None for r in _rows(S, rid))


def test_a_new_file_is_added_to_v1_before_it_is_saved(env):
    S = env["S"]
    rid = _session(S, "sev-3")
    f1 = _evidence(env, rid, "v1.nessus", V1)
    _scan("sev-3", [f1], severities=("CRITICAL", "HIGH", "MEDIUM"))
    f2 = _evidence(env, rid, "v1_more.nessus", V1_MORE)
    _scan("sev-3", [f1, f2], severities=("CRITICAL", "HIGH", "MEDIUM"), add_round=1)
    assert set(_by_name(S, rid)) == {CRIT, HIGH, MED, SMB}
    (v1,) = _rounds(S, rid)
    assert v1["files"] == ["v1.nessus", "v1_more.nessus"] and v1["found"] == 4
    assert v1["hosts"] == ["10.0.0.5", "10.0.0.6"]


def _retested(env):
    """v1 with every severity, saved; the retest run with only Critical ticked."""
    S = env["S"]
    rid = _session(S, "sev-4")
    f1 = _evidence(env, rid, "v1.nessus", V1)
    _scan("sev-4", [f1])
    _save_all(S, rid)
    f2 = _evidence(env, rid, "v2.nessus", V2)
    _scan("sev-4", [f2], retest=True, severities=("CRITICAL",))
    return S, rid, f2


def test_a_retest_compares_every_severity_whatever_is_ticked(env):
    S, rid, _f2 = _retested(env)
    rows = _by_name(S, rid)
    got = {k: r.retest_status for k, r in rows.items()}
    assert got[MED] == "still_open" and got[LOW] == "still_open" and got[HIGH] == "still_open",         "an unticked severity found again must not read as fixed"
    assert got[CRIT] == "fixed"
    assert got[NEW_CRIT] == "new" and rows[NEW_CRIT].first_round == 2
    assert NEW_MED not in rows, "a new Medium is not brought in when only Critical is ticked"
    v1, v2 = _rounds(S, rid)
    assert v2["round"] == 2 and v2["severities"] == ["CRITICAL"] and v2["counts"]["new"] == 1


def test_a_run_added_to_a_retest_brings_in_what_it_held_back(env):
    S, rid, f2 = _retested(env)
    before = {r.control_name: (r.retest_status, r.retest_history, r.status) for r in _rows(S, rid)}
    _scan("sev-4", [f2], severities=("MEDIUM",), add_round=2)
    rows = _by_name(S, rid)
    assert rows[NEW_MED].retest_status == "new" and rows[NEW_MED].first_round == 2
    assert [h["round"] for h in json.loads(rows[NEW_MED].retest_history)] == [2]
    after = {k: (r.retest_status, r.retest_history, r.status) for k, r in rows.items() if k in before}
    assert after == before, "what v2 held is untouched"
    assert len(_rows(S, rid)) == len(before) + 1
    v1, v2 = _rounds(S, rid)
    assert v2["severities"] == ["CRITICAL", "MEDIUM"] and v2["counts"]["new"] == 2


def test_pqc_takes_the_ticks_and_no_version(env):
    """A PQC run brings in only the ticked severities (2026-11-06) and records no version: it has none."""
    S = env["S"]
    rid = _session(S, "pqc-sev", framework="PQC Framework Controls")
    f1 = _evidence(env, rid, "v1.nessus", V1)
    _scan("pqc-sev", [f1], framework="PQC Framework Controls", severities=("CRITICAL",), add_round=1)
    s = S()
    assert s.query(AuditReport).filter(AuditReport.id == rid).first().vapt_rounds_json is None
    s.close()
    rows = _rows(S, rid)
    assert all(r.severity_source is None for r in rows), "PQC rows keep the column empty"
    assert all("CRIT" in str(r.severity).upper() for r in rows), [r.severity for r in rows]


# ── the API ──────────────────────────────────────────────────────────────────

def _start(client, sid, **body):
    return client.post("/api/audit/start", json=dict({
        "session_id": sid, "selected_sls": [1], "model_choice": "x", "audit_mode": "Technical findings only",
        "current_framework": "VAPT Framework Controls", "ai_recommendations": False}, **body))


@pytest.fixture
def started(monkeypatch):
    got = []
    monkeypatch.setattr(audit_ep, "_run_fast_technical_vapt_bg", lambda *a, **k: got.append((a, k)))
    monkeypatch.setattr(audit_ep, "_run_ollama_bg", lambda *a, **k: got.append((a, k)))
    from src.backend.ai.slots import port_pool_manager
    monkeypatch.setattr(port_pool_manager, "get_capacity_snapshot", lambda *a, **k: None)
    yield got


def _wait(got, sid):
    import time
    for _ in range(50):
        if got:
            break
        time.sleep(0.1)
    with audit_ep._bg_lock:
        audit_ep._bg_running.discard(sid)
        for _keys in audit_ep._auditor_sessions.values():
            _keys.discard(sid)
    return got


def test_the_start_passes_the_choice_and_keeps_the_draft(env, started):
    S = env["S"]
    rid = _session(S, "api-1")
    f1 = _evidence(env, rid, "v1.nessus", V1)
    _scan("api-1", [f1], severities=("CRITICAL", "HIGH"))
    r = _start(env["client"], "api-1", vapt_severities=[])
    assert r.status_code == 400 and "Tick at least one severity" in r.json()["detail"]
    r = _start(env["client"], "api-1", vapt_severities=["Medium"], vapt_add=True)
    assert r.status_code == 200, r.text
    (args, kw), = _wait(started, "api-1")
    assert kw["severities"] == ("MEDIUM",) and kw["add_round"] == 1
    assert [fd.get("evidence_id") for fd in args[1]] == [f1["id"]]
    assert len(_rows(S, rid)) == 2, "an added run deletes no draft finding"


def test_a_pqc_start_only_adds_and_a_vapt_start_still_starts_over(env, started):
    """No versions in PQC (the owner, 2026-11-06: "just keep append option only"): a run keeps every
    finding the session holds, saved or not, and has no retest. A VAPT run with no choice still
    replaces its unsaved drafts, as before."""
    S = env["S"]
    pqc = _session(S, "api-pqc", framework="PQC Framework Controls")
    p1 = _evidence(env, pqc, "edge.conf", b"ssl_protocols TLSv1 TLSv1.2;\nssl_ciphers DES-CBC3-SHA;\n")
    _scan("api-pqc", [p1], framework="PQC Framework Controls")
    held = len(_rows(S, pqc))
    assert held
    r = _start(env["client"], "api-pqc", current_framework="PQC Framework Controls",
               vapt_severities=["High"], vapt_add=True)
    assert r.status_code == 200, r.text
    (args, kw), = _wait(started, "api-pqc")
    assert kw["severities"] == ("HIGH", "OTHERS") and kw["add_round"] is None and kw["retest"] is False
    assert len(_rows(S, pqc)) == held, "a PQC run deletes no draft finding"
    r = _start(env["client"], "api-pqc", current_framework="PQC Framework Controls", vapt_retest=True)
    assert r.status_code == 400 and "not a VAPT scanner session" in r.json()["detail"]
    started.clear()
    vapt = _session(S, "api-vapt")
    v1 = _evidence(env, vapt, "v1.nessus", V1)
    _scan("api-vapt", [v1])
    assert _rows(S, vapt)
    r = _start(env["client"], "api-vapt")
    assert r.status_code == 200, r.text
    _wait(started, "api-vapt")
    assert _rows(S, vapt) == [], "a VAPT start-over replaces its unsaved drafts"


def test_an_old_page_runs_as_before(env, started):
    rid = _session(env["S"], "api-2")
    _evidence(env, rid, "v1.nessus", V1)
    r = _start(env["client"], "api-2")
    assert r.status_code == 200, r.text
    (args, kw), = _wait(started, "api-2")
    assert kw["severities"] is None and kw["add_round"] is None


def test_adding_what_the_version_holds_is_refused(env, started):
    S = env["S"]
    rid = _session(S, "api-3")
    f1 = _evidence(env, rid, "v1.nessus", V1)
    _scan("api-3", [f1], severities=("CRITICAL", "HIGH"))
    r = _start(env["client"], "api-3", vapt_severities=["High"], vapt_add=True)
    assert r.status_code == 400 and "v1 already holds every severity you ticked (Critical, High)" in r.json()["detail"]
    assert not started


def test_a_saved_version_takes_no_added_run(env, started):
    """Until Save to Shakthi DB, a run can be added to v1; saved, the next scan
    is the retest compared with it (the owner's rule, 2026-10-28)."""
    S = env["S"]
    rid = _session(S, "api-saved")
    f1 = _evidence(env, rid, "v1.nessus", V1)
    _scan("api-saved", [f1], severities=("CRITICAL", "HIGH"))
    _save_all(S, rid)
    r = _start(env["client"], "api-saved", vapt_severities=["Medium"], vapt_add=True)
    assert r.status_code == 409 and "v1 is saved to Shakthi DB" in r.json()["detail"]
    assert "retest (v2)" in r.json()["detail"]
    assert not started
    info = env["client"].get("/api/audit/vapt/retest-info", params={"session_id": "api-saved"}).json()
    assert info["unsaved"] == 0 and info["held"] == ["CRITICAL", "HIGH"]


def test_others_is_its_own_tick(env):
    """Unticked, the findings whose severity the tool set stay out whatever
    level they were given; added later, they come in."""
    assert sv.category("HIGH", "") == "HIGH" and sv.category("HIGH", sv.tool_rated("Nmap")) == sv.OTHERS
    S = env["S"]
    rid = _session(S, "sev-others")
    f1 = _evidence(env, rid, "v1.nessus", V1)
    f2 = _evidence(env, rid, "web03_nmap.txt", NMAP.encode())
    _scan("sev-others", [f1, f2], severities=sv.SEVERITIES)                 # every level, not Others
    rows = _rows(S, rid)
    assert rows and not any(r.severity_source for r in rows), "no tool-rated finding without the Others tick"
    assert {r.control_name for r in rows} >= {CRIT, HIGH, MED, LOW}
    _scan("sev-others", [f1, f2], severities=(sv.OTHERS,), add_round=1)
    rows = _rows(S, rid)
    tool_rated = [r for r in rows if r.severity_source]
    assert tool_rated and all(r.source_files == "web03_nmap.txt" for r in tool_rated)    # nmap's, under Others
    assert len(rows) == len(tool_rated) + len([r for r in rows if not r.severity_source])
    (v1,) = _rounds(S, rid)
    assert v1["severities"] == list(sv.TICKS) and v1["others_tick"] is True


def test_a_version_from_before_the_others_tick_holds_it_with_all_five():
    old = {"round": 1, "covered": {"7": list(sv.SEVERITIES), "8": ["CRITICAL"]}}
    assert sv.covered_of(old) == {"7": set(sv.TICKS), "8": {"CRITICAL"}}
    new = dict(old, others_tick=True)
    assert sv.covered_of(new)["7"] == set(sv.SEVERITIES), "recorded with the tick: Others not held"


@pytest.mark.parametrize("value", ["None", "Nil", "nil", "NULL"])
def test_none_or_nil_is_informational_under_others(value):
    f = ParsedFinding(title="Open port", severity=value)
    assert (f.severity, f.severity_source) == ("INFO", sv.none_given(value))
    from src.backend.vapt.parsers import parse_tool_file
    a, i = parse_tool_file("r.json", '{"results": [{"name": "Weak password policy", "rating": "%s", '
                                     '"host": "10.0.0.1", "solution": "Enforce length."}]}' % value, framework="vapt")
    (g,) = list(a) + list(i or [])
    assert (g.severity, g.severity_source) == ("INFO", sv.none_given(value))


def test_a_written_report_row_rated_nil_is_kept_under_others():
    from src.backend.vapt import manual_report as mr
    csv = ("Vulnerability,Severity,Host\nWeak TLS ciphers,Medium,10.0.0.5:443\n"
           "Banner disclosure,Nil,10.0.0.5\nOld jQuery,,10.0.0.5\n").encode()
    got = {f["title"]: f for f in mr.read_report("t.csv", csv)["findings"]}
    assert got["Banner disclosure"]["severity_source"] == sv.none_given("Nil")
    assert got["Old jQuery"]["severity_source"] == sv.NO_SEVERITY
    assert got["Weak TLS ciphers"]["severity_source"] == ""


def test_nessus_none_stays_its_informational_level():
    """The owner's choice: Nessus's 'Risk Factor: None' is its Info level, not Others."""
    from src.backend.vapt.parsers import parse_tool_file
    a, i = parse_tool_file("s.nessus", V1.decode(), framework="vapt")
    syn = [f for f in list(a) + list(i or []) if f.title == INFO]
    assert syn and syn[0].severity == "INFO" and syn[0].severity_source == ""


def test_the_pop_up_selects_and_deselects_all():
    assert 'id="vapt-severity-select-all" onclick="setAllVaptSeverities(true)"' in HTML
    assert 'id="vapt-severity-deselect-all" onclick="setAllVaptSeverities(false)"' in HTML
    fn = _fn("setAllVaptSeverities")
    assert "cb.checked = !!on" in fn and "_syncVaptSeverityModal()" in fn      # Run follows the ticks


def test_the_page_offers_add_only_until_saved():
    box = _fn("refreshVaptRetestChoice")
    assert "const canAddSeverity = unsaved > 0 &&" in box
    assert "const canAddFiles = unsaved > 0 &&" in box


def test_iso_ignores_the_choice(env, started):
    rid = _session(env["S"], "api-iso", framework="ISO 27001")
    _evidence(env, rid, "policy.txt", b"Backup policy.")
    r = env["client"].post("/api/audit/start", json={
        "session_id": "api-iso", "selected_sls": [1], "model_choice": "x", "audit_mode": "Deep",
        "current_framework": "ISO 27001", "vapt_severities": [], "vapt_add": True})
    assert r.status_code == 200, r.text
    (args, kw), = _wait(started, "api-iso")
    assert "severities" not in kw and all("evidence_id" not in fd for fd in args[1])


def test_retest_info_says_what_the_version_holds(env):
    S = env["S"]
    rid = _session(S, "api-4")
    f1 = _evidence(env, rid, "v1.nessus", V1)
    _scan("api-4", [f1], severities=("CRITICAL", "HIGH"))
    info = env["client"].get("/api/audit/vapt/retest-info?session_id=api-4").json()
    assert info["held"] == ["CRITICAL", "HIGH"]
    assert info["rounds"][0]["severities"] == ["CRITICAL", "HIGH"]


def test_others_on_screen_and_never_in_the_report(env):
    S = env["S"]
    rid = _session(S, "others")
    f1 = _evidence(env, rid, "v1.nessus", V1)
    f2 = _evidence(env, rid, "web03.txt", NMAP.encode())
    _scan("others", [f1, f2])
    data = env["client"].get("/api/audit/findings?session_id=others&include_info=true").json()
    src = {f["control_name"]: f["severity_source"] for f in data["findings"]}
    assert src[CRIT] == "" and src[HIGH] == ""
    nmap = [v for k, v in src.items() if k not in (CRIT, HIGH, MED, LOW, INFO)]
    assert nmap and all(v == sv.tool_rated("Nmap") for v in nmap)
    r = env["client"].get("/api/audit/export/docx?session_id=others")
    assert r.status_code == 200, r.text[:300]
    d = Document(io.BytesIO(r.content))
    text = " ".join([p.text for p in d.paragraphs] + [c.text for t in d.tables for row in t.rows for c in row.cells])
    for word in ("Others", "set by the tool", "gives no severity"):
        assert word not in text, word


def test_a_new_severity_from_the_auditor_takes_it_out_of_others(env):
    S = env["S"]
    rid = _session(S, "others-2")
    f2 = _evidence(env, rid, "web03.txt", NMAP.encode())
    _scan("others-2", [f2])
    row = _rows(S, rid)[0]
    assert row.severity_source
    audit_ep.api_update_finding(row.id, audit_ep.UpdateFindingRequest(status="Non-Compliant", severity=row.severity),
                                object())
    assert _rows(S, rid)[0].severity_source, "saving the same severity keeps it in Others"
    new = "LOW" if sv.normalise(row.severity) != "LOW" else "MEDIUM"
    audit_ep.api_update_finding(row.id, audit_ep.UpdateFindingRequest(status="Non-Compliant", severity=new), object())
    assert _rows(S, rid)[0].severity_source == ""


# ── the page ─────────────────────────────────────────────────────────────────

JS = open(os.path.join(ROOT, "src", "frontend", "app.js"), encoding="utf-8").read().replace("\r\n", "\n")
HTML = open(os.path.join(ROOT, "src", "frontend", "index.html"), encoding="utf-8").read()


def _fn(name):
    m = re.search(r"\n(?:async )?function " + re.escape(name) + r"\(.*?\n\}", JS, re.S)
    assert m, name
    return m.group(0)


def test_run_asks_for_the_severities_all_ticked():
    run = _fn("triggerAuditAnalysis")
    assert "openVaptSeverityModal(_vaptRunKind, vaptRunInfo)" in run
    assert "vapt_severities: _vaptSeverities || undefined" in run and 'vapt_add: _vaptRunKind === "add"' in run
    assert run.index("openVaptSeverityModal(") < run.index("const _startBody")
    modal = _fn("openVaptSeverityModal")
    assert 'name="vapt-severity" value="${v}" checked' in modal
    assert [t[0] for t in re.findall(r'\["(\w+)", "(\w+)"\]', JS[JS.index("const VAPT_SEVERITY_TICKS"):][:200])] \
        == ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "OTHERS"]
    assert 'id="vapt-severity-modal"' in HTML and 'id="vapt-severity-confirm"' in HTML


def test_the_choice_box_offers_add_to_the_version():
    box = _fn("refreshVaptRetestChoice")
    assert 'value="add"' in box and "Add to v${lastN}" in box
    assert "canAddSeverity" in box and "canAddFiles" in box
    assert "Add to v${_addTo}" in _fn("syncRunButtonForRetest")


def test_others_is_an_extra_box_after_total():
    row = HTML[HTML.index('id="kpi-row-vapt"'):]
    row = row[:row.index('id="count-vapt-others"')]
    labels = re.findall(r'<span class="kpi-label">([^<]+)</span>', row)
    assert labels == ["Critical", "High", "Medium", "Low", "Informational", "Closed", "Total", "Others"]
    assert 'list = list.filter(f => isSeverityByTool(f) && !isFindingClosed(f));' in _fn("renderFindingsList")
    assert '"count-vapt-others": othersCount' in JS


def test_an_others_finding_is_counted_and_shown_under_others_only():
    """Not also under Informational or the level the tool gave it (the owner's rule, 2026-10-29)."""
    stats = _fn("calculateSeverityStats")
    assert stats.count("if (isSeverityByTool(f)) { othersCount++; return; }") == 2
    assert stats.index("isFindingClosed(f)") < stats.index("isSeverityByTool(f)") < stats.index("isFindingInformational(f)")
    rows = _fn("renderFindingsList")
    assert "isFindingInformational(f) && !isFindingClosed(f) && !isSeverityByTool(f)" in rows
    assert "severityBand(f.severity) === wanted && !isFindingClosed(f) && !isSeverityByTool(f)" in rows
    assert 'class="badge vapt-severity-by-tool"' in rows and ">Others</span>" in rows


def test_v1_shows_as_a_version_once_saved():
    bar = _fn("renderVaptRetestBar")
    assert "(vaptAllFindings || []).every(f => f.is_saved_to_shakthi)" in bar
    assert 'id="vapt-version-single"' in bar
