# -*- coding: utf-8 -*-
"""VAPT screenshots and hand-added vulnerabilities, through the real worker,
API and both reports.

A Word pentest report with two findings, each proved by screenshots with
captions, is scanned. Expected: each finding keeps its own screenshots with the
report's captions; the card is told about them (never where they are on
disk) and can fetch each; the auditor adds one more with a description and
removes it; a vulnerability added by hand gets the scanned template; both
reports print the screenshots, captioned, under the proof of concept.
"""
import io
import re

import pytest
from docx import Document
from fastapi import FastAPI
from fastapi.testclient import TestClient
from PIL import Image
from pypdf import PdfReader
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import src.backend.api.audit as audit_ep
import src.backend.jobs.runner as worker
from src.database.db import AuditReport, Base, EvidenceFile, Finding

from dev_only.tests.test_vapt_snapshots import SQLI, XSS, make_docx


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)                       # screenshots go under ./data/evidence
    eng = create_engine("sqlite:///" + str(tmp_path / "snap.db"))
    Base.metadata.create_all(eng)
    S = sessionmaker(bind=eng)
    monkeypatch.setattr(worker, "SessionLocal", S)
    monkeypatch.setattr(audit_ep, "SessionLocal", S)
    monkeypatch.setattr(audit_ep, "_require_auth", lambda _r: {"username": "lead.auditor", "role": "admin"})
    monkeypatch.setattr(audit_ep, "_assert_session_access", lambda *a, **k: None)
    monkeypatch.setattr(audit_ep, "log_system_event", lambda *a, **k: None)
    app = FastAPI()
    app.include_router(audit_ep.router, prefix="/api")
    s = S()
    rep = AuditReport(session_id="vapt-snap", session_title="snap", framework="VAPT Framework Controls", created_by="a")
    s.add(rep)
    s.flush()
    data = make_docx()
    path = tmp_path / "pentest_report.docx"
    path.write_bytes(data)
    s.add(EvidenceFile(report_id=rep.id, filename="pentest_report.docx", file_path=str(path), is_deleted=False))
    s.commit()
    rid = rep.id
    s.close()
    worker._run_fast_technical_vapt_bg("vapt-snap", [{"name": "pentest_report.docx", "bytes": data, "text": None}],
                                       set(), {}, framework="VAPT Framework Controls", ai_recommendations=False)
    with worker._bg_lock:
        worker._bg_results.pop("vapt-snap", None)
    return {"S": S, "client": TestClient(app), "rid": rid, "tmp": tmp_path}


def _by_title(env):
    out = {}
    for f in env["client"].get("/api/audit/findings?session_id=vapt-snap&include_info=true").json()["findings"]:
        name = f.get("control_name") or f.get("title") or ""
        for t in (XSS, SQLI):
            if t.lower() in name.lower():
                out[t] = f
    return out


def test_each_finding_keeps_its_report_screenshots_with_captions(env):
    got = _by_title(env)
    assert set(got) == {XSS, SQLI}
    assert [s["description"] for s in got[XSS]["poc_snapshots"]] == [
        "Alert box after injecting <script>alert(1)</script> in q"]
    assert [s["description"] for s in got[SQLI]["poc_snapshots"]] == [
        "Login bypassed with ' OR 1=1--", "Users table dumped with UNION SELECT"]
    snap = got[XSS]["poc_snapshots"][0]
    assert snap["source"] == "report" and snap["source_file"] == "pentest_report.docx"
    assert "file" not in snap and "path" not in snap, "the page is told where the file is on disk"


def test_the_card_can_fetch_each_screenshot(env):
    f = _by_title(env)[XSS]
    r = env["client"].get(f"/api/audit/findings/{f['id']}/snapshots/{f['poc_snapshots'][0]['id']}")
    assert r.status_code == 200 and r.content[:4] == b"\x89PNG"
    assert env["client"].get(f"/api/audit/findings/{f['id']}/snapshots/nope").status_code == 404


def test_the_auditor_adds_a_screenshot_with_a_description_and_removes_it(env):
    f = _by_title(env)[XSS]
    buf = io.BytesIO()
    Image.new("RGB", (500, 300), (5, 5, 5)).save(buf, "BMP")
    r = env["client"].post(f"/api/audit/findings/{f['id']}/snapshots",
                           files={"file": ("payload.bmp", buf.getvalue(), "image/bmp")},
                           data={"description": "Payload in the response, Burp repeater"})
    assert r.status_code == 200, r.text
    added = r.json()["snapshot"]
    assert (added["source"], added["added_by"], added["description"]) == (
        "auditor", "lead.auditor", "Payload in the response, Burp repeater")
    img = env["client"].get(f"/api/audit/findings/{f['id']}/snapshots/{added['id']}")
    assert img.content[:4] == b"\x89PNG", "a BMP is stored as PNG"
    assert len(_by_title(env)[XSS]["poc_snapshots"]) == 2

    assert env["client"].delete(f"/api/audit/findings/{f['id']}/snapshots/{added['id']}").status_code == 200
    assert len(_by_title(env)[XSS]["poc_snapshots"]) == 1
    assert not list((env["tmp"] / "data" / "evidence").rglob(f"*{added['id']}*")), "the file was left on disk"


def test_a_file_that_is_not_an_image_is_refused(env):
    f = _by_title(env)[XSS]
    r = env["client"].post(f"/api/audit/findings/{f['id']}/snapshots",
                           files={"file": ("notes.txt", b"hello", "text/plain")})
    assert r.status_code == 400


def test_a_vulnerability_added_by_hand_gets_the_scanned_template(env):
    r = env["client"].post("/api/audit/findings/manual", json={
        "session_id": "vapt-snap", "title": "Stored cross-site scripting in comments", "severity": "High",
        "target": "https://shop.test/blog/comment", "severity_score": 8.1, "cve_refs": "CWE-79",
        "description": "Comments are stored and rendered without encoding.",
        "proof_of_concept": "POST /blog/comment\ncomment=<script>alert(document.cookie)</script>",
        "recommendation": "Encode output.", "remediation_actionable": ""})
    assert r.status_code == 200, r.text
    s = env["S"]()
    row = s.get(Finding, r.json()["finding_id"])
    s.close()
    assert row.control_id.startswith("VAPT-") and row.category and row.cia_impact
    assert row.severity == "HIGH" and row.severity_score == 8.1 and row.cve_refs == "CWE-79"
    assert row.remediation_actionable, "developer steps are worked out as for a scanned finding"
    assert "<script>alert(document.cookie)</script>" in row.evidence_snippet
    assert row.status == "Non-Compliant" and row.source_tool == "Manual entry" and row.verified_by == "lead.auditor"


def test_a_vulnerability_needs_a_title_a_severity_and_a_vapt_session(env):
    c = env["client"]
    assert c.post("/api/audit/findings/manual", json={"session_id": "vapt-snap", "title": "", "severity": "High"}).status_code == 400
    assert c.post("/api/audit/findings/manual", json={"session_id": "vapt-snap", "title": "Thing", "severity": "Severe"}).status_code == 400
    s = env["S"]()
    s.add(AuditReport(session_id="iso-x", session_title="iso", framework="ISO 27001", created_by="a"))
    s.commit()
    s.close()
    assert c.post("/api/audit/findings/manual", json={"session_id": "iso-x", "title": "Thing", "severity": "High"}).status_code == 400


def test_the_word_report_prints_the_screenshots_captioned_under_the_proof(env):
    r = env["client"].get("/api/audit/export/docx?session_id=vapt-snap")
    assert r.status_code == 200, r.text[:300]
    doc = Document(io.BytesIO(r.content))
    text = "\n".join(p.text for p in doc.paragraphs)
    assert "Figure 1: Alert box after injecting <script>alert(1)</script> in q" in text
    assert "Figure 1: Login bypassed with ' OR 1=1--" in text
    assert "Figure 2: Users table dumped with UNION SELECT" in text
    assert "Figure 1: Figure" not in text, "the report's own number was kept"
    assert len(doc.inline_shapes) >= 3


def test_the_pdf_report_prints_them_too(env):
    r = env["client"].get("/api/audit/export/pdf?session_id=vapt-snap")
    assert r.status_code == 200, r.text[:300]
    reader = PdfReader(io.BytesIO(r.content))
    text = "\n".join(p.extract_text() or "" for p in reader.pages)
    assert "Proof of Concept Screenshots" in text
    assert re.search(r"Figure 1: Alert box after injecting", text)
    images = sum(len(p.images) for p in reader.pages)
    assert images >= 3


# ── a screenshot's description, edited by the auditor ───────────────────────

def test_the_auditor_edits_a_screenshots_description_and_both_reports_print_it(env):
    c = env["client"]
    f = _by_title(env)[SQLI]
    first, second = f["poc_snapshots"]
    r = c.put(f"/api/audit/findings/{f['id']}/snapshots/{first['id']}",
              json={"description": "Admin login bypassed with ' OR 1=1-- (edited)"})
    assert r.status_code == 200, r.text
    after = _by_title(env)[SQLI]["poc_snapshots"]
    assert [s["description"] for s in after] == ["Admin login bypassed with ' OR 1=1-- (edited)",
                                                 "Users table dumped with UNION SELECT"]
    # Optional: cleared, the report gives it the standard caption.
    assert c.put(f"/api/audit/findings/{f['id']}/snapshots/{second['id']}", json={"description": ""}).status_code == 200
    assert _by_title(env)[SQLI]["poc_snapshots"][1]["description"] == ""
    docx_text = "\n".join(p.text for p in Document(io.BytesIO(c.get("/api/audit/export/docx?session_id=vapt-snap").content)).paragraphs)
    assert "Figure 1: Admin login bypassed with ' OR 1=1-- (edited)" in docx_text
    assert "Figure 2: Proof of concept screenshot" in docx_text and "Users table dumped" not in docx_text
    pdf_text = "\n".join(p.extract_text() or "" for p in PdfReader(io.BytesIO(c.get("/api/audit/export/pdf?session_id=vapt-snap").content)).pages)
    assert "Admin login bypassed" in pdf_text


def test_a_description_for_a_screenshot_that_is_not_there_is_refused(env):
    c = env["client"]
    f = _by_title(env)[XSS]
    assert c.put(f"/api/audit/findings/{f['id']}/snapshots/nope", json={"description": "x"}).status_code == 404
    # This finding was read from a report, not from a scan image: it has no "source".
    assert c.put(f"/api/audit/findings/{f['id']}/snapshots/source", json={"description": "x"}).status_code == 404
    assert c.put(f"/api/audit/findings/{f['id']}/snapshots/{f['poc_snapshots'][0]['id']}",
                 json={"description": "y" * 501}).status_code == 400


def test_the_scan_image_a_finding_was_read_from_can_be_described(env, tmp_path):
    """A finding read from a screenshot: its scan image is the evidence file,
    not a stored copy, and its description is kept beside the stored ones."""
    c, S = env["client"], env["S"]
    f = _by_title(env)[XSS]
    shot = tmp_path / "shot_burp_xss.png"
    Image.new("RGB", (400, 240), (20, 20, 20)).save(shot, "PNG")
    s = S()
    s.add(EvidenceFile(report_id=env["rid"], filename="shot_burp_xss.png", file_path=str(shot), is_deleted=False))
    row = s.get(Finding, f["id"])
    row.source_files = "shot_burp_xss.png"
    s.commit()
    s.close()
    snaps = _by_title(env)[XSS]["poc_snapshots"]
    assert snaps[0]["id"] == "source" and snaps[0]["description"] == ""
    assert c.put(f"/api/audit/findings/{f['id']}/snapshots/source",
                 json={"description": "Stored XSS fired in the profile page"}).status_code == 200
    snaps = _by_title(env)[XSS]["poc_snapshots"]
    assert [s["id"] for s in snaps].count("source") == 1, "the description is not a second screenshot"
    assert snaps[0]["description"] == "Stored XSS fired in the profile page"
    assert len(snaps) == 2                                       # the scan image and the report's one
    s = S()
    assert '"kind": "caption"' in s.get(Finding, f["id"]).poc_snapshots
    s.close()
    assert c.delete(f"/api/audit/findings/{f['id']}/snapshots/source").status_code == 400
    docx_text = "\n".join(p.text for p in Document(io.BytesIO(c.get("/api/audit/export/docx?session_id=vapt-snap").content)).paragraphs)
    assert "Figure 1: Stored XSS fired in the profile page" in docx_text
    pdf_text = "\n".join(p.extract_text() or "" for p in PdfReader(io.BytesIO(c.get("/api/audit/export/pdf?session_id=vapt-snap").content)).pages)
    assert "Stored XSS fired in the profile page" in pdf_text
