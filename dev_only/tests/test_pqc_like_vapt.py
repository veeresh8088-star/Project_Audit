# -*- coding: utf-8 -*-
"""A PQC session's Audit Records have what a VAPT session's have (the owner, 2026-11-06).

"this i need same as vapt all options ... i dont want other and informational are
pqc ready means compliant". So, through the real worker, API and exports:

  - no scan versions and no retest ("dont want v1 v2 versioning ... just keep append option
    only"): every run only adds what the session does not hold yet, and keeps the rest
  - a run can be limited by severity
  - a screenshot on a finding, in its reports too
  - Open / Compliant / Closed in the Modify dialog, followed by its quantum status
  - no "Others", and INFO is stored as ever but reads Compliant
  - no findings by hand ("i dont want these in pqc"): Add vulnerability, Import manual
    findings and the Template stay VAPT's

What a VAPT session does is pinned by the test_vapt_* files; the end of this file
pins that the PQC wording stays out of it.
"""
import io
import os
import re

import pytest
from docx import Document
from fastapi import FastAPI
from fastapi.testclient import TestClient
from openpyxl import Workbook
from pypdf import PdfReader
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import src.backend.api.audit as audit_ep
import src.backend.jobs.runner as worker
from src.backend.vapt import severities as sv
from src.database.db import AuditReport, Base, EvidenceFile, Finding

PQC = "PQC Framework Controls"
SID = "pqc-like-vapt"
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# RSA 2048 and a classical group; AES-256-GCM is safe. Fixed: ML-KEM hybrid, no RSA key exchange.
V1 = (b"# Edge\nssl_protocols TLSv1.2 TLSv1.3;\n"
      b"ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:AES256-SHA;\n"
      b"ssl_ecdh_curve secp384r1;\n"
      b"ssl_certificate_key /etc/nginx/rsa2048.key;\n")
V2 = (b"# Edge\nssl_protocols TLSv1.3;\n"
      b"ssl_ciphers TLS_AES_256_GCM_SHA384;\n"
      b"ssl_ecdh_curve X25519MLKEM768;\n")
OTHER = b"# Other\nssl_protocols TLSv1.2;\nssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;\n"


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    eng = create_engine("sqlite:///" + str(tmp_path / "pqc.db"))
    Base.metadata.create_all(eng)
    S = sessionmaker(bind=eng)
    monkeypatch.setattr(worker, "SessionLocal", S)
    monkeypatch.setattr(audit_ep, "SessionLocal", S)
    monkeypatch.setattr(audit_ep, "_require_auth", lambda _r: {"username": "a", "role": "admin"})
    monkeypatch.setattr(audit_ep, "_assert_session_access", lambda *a, **k: None)
    monkeypatch.setattr(audit_ep, "log_system_event", lambda *a, **k: None)
    monkeypatch.setattr(audit_ep, "_bg_extract_and_chunk", lambda *a, **k: None)
    app = FastAPI()
    app.include_router(audit_ep.router, prefix="/api")
    s = S()
    s.add(AuditReport(session_id=SID, session_title=SID, framework=PQC, created_by="a", status="Draft"))
    s.commit()
    rid = s.query(AuditReport).filter(AuditReport.session_id == SID).first().id
    s.close()
    return {"S": S, "client": TestClient(app), "tmp": tmp_path, "rid": rid}


def _upload(env, name, data):
    r = env["client"].post("/api/audit/upload", data={"session_id": SID},
                           files=[("files", (name, data, "text/plain"))])
    assert r.status_code == 200, r.text
    s = env["S"]()
    row = (s.query(EvidenceFile).filter(EvidenceFile.report_id == env["rid"], EvidenceFile.filename == name,
                                        (EvidenceFile.is_deleted == False) | (EvidenceFile.is_deleted.is_(None)))  # noqa: E712
           .order_by(EvidenceFile.id.desc()).first())
    s.close()
    return {"id": row.id, "name": name, "bytes": data}


def _scan(files, **kw):
    worker._run_fast_technical_vapt_bg(
        SID, [{"name": f["name"], "bytes": f["bytes"], "text": None, "evidence_id": f["id"]} for f in files], set(), {},
        framework=PQC, ai_recommendations=False,
        evidence_files=[{"id": f["id"], "name": f["name"]} for f in files], **kw)
    with worker._bg_lock:
        return worker._bg_results.pop(SID, None)


def _rows(env):
    s = env["S"]()
    try:
        return s.query(Finding).filter(Finding.report_id == env["rid"]).all()
    finally:
        s.close()


def _by_algo(env):
    return {r.control_name.split(": ", 1)[-1]: r for r in _rows(env)}


def _api(env):
    return env["client"].get(f"/api/audit/findings?session_id={SID}&include_info=true").json()


def _save_all(env):
    s = env["S"]()
    for r in s.query(Finding).filter(Finding.report_id == env["rid"]).all():
        r.is_saved_to_shakthi = True
    s.commit()
    s.close()


def _pdf(env, extra=""):
    r = env["client"].get(f"/api/audit/export/pdf?session_id={SID}{extra}")
    assert r.status_code == 200, r.text
    return "\n".join(p.extract_text() or "" for p in PdfReader(io.BytesIO(r.content)).pages)


def _docx(env, extra=""):
    r = env["client"].get(f"/api/audit/export/docx?session_id={SID}{extra}")
    assert r.status_code == 200, r.text
    d = Document(io.BytesIO(r.content))
    return "\n".join(p.text for p in d.paragraphs) + "\n" + "\n".join(
        c.text for t in d.tables for row in t.rows for c in row.cells)


# ── What the page reads; no versions ──────────────────────────────────────────

def test_a_pqc_scan_has_no_version_and_the_api_carries_what_the_card_reads(env):
    f = _upload(env, "nginx_edge.conf", V1)
    _scan([f])
    data = _api(env)
    assert data["vapt_rounds"] == []
    s = env["S"]()
    assert s.get(AuditReport, env["rid"]).vapt_rounds_json is None
    s.close()
    safe = [x for x in data["findings"] if x["quantum_status"] == "SAFE"]
    assert safe, "a quantum-safe finding is listed"
    assert all(x["severity"] == "INFO" and x["status"] == "Informational" for x in safe), "stored as ever"
    row = data["findings"][0]
    assert {"poc_snapshots", "target", "source_tool"} <= set(row)
    assert row["severity_source"] == "", "a PQC session has no Others"
    assert all(not (r.severity_source or "") for r in _rows(env))
    assert all(r.retest_status is None and r.first_round is None for r in _rows(env))


def test_a_pqc_ready_finding_is_no_failure(env):
    """A lead auditor's reading: AES-256-GCM is not an OWASP "Cryptographic Failure", and nothing attacks
    it -- its card and its report say where it is (Exposure), not an attack vector or a threat."""
    f = _upload(env, "nginx_edge.conf", V1)
    _scan([f])
    rows = _api(env)["findings"]
    safe = [x for x in rows if x["quantum_status"] == "SAFE"]
    vuln = [x for x in rows if x["quantum_status"] == "VULNERABLE"]
    assert safe and vuln
    assert all(x["owasp_category"] == "" and x["owasp_2025"] == "" for x in safe)
    assert all(x["owasp_category"].startswith("A02:2021") and x["owasp_2025"] for x in vuln)
    _save_all(env)
    word = _docx(env)
    assert "Not applicable (PQC-ready)" in word and "A02:2021" in word
    js = open(os.path.join(REPO, "src", "frontend", "app.js"), encoding="utf-8").read()
    card = js[js.index("const _pqcReady = isPqc && (_quantumStatus === \"SAFE\" || isPqcCompliant(f));"):]
    assert '${_pqcReady ? "" : `' in card and "${(f.owasp_2025 && !_pqcReady) ? `" in card
    assert "${(_riskCategory && !_pqcReady) ? `" in card
    assert '${_pqcReady ? "Exposure" : "Attack Vector"}:' in card and "const hndlLabel = _pqcReady ? \"\"" in card


def test_the_run_info_offers_no_versions(env):
    """What the page asks before a run: a PQC session, findings held, and no versions to offer."""
    f = _upload(env, "nginx_edge.conf", V1)
    _scan([f], severities=sv.chosen(["HIGH", "MEDIUM"], pqc=True))
    info = env["client"].get(f"/api/audit/vapt/retest-info?session_id={SID}").json()
    assert info == {"vapt": True, "pqc": True, "has_findings": True, "rounds": [], "next_round": 1,
                    "new_files": [], "held": [], "unsaved": 0}


def test_the_readers_count_each_file_by_severity_before_the_scan(env):
    _upload(env, "nginx_edge.conf", V1)
    got = env["client"].get(f"/api/audit/vapt/readers?session_id={SID}").json()
    assert got["vapt"] is True and got["pqc"] is True
    f = got["files"][0]
    assert f["reader"] == "PQC scanner" and f["kind"] == "tool" and not f["ocr"]
    assert sum(got["counts"].values()) > 0 and got["counts"][sv.OTHERS] == 0
    _scan([{"id": f["id"], "name": f["name"], "bytes": V1}])
    # The counts are what the scan then holds.
    held = {}
    for r in _rows(env):
        held[r.severity] = held.get(r.severity, 0) + 1
    assert {k: v for k, v in got["counts"].items() if v} == held


# ── Runs only add ─────────────────────────────────────────────────────────────

def test_a_run_adds_and_leaves_what_the_session_holds(env):
    """Compliant only, then every tick: the rest comes in, nothing twice, the first rows untouched."""
    f = _upload(env, "nginx_edge.conf", V1)
    _scan([f], severities=sv.chosen(["INFO"], pqc=True))
    first = {r.dedup_key: r.id for r in _rows(env)}
    assert first and {r.severity for r in _rows(env)} == {"INFO"}
    _scan([f])
    rows = _rows(env)
    assert len(rows) == len({r.dedup_key for r in rows}), "nothing twice"
    assert {r.dedup_key: r.id for r in rows if r.dedup_key in first} == first, "what it held stays as it was"
    assert {r.severity for r in rows} > {"INFO"}
    assert _api(env)["vapt_rounds"] == []


def test_chosen_for_a_pqc_session():
    assert sv.chosen(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"], pqc=True) is None, "all five are all"
    assert sv.chosen(["HIGH"], pqc=True) == ("HIGH", sv.OTHERS)
    with pytest.raises(ValueError, match="Compliant"):
        sv.chosen([], pqc=True)
    assert sv.names(("HIGH", "INFO", sv.OTHERS), pqc=True) == "High, Compliant"
    # A VAPT session keeps its six ticks and its words.
    assert sv.chosen(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]) == ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
    assert sv.names(("HIGH", "INFO", sv.OTHERS)) == "High, Informational, Others"


# ── A changed file adds what is new ───────────────────────────────────────────

def test_a_changed_config_adds_what_is_new(env):
    """No retest: a run closes nothing. What the changed file no longer has stays until the auditor
    closes it (Modify -> Closed); what it has now comes in."""
    v1 = _upload(env, "nginx_edge.conf", V1)
    _scan([v1])
    before = {r.dedup_key for r in _rows(env)}
    _save_all(env)
    v2 = _upload(env, "nginx_edge.conf", V2)
    assert v2["id"] == v1["id"], "the same file, read again"
    _scan([v2])
    rows = _rows(env)
    assert before <= {r.dedup_key for r in rows}, "what it held stays"
    new = [r for r in rows if r.dedup_key not in before]
    assert any("X25519MLKEM768" in r.control_name and r.quantum_status == "SAFE" for r in new), [r.control_name for r in new]
    assert all(r.status != "Closed" for r in rows), "a run closes nothing"
    assert all(r.retest_status is None for r in rows) and _api(env)["vapt_rounds"] == []


# ── Findings by hand stay VAPT's ─────────────────────────────────────────────

def _row(env, title, severity="HIGH", quantum="VULNERABLE", status="Non-Compliant", target="nginx_edge.conf"):
    """A finding as a scan saves it."""
    s = env["S"]()
    row = Finding(report_id=env["rid"], control_id="PQC-2", control_name=title, severity=severity, status=status,
                  quantum_status=quantum, asset_name=target, target=target, source_tool="PQC-Scan",
                  source_files=target, description="d", evidence_snippet="e", recommendation="r",
                  business_priority="HIGH")
    s.add(row)
    s.commit()
    fid = row.id
    s.close()
    return fid


def test_findings_by_hand_are_not_for_a_pqc_session(env):
    """The owner: "i dont want these in pqc". Refused by the server as well as hidden on the page."""
    r = env["client"].post("/api/audit/findings/manual", json={
        "session_id": SID, "title": "RSA-2048 key on the payment HSM", "severity": "High",
        "target": "hsm01.bank.local", "description": "The HSM signs with RSA-2048."})
    assert r.status_code == 400 and "VAPT" in r.json()["detail"]
    wb = Workbook()
    wb.active.append(["Vulnerability", "Severity"])
    wb.active.append(["DES in the legacy batch job", "High"])
    buf = io.BytesIO()
    wb.save(buf)
    r = env["client"].post("/api/audit/findings/manual-import/preview", data={"session_id": SID},
                           files={"file": ("mine.xlsx", buf.getvalue(), "application/octet-stream")})
    assert r.status_code == 400 and "VAPT" in r.json()["detail"]
    assert not _rows(env)


def test_the_page_offers_them_on_a_vapt_session_only():
    src = open(os.path.join("src", "frontend", "app.js"), encoding="utf-8").read()
    render = src[src.index("function renderFindingsList("):]
    assert '_addVulnBtn.style.display = (isVaptOnlySession() && !_readOnly) ? "inline-block" : "none";' in render
    assert 'el.style.display = (isVaptOnlySession() && !_readOnly) ? "inline-block" : "none";' in render
    assert '_manualHint.style.display = (fwVal.includes("VAPT") && !fwVal.includes("PQC")) ? "block" : "none";' in src


def test_a_screenshot_on_a_pqc_finding(env):
    from PIL import Image
    fid = _row(env, "Quantum-Vulnerable Algorithm Detected: RSA2048")
    buf = io.BytesIO()
    Image.new("RGB", (400, 300), (30, 60, 90)).save(buf, "PNG")
    r = env["client"].post(f"/api/audit/findings/{fid}/snapshots", data={"description": "The HSM's key list"},
                           files={"file": ("shot.png", buf.getvalue(), "image/png")})
    assert r.status_code == 200, r.text
    row = next(x for x in _api(env)["findings"] if x["id"] == fid)
    assert [s["description"] for s in row["poc_snapshots"]] == ["The HSM's key list"]
    shot = row["poc_snapshots"][0]["id"]
    assert env["client"].get(f"/api/audit/findings/{fid}/snapshots/{shot}").status_code == 200
    # And it is in the reports, with its description, as a VAPT finding's.
    r = env["client"].get(f"/api/audit/export/docx?session_id={SID}")
    assert len(Document(io.BytesIO(r.content)).inline_shapes) >= 1
    assert "The HSM's key list" in _docx(env)
    assert "The HSM's key list" in _pdf(env)


# ── The Modify dialog ────────────────────────────────────────────────────────

def _modify(env, fid, **kw):
    r = env["client"].put(f"/api/audit/findings/{fid}", json=kw)
    assert r.status_code == 200, r.text
    s = env["S"]()
    row = s.get(Finding, fid)
    s.close()
    return row


def test_quantum_status_and_risk_follow_the_auditors_call(env):
    fid = _row(env, "Quantum-Vulnerable Algorithm Detected: RSA2048")
    high = _modify(env, fid, status="Non-Compliant", severity="HIGH").risk_score
    low = _modify(env, fid, status="Non-Compliant", severity="LOW")
    assert low.risk_score < high and low.quantum_status == "VULNERABLE", "risk is severity times impact"

    safe = _modify(env, fid, status="Informational", severity="INFO")
    assert (safe.quantum_status, safe.risk_score, safe.risk_band) == ("SAFE", None, "")
    assert safe.status == "Informational" and safe.severity == "INFO"

    back = _modify(env, fid, status="Non-Compliant", severity="MEDIUM")
    assert back.quantum_status == "VULNERABLE" and back.risk_score is not None

    closed = _modify(env, fid, status="Closed", severity="MEDIUM")
    assert (closed.status, closed.final_result, closed.quantum_status) == ("Closed", "CLOSED", "VULNERABLE")


def test_accept_does_not_move_a_finding(env):
    fid = _row(env, "Quantum-Safe Algorithm Confirmed: AES-256", severity="INFO", quantum="SAFE", status="Informational")
    row = _modify(env, fid, status="Accepted")
    assert (row.quantum_status, row.severity) == ("SAFE", "INFO")


# ── The reports ──────────────────────────────────────────────────────────────

def test_closed_is_not_a_current_risk_and_compliant_is_said(env):
    a = _row(env, "RSA-2048 key on the payment HSM", target="hsm01")
    _row(env, "RSA-4096 key on the archive", severity="CRITICAL", target="archive01")
    _row(env, "ML-KEM-768 on the gateway", severity="INFO", quantum="SAFE", status="Informational", target="gateway01")
    before = _pdf(env)
    assert "COMPLIANT (SAFE)" in before and "CLOSED" not in before.split("Finding Severity Distribution")[0].split("TOTAL")[-1]
    assert re.search(r"Severity\s*\n?\s*Compliant", before) or "Compliant" in before

    _modify(env, a, status="Closed", severity="HIGH")
    pdf = _pdf(env)
    assert "Closed Findings" in pdf and "RSA-2048 key on the payment HSM" in pdf
    assert pdf.count("RSA-4096 key on the archive") >= 2, "the open one is in the tables and its details"
    # Its detail page is gone with it: it is listed once, in Closed Findings.
    assert pdf.count("RSA-2048 key on the payment HSM") == 1

    word = _docx(env)
    assert "Closed Findings" in word and "RSA-2048 key on the payment HSM" in word
    assert "COMPLIANT (SAFE)" in word, "the summary box, as the PDF's"
    assert not re.search(r"\bINFO\b", word), "no report says INFO for a PQC-ready finding"


# The owner's file: Mozilla's intermediate nginx config with the hybrid group first (2026-11-06).
OWNER = open(os.path.join(REPO, "dev_only", "tests", "fixtures", "inventory", "nginx_intermediate.conf.txt"),
             encoding="utf-8").read().replace("ssl_ecdh_curve X25519:prime256v1:secp384r1;",
                                              "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;").encode()


def test_the_tiers_list_only_what_needs_work(env):
    """The owner's report put AES-256-GCM, SHA-384 and X25519MLKEM768 under "Tier HIGH": a compliant finding
    has no risk band, and its tier fell back to the asset's business priority (nginx: HIGH)."""
    assert b"X25519MLKEM768:X25519" in OWNER
    f = _upload(env, "nginx_intermediate.conf.txt", OWNER)
    _scan([f])
    rows = _by_algo(env)
    assert len(rows) == 11 and sum(r.quantum_status == "SAFE" for r in rows.values()) == 6

    def tiers():
        pdf = _pdf(env)
        i = pdf.rindex("ASSET PRIORITIZATION TIERS")
        return " ".join(pdf[i:pdf.index("APPENDIX", i)].split())

    t = tiers()
    for safe in ("X25519MLKEM768", "AES-256-GCM", "AES-128", "ChaCha20", "SHA-384", "SHA-256", "[PQC-2]"):
        assert safe not in t, (safe, t)
    assert "Tier HIGH - 2 asset(s)" in t and "[ECDSA]" in t and "[RSA (key size not shown)]" in t, t
    assert "Tier MEDIUM - 3 asset(s)" in t, t
    _modify(env, rows["ECDSA"].id, status="Closed", severity="MEDIUM")
    t = tiers()
    assert "Tier HIGH - 1 asset(s)" in t and "[ECDSA]" not in t, t


def test_a_compliant_finding_carries_no_business_priority(env):
    """"Business Priority: HIGH" beside AES-256-GCM read as work to do. It is the asset's (nginx), and a
    compliant finding needs none: stored as ever, left out of the card and the reports."""
    f = _upload(env, "nginx_intermediate.conf.txt", OWNER)
    _scan([f])
    assert {r.business_priority for r in _rows(env)} == {"HIGH"}
    pdf = " ".join(_pdf(env).split())
    assert pdf.count("Business Priority HIGH") == 5, pdf.count("Business Priority HIGH")
    assert pdf.count("Business Priority Not applicable (PQC-ready)") == 6
    r = env["client"].get(f"/api/audit/export/docx?session_id={SID}")
    seen = 0
    for t in Document(io.BytesIO(r.content)).tables:
        head = [c.text.strip() for c in t.rows[0].cells]
        if "Business Priority" in head and "Quantum Status" in head:
            qi, bi = head.index("Quantum Status"), head.index("Business Priority")
            body = [[c.text.strip() for c in row.cells] for row in t.rows[1:]]
            assert all(x[bi] in ("", "-") for x in body if x[qi] == "SAFE"), body
            assert all(x[bi] == "HIGH" for x in body if x[qi] == "VULNERABLE"), body
            seen += len(body)
    assert seen == 11, seen
    page = open(os.path.join(REPO, "src", "frontend", "app.js"), encoding="utf-8").read()
    assert "(_businessPriority && !_pqcReady)" in page


def test_the_word_report_is_the_pdfs(env):
    """The owner (2026-11-08): "need same as pdf in word". The Word report had sections, tables and a
    look of its own, and printed "-" for every finding's evidence and remediation: it read "evidence"
    and "remediation", which the export does not send. Now both reports take their content from the
    same helpers: the PDF's sections in its order, its tables, a page per finding under the same
    banner, and each finding's proof, recommendation, steps and references."""
    sshd = open(os.path.join(REPO, "dev_only", "tests", "fixtures", "pqc", "sshd_config"), "rb").read()
    _scan([_upload(env, "nginx_intermediate.conf.txt", OWNER), _upload(env, "sshd_config", sshd)])
    rows = [r for r in _rows(env) if r.quantum_status]
    pdf = " ".join(_pdf(env).split())
    r = env["client"].get(f"/api/audit/export/docx?session_id={SID}")
    assert r.status_code == 200, r.text
    d = Document(io.BytesIO(r.content))
    paras = d.paragraphs

    sections = [p.text.strip() for p in paras if p.style.name == "Heading 1"]
    assert sections == ["DOCUMENT VERSION CONTROL", "SCOPE OF ASSESSMENT", "1. EXECUTIVE SUMMARY",
                        "2. CRYPTOGRAPHIC ASSET REGISTER (CBOM)", "3. QUANTUM BILL OF MATERIALS (QBOM)",
                        "6. OEM READINESS MATRIX", "7. ASSET PRIORITIZATION TIERS", "8. APPENDIX", "9. DISCLAIMER"]
    at = [pdf.index(s) for s in sections]
    assert at == sorted(at), "in the PDF's order"
    subs = [p.text.strip() for p in paras if p.style.name == "Heading 2"]
    assert subs[:3] == ["1.1 Finding Severity Distribution", "1.2 Top Risk Findings", "1.3 Control Coverage (PQC-1 to PQC-12)"]
    assert all(s in pdf for s in subs)

    heads = [[c.text.strip() for c in t.rows[0].cells] for t in d.tables]
    from src.backend.reports import export as rx
    for h in (rx._PQC_CBOM_HEADERS, rx._PQC_QBOM_HEADERS, rx._PQC_OEM_HEADERS,
              ["#", "Finding Title", "Quantum Status", "Severity", "Risk Score", "Asset"],
              ["Control", "Control name", "Questions and answers", "Status / result"],
              ["Standard", "Status", "What it says or is for"]):
        assert h in heads, h
        assert " ".join(h) in pdf, h

    # A page per finding, under the PDF's banner, with what the PDF prints for it.
    banners = [i for i, p in enumerate(paras) if p.style.name == "PQC Finding"]
    assert len(banners) == len(rows) == 23              # 11 nginx + 12 sshd
    ends = banners[1:] + [next(i for i, p in enumerate(paras) if p.text.strip() == "6. OEM READINESS MATRIX")]
    for start, end in zip(banners, ends):
        banner = " ".join(paras[start].text.split())
        assert banner[:60] in pdf, banner        # the PDF cuts a title at 80 characters; Word keeps it
        texts = [p.text.strip() for p in paras[start:end]]
        labels = ["Vulnerability Description", "Proof of Concept (Scanner / Config Output)",
                  "Recommended Remediation & Action"]
        if "Quantum-Safe" not in banner:         # as in the PDF, standards are listed for what needs work
            labels.append("References")
        for label in labels:
            i = texts.index(label)
            assert texts[i + 1] not in ("", "-"), (banner, label)
    word = "\n".join(p.text for p in paras)
    for r_ in rows:
        assert r_.recommendation.strip().splitlines()[0] in word, r_.control_name
        assert next(x for x in r_.evidence_snippet.splitlines() if x.strip()).strip() in word, r_.control_name
        if r_.remediation_actionable and r_.remediation_actionable != r_.recommendation:
            assert r_.remediation_actionable.strip().splitlines()[0] in word, r_.control_name


def test_the_summary_boxes_are_one_row():
    """Each box's text moved the cursor down, so the next box started lower: a staircase."""
    src = open(os.path.join("src", "backend", "reports", "export.py"), encoding="utf-8").read()
    pdf = src[src.index("def _export_pqc_pdf("):src.index("def _export_pqc_docx(")]
    assert "pdf.rect(box_x, box_y, box_w, 18" in pdf and "pdf.set_xy(box_x + 1, box_y + 11)" in pdf


def test_a_report_with_nothing_closed_keeps_its_shape(env):
    f = _upload(env, "nginx_edge.conf", V1)
    _scan([f])
    pdf = _pdf(env)
    assert "Closed Findings" not in pdf and "after the retest" not in pdf
    assert "Closed Findings" not in _docx(env)


def test_a_pqc_report_has_no_versions(env):
    v1 = _upload(env, "nginx_edge.conf", V1)
    _scan([v1])
    _save_all(env)
    _upload(env, "nginx_edge.conf", V2)
    _scan([v1])
    latest = _pdf(env)
    assert "after the retest" not in latest and "X25519MLKEM768" in latest
    assert _pdf(env, "&version=1") == latest, "no version to export"
    assert "after the retest" not in _docx(env)


# ── The page ─────────────────────────────────────────────────────────────────

def _page():
    return open(os.path.join("src", "frontend", "app.js"), encoding="utf-8").read()


def test_the_page_keeps_vapt_and_iso_as_they_were():
    src = _page()
    assert 'return fw.includes("VAPT") && !fw.includes("PQC");' in src
    assert "return isVaptOnlySession() || isPqcSession();" in src
    # Others stays VAPT's.
    assert "return isVaptOnlySession() && !!String((f && f.severity_source)" in src
    assert 'const PQC_SEVERITY_TICKS = [["CRITICAL", "Critical"], ["HIGH", "High"], ["MEDIUM", "Medium"],' in src
    assert '["LOW", "Low"], ["INFO", "Compliant"]];' in src
    css = open(os.path.join("src", "frontend", "style.css"), encoding="utf-8").read()
    assert ".kpi-row-pqc .others-box" in css


def test_the_page_shows_no_versions_for_pqc_and_runs_only_add():
    src = _page()
    assert "vaptRounds = (isVaptOnlySession() && Array.isArray(data.vapt_rounds)) ? data.vapt_rounds : [];" in src
    assert "function vaptRetestActive() { return isVaptOnlySession() && vaptRounds.length >= 2; }" in src
    choice = src[src.index("async function refreshVaptRetestChoice("):]
    assert 'if (info.pqc) {' in choice and 'box.dataset.only = "add";' in choice
    assert 'if (box.dataset.only) return box.dataset.only;' in src


def test_the_pqc_card_no_longer_calls_a_quantum_safe_finding_low():
    src = _page()
    assert "P4 Low</span>" not in src[src.index("if (isPqc) {"):src.index("// VAPT \"Others\": the card says Others")]
    assert ">PQC-ready</span>" in src


@pytest.fixture(autouse=True)
def _repo_paths(request, monkeypatch):
    """The page tests read from the repository; the env fixture moves the cwd for the rest."""
    if "env" not in request.fixturenames:
        monkeypatch.chdir(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
