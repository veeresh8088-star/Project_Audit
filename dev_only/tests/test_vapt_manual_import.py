# -*- coding: utf-8 -*-
"""Vulnerabilities found by hand: the auditor's own report, merged into the session.

    pytest dev_only/tests/test_vapt_manual_import.py -v

On the Audit Records page, Import manual findings reads the auditor's own
pentest report -- Word, PDF, Excel or CSV -- shows what it read, and merges the
vulnerabilities they tick into the session beside the tool's findings, each
marked Manual entry, on the same report template. The report's words are kept
as written: name, host, description, proof of concept and recommendation are
not reworded and nothing is generated for them (no developer steps); labelled
details with no field of their own are kept under their label. Screenshots go
with their finding, captioned. A finding needs a severity the report states;
anything else is listed as not read. Nothing is added twice, and a scan that
cannot find a vulnerability found by hand does not close it as fixed.
"""
import io
import json
import os

import pytest
from openpyxl import load_workbook
from PIL import Image, ImageDraw

from src.database.db import AuditReport, Finding
from src.backend.vapt import manual_report as mr
from src.backend.vapt import retest as rt
from src.backend.reports import export as export_mod

from dev_only.tests.test_vapt_retest_flow import (  # noqa: F401  (env is a fixture)
    _evidence, _scan, _session, env)


ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
JS = io.open(os.path.join(ROOT, "src", "frontend", "app.js"), encoding="utf-8").read()
HTML = io.open(os.path.join(ROOT, "src", "frontend", "index.html"), encoding="utf-8").read()


# ── reports as testers write them ───────────────────────────────────────────

def _png(text, size=(520, 240), color=(30, 41, 59)):
    im = Image.new("RGB", size, (248, 250, 252))
    d = ImageDraw.Draw(im)
    d.rectangle([0, 0, size[0] - 1, 30], fill=color)
    d.text((10, 50), text, fill=(15, 23, 42))
    buf = io.BytesIO()
    im.save(buf, "PNG")
    return buf.getvalue()


SQLI_POC = ("POST /login HTTP/1.1\nHost: shop.example.test\nusername=admin' OR '1'='1' -- &password=x\n\n"
            "HTTP/1.1 302 Found\nServer: Apache/2.4.29\nLocation: /dashboard")
SQLI_DESC = ("The username parameter is concatenated into a SQL query.\n"
             "An attacker can log in as any user.")
SQLI_FIX = "Use parameterised queries.\nValidate the username against an allow-list."


def _tables_docx():
    import docx
    from docx.shared import Cm
    doc = docx.Document()
    doc.add_paragraph().add_run().add_picture(io.BytesIO(_png("Tester Co.", (200, 90), (16, 185, 129))), width=Cm(4))
    doc.add_heading("Penetration Test Report", 0)
    doc.add_heading("Summary of Findings", 1)
    s = doc.add_table(rows=3, cols=4)
    for c, h in enumerate(["Sr. No", "Vulnerability", "Severity", "Status"]):
        s.rows[0].cells[c].text = h
    for r, row in enumerate([("1", "SQL Injection in login form", "Critical", "Open"),
                             ("2", "Verbose server banner", "Low", "Closed")], 1):
        for c, v in enumerate(row):
            s.rows[r].cells[c].text = v
    doc.add_heading("Detailed Findings", 1)
    for n, (title, rows, shot) in enumerate([
        ("SQL Injection in login form",
         [("Vulnerability Name", "SQL Injection in login form"), ("Severity", "Critical"), ("CVSS Score", "9.8"),
          ("CVSS Vector", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), ("Affected URL", "https://shop.example.test/login"),
          ("Affected Parameter", "username"), ("CWE", "CWE-89"), ("Description", SQLI_DESC),
          ("Impact", "Full read access to customer data."), ("Proof of Concept", SQLI_POC),
          ("Recommendation", SQLI_FIX), ("Status", "Open")], "alert(1) login bypass"),
        ("Verbose server banner",
         [("Vulnerability Name", "Verbose server banner"), ("Severity", "Low"), ("Affected Host", "10.20.30.40"),
          ("Port", "443"), ("Description", "The Server header discloses the version."),
          ("Proof of Concept", "curl -I https://10.20.30.40\nServer: Apache/2.4.29"),
          ("Recommendation", "Set ServerTokens Prod."), ("Status", "Closed")], None),
    ], 1):
        doc.add_heading(f"4.{n} {title}", 2)
        t = doc.add_table(rows=len(rows), cols=2)
        for r, (a, b) in enumerate(rows):
            t.rows[r].cells[0].text = a
            cell = t.rows[r].cells[1]
            lines = b.split("\n")
            cell.text = lines[0]
            for line in lines[1:]:
                cell.add_paragraph(line)
            if a == "Proof of Concept" and shot:
                cell.add_paragraph().add_run().add_picture(io.BytesIO(_png(shot)), width=Cm(8))
                cell.add_paragraph(f"Figure {n}.1: Login bypassed with the payload")
        if shot:
            doc.add_paragraph().add_run().add_picture(io.BytesIO(_png("dashboard as admin")), width=Cm(8))
            doc.add_paragraph(f"Figure {n}.2: Logged in as admin")
    doc.add_heading("Conclusion", 1)
    doc.add_paragraph("Two findings; one is critical.")
    doc.add_paragraph().add_run().add_picture(io.BytesIO(_png("risk chart", color=(120, 53, 15))), width=Cm(8))
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


def _sections_docx():
    import docx
    doc = docx.Document()
    doc.add_heading("Internal Network Test", 0)
    doc.add_heading("Findings", 1)
    doc.add_heading("1. Weak TLS configuration (Medium)", 2)
    doc.add_paragraph("CVSS Score: 5.3")
    doc.add_paragraph("Affected Host: 10.20.30.40:443")
    doc.add_heading("Description", 3)
    doc.add_paragraph("The server accepts TLS 1.0.")
    doc.add_heading("Steps to Reproduce", 3)
    doc.add_paragraph("sslscan 10.20.30.40:443")
    doc.add_paragraph("Status: TLSv1.0 enabled")
    doc.add_heading("Recommendation", 3)
    doc.add_paragraph("Disable TLS 1.0 and 1.1.")
    doc.add_paragraph("Status: Open")
    doc.add_heading("2. Default credentials on the admin console", 2)
    doc.add_paragraph("Severity: High")
    doc.add_paragraph("URL: https://admin.example.test")
    doc.add_paragraph("Description: admin/admin is accepted.")
    doc.add_paragraph("Recommendation: Change the default password.")
    doc.add_heading("3. Missing security headers", 2)
    doc.add_paragraph("URL: https://www.example.test")
    doc.add_paragraph("Description: No CSP is sent.")
    doc.add_heading("Appendix A: Tools used", 1)
    doc.add_paragraph("Burp Suite, sslscan.")
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


def _pdf_report():
    """A table per finding and a section, as a PDF (ruled tables)."""
    from fpdf import FPDF
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 18)
    pdf.cell(0, 10, "Penetration Test Report", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 9, "4.1 SQL Injection in login form", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    with pdf.table(col_widths=(40, 140)) as table:
        for a, b in (("Severity", "Critical"), ("CVSS Score", "9.8"), ("Affected URL", "https://shop.example.test/login"),
                     ("Description", "The username parameter is concatenated into a SQL query."),
                     ("Proof of Concept", "username=admin' OR '1'='1' --\nHost: shop.example.test"),
                     ("Recommendation", "Use parameterised queries."), ("Status", "Open")):
            row = table.row()
            row.cell(a)
            row.cell(b)
    pdf.ln(4)
    pdf.image(io.BytesIO(_png("login bypass")), w=100)
    pdf.cell(0, 6, "Figure 1: Login bypassed", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 9, "4.2 Clickjacking on the login page", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    for line in ("Severity: Medium", "Affected URL: https://shop.example.test/login",
                 "Description: The page can be framed.", "Recommendation: Send frame-ancestors 'none'."):
        pdf.cell(0, 6, line, new_x="LMARGIN", new_y="NEXT")
    return bytes(pdf.output())


def _template(client):
    r = client.get("/api/audit/vapt/manual-template")
    assert r.status_code == 200 and "spreadsheetml" in r.headers["content-type"]
    return r.content


ROWS = [
    ["Stored XSS in the comment field", "High", "6.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
     "https://portal.test/blog", "443", "CWE-79", "Comments are stored and rendered unescaped.",
     "POST /blog/comment body=<script>alert(1)</script>", "Encode output; add a CSP.", "Open"],
    ["Directory listing enabled", "Low", "", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
     "10.0.0.7", "8080", "", "The web root lists its files.", "GET / shows an index.", "Turn off autoindex.", "Closed"],
]


def _filled(client, rows=ROWS):
    wb = load_workbook(io.BytesIO(_template(client)))
    ws = wb["Vulnerabilities"]
    for r in rows:
        ws.append(r)
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


@pytest.fixture
def imp(env, tmp_path, monkeypatch):
    """The import API on a VAPT session; files land under this test's folder."""
    monkeypatch.chdir(tmp_path)
    client = env["client"]

    def preview(sid, data, name):
        return client.post("/api/audit/findings/manual-import/preview", data={"session_id": sid},
                           files={"file": (name, data, "application/octet-stream")})

    def merge(sid, token, include):
        return client.post("/api/audit/findings/manual-import/merge",
                           json={"session_id": sid, "token": token, "include": include})

    return dict(env, preview=preview, merge=merge)


def _rows(S, rid):
    s = S()
    try:
        return {r.control_name: r for r in s.query(Finding).filter(Finding.report_id == rid).all()}
    finally:
        s.close()


# ── what is read ────────────────────────────────────────────────────────────

def test_a_word_report_with_a_table_per_finding_is_read_as_written():
    out = mr.read_report("pt.docx", _tables_docx())
    assert out["layouts"] == ["findings table", "a table per finding"]
    by = {f["title"]: f for f in out["findings"]}
    assert list(by) == ["SQL Injection in login form", "Verbose server banner"]      # the summary row joined, not twice
    sqli = by["SQL Injection in login form"]
    assert (sqli["severity"], sqli["score"]) == ("CRITICAL", 9.8)
    assert sqli["vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert sqli["target"] == "https://shop.example.test/login" and sqli["refs"] == ["CWE-89"]
    assert sqli["description"] == (SQLI_DESC + "\n\nAffected Parameter: username\n\nImpact: Full read access to customer data.")
    assert sqli["poc"] == SQLI_POC                       # "Host:", "Server:" lines stay in the proof
    assert sqli["recommendation"] == SQLI_FIX and sqli["status"] == "Open"
    assert [i["description"] for i in sqli["images"]] == ["Login bypassed with the payload", "Logged in as admin"]
    banner = by["Verbose server banner"]
    assert banner["target"] == "10.20.30.40:443" and banner["status"] == "Closed"
    assert banner["images"] == []                        # the chart after Conclusion is no one's, nor the logo


def test_a_word_report_written_as_sections_is_read_as_written():
    out = mr.read_report("pt.docx", _sections_docx())
    by = {f["title"]: f for f in out["findings"]}
    assert list(by) == ["Weak TLS configuration", "Default credentials on the admin console"]
    tls = by["Weak TLS configuration"]
    assert (tls["severity"], tls["score"], tls["target"]) == ("MEDIUM", 5.3, "10.20.30.40:443")
    assert tls["description"] == "The server accepts TLS 1.0."
    assert tls["poc"] == "sslscan 10.20.30.40:443\nStatus: TLSv1.0 enabled"     # a tool's line, not the status
    assert tls["recommendation"] == "Disable TLS 1.0 and 1.1." and tls["status"] == "Open"
    creds = by["Default credentials on the admin console"]
    assert (creds["severity"], creds["target"]) == ("HIGH", "https://admin.example.test")
    assert creds["description"] == "admin/admin is accepted."
    assert creds["recommendation"] == "Change the default password."             # the Appendix is not part of it
    # Stated no severity: listed as not read, never given one.
    assert not any("security headers" in f["title"] for f in out["findings"])


def test_a_pdf_report_is_read():
    out = mr.read_report("pt.pdf", _pdf_report())
    by = {f["title"]: f for f in out["findings"]}
    assert set(by) == {"SQL Injection in login form", "Clickjacking on the login page"}
    sqli = by["SQL Injection in login form"]
    assert (sqli["severity"], sqli["score"], sqli["target"]) == ("CRITICAL", 9.8, "https://shop.example.test/login")
    assert sqli["poc"] == "username=admin' OR '1'='1' --\nHost: shop.example.test"
    assert sqli["recommendation"] == "Use parameterised queries." and len(sqli["images"]) == 1
    assert sqli["images"][0]["description"] == "Login bypassed"
    click = by["Clickjacking on the login page"]
    assert (click["severity"], click["description"]) == ("MEDIUM", "The page can be framed.")
    assert click["recommendation"] == "Send frame-ancestors 'none'."


def test_a_spreadsheet_or_csv_findings_table_is_read(env):
    out = mr.read_report("t.xlsx", _filled(env["client"]))
    xss = out["findings"][0]
    assert (xss["title"], xss["severity"], xss["score"]) == ("Stored XSS in the comment field", "HIGH", 6.1)
    assert xss["target"] == "https://portal.test:443/blog"                 # the port after the host, not the path
    assert xss["poc"] == "POST /blog/comment body=<script>alert(1)</script>"
    listing = out["findings"][1]
    assert listing["target"] == "10.0.0.7:8080" and listing["status"] == "Closed"
    csv = ("Vulnerability,Severity,Host,Status\nWeak TLS ciphers,Medium,10.0.0.5:443,Open\n"
           "Old jQuery,,10.0.0.5,Open\nSelf-signed certificate,Low,10.0.0.5,False positive\n").encode()
    out = mr.read_report("t.csv", csv)
    # A row with its severity cell empty is read, Informational, under Others
    # (the owner's rule, 2026-10-28); it was dropped as "no severity".
    assert [f["title"] for f in out["findings"]] == ["Weak TLS ciphers", "Old jQuery"]
    jq = out["findings"][1]
    assert (jq["severity"], jq["severity_text"]) == ("INFO", "Not stated")
    from src.backend.vapt.severities import NO_SEVERITY
    assert jq["severity_source"] == NO_SEVERITY
    assert len(out["notes"]) == 1 and "False positive" in out["notes"][0]


def test_bold_titles_bold_labels_and_a_proof_in_a_code_font():
    import docx
    doc = docx.Document()
    for n, (title, risk, url, poc) in enumerate((
            ("Insecure Direct Object Reference", "High", "https://app.test/api/orders/1001",
             ["GET /api/orders/1002 HTTP/1.1", "Host: app.test", "Status: 200", "Server: nginx"]),
            ("Missing rate limiting on login", "Medium", "https://app.test/login", [])), 1):
        doc.add_paragraph().add_run(f"Finding {n}: {title}").bold = True
        for label, value in (("Risk Rating:", risk), ("Affected URL:", url), ("Description:", "As seen."),
                             ("Steps to Reproduce:", "")):
            par = doc.add_paragraph()
            par.add_run(label).bold = True
            par.add_run(" " + value)
        for line in poc:
            doc.add_paragraph().add_run(line).font.name = "Courier New"
        par = doc.add_paragraph()
        par.add_run("Recommendation:").bold = True
        par.add_run(" Fix it.")
    buf = io.BytesIO()
    doc.save(buf)
    out = mr.read_report("x.docx", buf.getvalue())
    got = [(f["title"], f["severity"], f["target"], f["poc"], f["recommendation"]) for f in out["findings"]]
    assert got == [("Insecure Direct Object Reference", "HIGH", "https://app.test/api/orders/1001",
                    "GET /api/orders/1002 HTTP/1.1\nHost: app.test\nStatus: 200\nServer: nginx", "Fix it."),
                   ("Missing rate limiting on login", "MEDIUM", "https://app.test/login", "", "Fix it.")]


def test_a_table_named_by_a_merged_row_with_a_four_column_row_and_two_urls():
    import docx
    doc = docx.Document()
    t = doc.add_table(rows=4, cols=4)
    t.cell(0, 0).merge(t.cell(0, 3)).text = "Cross-Site Request Forgery on profile update"
    for c, v in enumerate(("Severity:", "Medium", "CVSS:", "6.5")):
        t.cell(1, c).text = v
    t.cell(2, 0).text = "Affected URLs:"
    urls = t.cell(2, 1).merge(t.cell(2, 3))
    urls.text = "https://app.test/profile"
    urls.add_paragraph("https://app.test/settings")
    t.cell(3, 0).text = "Recommendation:"
    t.cell(3, 1).merge(t.cell(3, 3)).text = "Add a per-session CSRF token."
    buf = io.BytesIO()
    doc.save(buf)
    f = mr.read_report("x.docx", buf.getvalue())["findings"][0]
    assert (f["title"], f["severity"], f["score"]) == ("Cross-Site Request Forgery on profile update", "MEDIUM", 6.5)
    assert f["target"] == "https://app.test/profile, https://app.test/settings"
    assert f["recommendation"] == "Add a per-session CSRF token."


def test_a_tracker_with_a_title_row_and_its_own_column_names():
    csv = ("Tracker for Example Ltd;;;\n;;;\nS.No;Observation;Risk;Affected Host\n"
           "1;Outdated OpenSSH 7.2;High;10.1.1.5\n2;Telnet enabled;Critical;10.1.1.9\n").encode()
    got = [(f["title"], f["severity"], f["target"]) for f in mr.read_report("t.csv", csv)["findings"]]
    assert got == [("Outdated OpenSSH 7.2", "HIGH", "10.1.1.5"), ("Telnet enabled", "CRITICAL", "10.1.1.9")]


def test_a_severity_only_as_a_cvss_score_uses_its_band():
    csv = "Vulnerability,Severity,CVSS Score\nOpen redirect,,6.1\n".encode()
    f = mr.read_report("t.csv", csv)["findings"][0]
    assert (f["severity"], f["severity_text"]) == ("MEDIUM", "CVSS 6.1")


# ── preview, then merge ─────────────────────────────────────────────────────

def test_preview_then_merge_adds_only_the_ticked_ones_as_written(imp):
    S = imp["S"]
    rid = _session(S, "mi-merge")
    r = imp["preview"]("mi-merge", _tables_docx(), "pentest report.docx")
    assert r.status_code == 200, r.text
    body = r.json()
    assert [f["title"] for f in body["findings"]] == ["SQL Injection in login form", "Verbose server banner"]
    assert body["findings"][0]["screenshots"] == ["Login bypassed with the payload", "Logged in as admin"]
    assert not _rows(S, rid)                                     # nothing added before the merge
    m = imp["merge"]("mi-merge", body["token"], [0])
    assert m.status_code == 200 and m.json() == {"success": True, "added": 1, "skipped": 0, "screenshots": 2, "summary_dropped": False}
    rows = _rows(S, rid)
    assert list(rows) == ["SQL Injection in login form"]          # only the ticked one
    row = rows["SQL Injection in login form"]
    assert row.source_tool == "Manual entry" and row.source_files == "Manual entry (pentest report.docx)"
    assert row.severity == "CRITICAL" and row.severity_score == 9.8 and row.cvss_vector.startswith("CVSS:3.1/AV:N")
    assert row.description.startswith(SQLI_DESC) and row.recommendation == SQLI_FIX
    assert row.evidence_snippet.endswith("Plugin Output:\n" + SQLI_POC)
    assert row.remediation_actionable == ""                       # no developer steps written for it
    assert row.human_verified and row.status == "Non-Compliant" and row.first_round is None
    shots = json.loads(row.poc_snapshots)
    assert [s["description"] for s in shots] == ["Login bypassed with the payload", "Logged in as admin"]
    assert all(os.path.exists(s["file"]) and s["source_file"] == "pentest report.docx" for s in shots)
    assert not os.listdir(os.path.join("data", "evidence", str(rid), "manual_imports"))   # the import is spent


def test_nothing_is_merged_twice(imp):
    S = imp["S"]
    rid = _session(S, "mi-twice")
    first = imp["preview"]("mi-twice", _tables_docx(), "pt.docx").json()
    assert imp["merge"]("mi-twice", first["token"], [0, 1]).json()["added"] == 2
    assert imp["merge"]("mi-twice", first["token"], [0, 1]).status_code == 404       # an import is merged once
    again = imp["preview"]("mi-twice", _tables_docx(), "pt.docx").json()
    assert {f["duplicate"] for f in again["findings"]} == {"already in this session"}
    assert imp["merge"]("mi-twice", again["token"], [0, 1]).json() == {
        "success": True, "added": 0, "skipped": 2, "screenshots": 0, "summary_dropped": False}
    assert len(_rows(S, rid)) == 2


def test_cancel_forgets_the_import(imp):
    _session(imp["S"], "mi-cancel")
    body = imp["preview"]("mi-cancel", _filled(imp["client"]), "t.xlsx").json()
    r = imp["client"].delete(f"/api/audit/findings/manual-import/{body['token']}?session_id=mi-cancel")
    assert r.status_code == 200
    assert imp["merge"]("mi-cancel", body["token"], [0]).status_code == 404


def test_a_file_with_nothing_readable_or_of_another_type_is_refused(imp):
    _session(imp["S"], "mi-refuse")
    r = imp["preview"]("mi-refuse", b"Name,Notes\nsomething,else\n", "x.csv")
    assert r.status_code == 400 and "template" in r.json()["detail"]
    assert imp["preview"]("mi-refuse", b"x", "notes.txt").status_code == 400
    r = imp["preview"]("mi-refuse", b"x", "old.doc")
    assert r.status_code == 400 and ".docx" in r.json()["detail"]
    r = imp["merge"]("mi-refuse", "../../etc", [0])
    assert r.status_code == 400


def test_the_template_imported_unfilled_says_so(imp):
    # Downloaded and imported as it came (seen on the owner's machine): the
    # general "no vulnerabilities were read" left them guessing why.
    _session(imp["S"], "mi-empty")
    r = imp["preview"]("mi-empty", _template(imp["client"]), "template.xlsx")
    assert r.status_code == 400 and "no vulnerabilities under them" in r.json()["detail"]
    import docx
    doc = docx.Document()
    t = doc.add_table(rows=1, cols=3)
    for c, h in enumerate(("Vulnerability", "Severity", "Affected URL")):
        t.cell(0, c).text = h
    buf = io.BytesIO()
    doc.save(buf)
    r = imp["preview"]("mi-empty", buf.getvalue(), "report.docx")
    assert r.status_code == 400 and "no vulnerabilities under them" in r.json()["detail"]


def test_a_report_with_macros_is_refused_before_it_is_opened(imp):
    import zipfile
    _session(imp["S"], "mi-macro")
    buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(_tables_docx())) as src, zipfile.ZipFile(buf, "w") as out:
        for item in src.infolist():
            out.writestr(item, src.read(item.filename))
        out.writestr("word/vbaProject.bin", b"\x00" * 64)
    r = imp["preview"]("mi-macro", buf.getvalue(), "pt.docx")
    assert r.status_code == 400 and "security scan" in r.json()["detail"]


def test_only_a_vapt_session_takes_vulnerabilities(imp):
    _session(imp["S"], "mi-iso", framework="ISO 27001")
    assert imp["preview"]("mi-iso", _filled(imp["client"]), "t.xlsx").status_code == 400


def test_an_imported_finding_belongs_to_the_latest_version(imp):
    S = imp["S"]
    rid = _session(S, "mi-v2")
    s = S()
    rep = s.query(AuditReport).filter(AuditReport.id == rid).first()
    rep.vapt_rounds_json = json.dumps([{"round": 1, "found": 0}, {"round": 2, "found": 0}])
    s.commit()
    s.close()
    body = imp["preview"]("mi-v2", _filled(imp["client"]), "t.xlsx").json()
    imp["merge"]("mi-v2", body["token"], [0, 1])
    assert {r.first_round for r in _rows(S, rid).values()} == {2}


def test_a_merge_drops_the_scans_summary_that_no_longer_describes_its_version(imp):
    import src.backend.api.audit as audit_ep
    S = imp["S"]
    rid = _session(S, "mi-summary")
    s = S()
    rep = s.query(AuditReport).filter(AuditReport.id == rid).first()
    v1 = {"overview": "Moderate risk: the most significant finding is SWEET32.", "recommendations": "Disable 3DES."}
    v2 = {"overview": "Low risk after the retest.", "recommendations": "Keep TLS 1.2 only."}
    rep.vapt_rounds_json = json.dumps([{"round": 1, "found": 2}, {"round": 2, "found": 1}])
    rep.report_narrative_json = json.dumps(dict(v2, by_round={"1": v1, "2": v2}))
    s.commit()
    s.close()
    body = imp["preview"]("mi-summary", _filled(imp["client"]), "t.xlsx").json()
    out = imp["merge"]("mi-summary", body["token"], [0]).json()
    assert out["added"] == 1 and out["summary_dropped"] is True
    s = S()
    rep = s.query(AuditReport).filter(AuditReport.id == rid).first()
    assert audit_ep._load_report_narrative(rep, latest_version=2) is None          # v2's: written before the merge
    assert audit_ep._load_report_narrative(rep, version=1, latest_version=2)["overview"] == v1["overview"]
    s.close()


def test_the_filled_template_uploaded_with_the_scan_files_is_scanned(env):
    S = env["S"]
    rid = _session(S, "manual-scan")
    data = _filled(env["client"])
    _scan("manual-scan", [_evidence(env, rid, "manual_pt.xlsx", data)])
    rows = _rows(S, rid)
    assert "Stored XSS in the comment field" in rows and "Directory listing enabled" in rows
    assert rows["Stored XSS in the comment field"].cvss_vector.startswith("CVSS:3.1")


def test_a_written_report_uploaded_to_the_scan_is_read_as_written(env):
    """A tester's own report in Scan Workspace: no scanner wrote it and the
    scan's report-table parser reads none of it. It used to come back as
    "Visual PoC" HIGH findings made from the words in its screenshots; then
    the scan left it out and said to use Import manual findings. It is now
    read as that import reads it: each vulnerability as written, nothing
    guessed or generated, and nothing for the page to explain."""
    S = env["S"]
    rid = _session(S, "written-scan")
    files = [_evidence(env, rid, "pentest_sections.pdf", _pdf_sections_only())]
    result = _scan("written-scan", files)
    rows = _rows(S, rid)
    assert set(rows) == {"Server-Side Request Forgery in image import", "Directory listing on the backup folder"}
    ssrf = rows["Server-Side Request Forgery in image import"]
    assert (ssrf.severity, ssrf.target, ssrf.source_tool) == ("CRITICAL", "https://media.example.test/import",
                                                            "Pentest Report")
    assert ssrf.description == "Found by hand during the test." and ssrf.recommendation == "Fix it as described."
    assert not ssrf.remediation_actionable, "no developer steps are generated for a tester's own words"
    assert rows["Directory listing on the backup folder"].severity == "LOW"
    assert not any("Visual PoC" in t for t in rows) and result["notice"] == ""


def test_a_scanner_report_is_still_scanned_and_the_notice_is_empty(env):
    from dev_only.tests.test_vapt_report_accuracy import BURP_PDF
    S = env["S"]
    rid = _session(S, "burp-scan")
    result = _scan("burp-scan", [_evidence(env, rid, "burp.pdf", _burp_pdf(BURP_PDF))])
    assert len(_rows(S, rid)) == 4 and result["notice"] == ""


def _pdf_sections_only():
    """Two vulnerabilities written as sections -- a heading with the severity,
    labelled lines -- the way testers write them; no table, no scanner."""
    from fpdf import FPDF
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 10, "Infrastructure Penetration Test", new_x="LMARGIN", new_y="NEXT")
    for title, sev, host in (("Server-Side Request Forgery in image import", "Critical", "https://media.example.test/import"),
                             ("Directory listing on the backup folder", "Low", "http://10.20.30.41/backup/")):
        pdf.set_font("Helvetica", "B", 13)
        pdf.cell(0, 9, f"{title} ({sev})", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 10)
        for line in (f"Affected Host: {host}", "Description: Found by hand during the test.",
                     "Recommendation: Fix it as described."):
            pdf.cell(0, 6, line, new_x="LMARGIN", new_y="NEXT")
    return bytes(pdf.output())


# ── a scanner's own report ──────────────────────────────────────────────────

def _burp_pdf(text=None):
    """Burp's PDF report as printed: its lines, top to bottom."""
    from fpdf import FPDF
    from dev_only.tests.test_vapt_report_accuracy import BURP_PDF
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Helvetica", "", 9)
    for line in (text or BURP_PDF).splitlines():
        pdf.multi_cell(0, 4.5, line or " ", new_x="LMARGIN", new_y="NEXT")
    return bytes(pdf.output())


# Burp's issue 3 with a second instance on the same page: the same name and
# place, another source -- PortSwigger's own report has two (7.1 and 7.2).
_TWO_REDIRECTS = """
3.2. https://shop.test/catalog/product
Previous
Summary
Severity: Low
Confidence: Tentative
Host: https://shop.test
Path: /catalog/product
Issue detail
Data is read from input.value and passed to xhr.send.
"""


def test_a_burp_report_is_read_by_the_burp_parser_with_nothing_added():
    # Read as a written report it gave one finding named "Next" (a page link),
    # and PortSwigger's printed report none at all.
    out = mr.read_report("portswigger.pdf", _burp_pdf())
    assert out["layouts"] == ["Burp Suite report"] and out["scanner"] == "Burp Suite" and out["notes"] == []
    got = {f["title"]: f for f in out["findings"]}
    assert list(got) == ["SQL injection (https://shop.test/catalog/filter [category parameter])",
                         "SQL injection (https://shop.test/catalog/stock [session cookie])",
                         "XML external entity injection", "Open redirection (DOM-based) (https://shop.test/catalog/product)"]
    xxe = got["XML external entity injection"]
    assert (xxe["severity"], xxe["target"], xxe["refs"]) == ("HIGH", "https://shop.test/catalog/product/stock", ["CWE-611"])
    assert xxe["description"].startswith("The application is vulnerable to XML external entity injection.")
    assert xxe["recommendation"] == "Parsers that process XML from untrusted sources should disable external resources."
    assert got["Open redirection (DOM-based) (https://shop.test/catalog/product)"]["severity"] == "LOW"
    # Burp states no CVSS: none is given, whatever the parser works out.
    assert all(f["score"] is None and f["vector"] == "" for f in out["findings"])
    assert all(f["origin"].startswith("Burp Suite report, issue ") for f in out["findings"])


def test_a_written_report_naming_its_tools_is_read_as_written():
    assert mr.export_tool("pt.pdf", "Tools: Tenable Nessus, Nmap, Burp Suite\n"
                                    "References: https://portswigger.net/web-security/sql-injection\n"
                                    "Severity: High\nConfidence: High") == ""
    out = mr.read_report("pentest.pdf", _pdf_report())
    assert out["layouts"] != ["Burp Suite report"]
    assert [f["title"] for f in out["findings"]] == ["SQL Injection in login form", "Clickjacking on the login page"]
    from src.backend.vapt.parsers import parse_tool_file
    assert parse_tool_file("pt.txt", "Tools: Tenable Nessus\nSeverity: High\nSQL Injection", framework="vapt",
                           scanners_only=True) == ([], None)


def test_a_nessus_csv_keeps_the_scores_it_states():
    csv_text = ("Plugin ID,CVE,CVSS v3.0 Base Score,Risk,Host,Protocol,Port,Name,Synopsis,Description,Solution\n"
                "42873,CVE-2016-2183,7.5,Medium,10.0.0.5,tcp,443,SSL Medium Strength Cipher Suites Supported (SWEET32),"
                "Medium strength ciphers.,The host supports 3DES.,Disable 3DES.\n")
    out = mr.read_report("nessus.csv", csv_text.encode())
    assert out["layouts"] == ["Nessus report"]
    f = out["findings"][0]
    assert (f["title"], f["severity"], f["score"], f["refs"]) == (
        "SSL Medium Strength Cipher Suites Supported (SWEET32)", "MEDIUM", 7.5, ["CVE-2016-2183"])
    assert "10.0.0.5" in f["target"] and f["recommendation"] == "Disable 3DES."


def test_a_tools_output_that_rates_nothing_is_not_imported():
    nikto = ('"Nikto - v2.1.6/2.1.5"\n"shop.test","10.0.0.5","80","","GET","/",'
             '"The anti-clickjacking X-Frame-Options header is not present."\n')
    out = mr.read_report("nikto.csv", nikto.encode())
    assert out["findings"] == [] and "Nikto output, which gives its findings no severity" in out["notes"][-1]


def test_two_burp_issues_with_one_name_and_place_are_both_merged_once(imp):
    from dev_only.tests.test_vapt_report_accuracy import BURP_PDF
    S = imp["S"]
    rid = _session(S, "mi-burp")
    data = _burp_pdf(BURP_PDF + _TWO_REDIRECTS)
    body = imp["preview"]("mi-burp", data, "portswigger.pdf").json()
    redirects = [f for f in body["findings"] if f["title"].startswith("Open redirection")]
    assert len(redirects) == 2 and [f["duplicate"] for f in body["findings"]] == [""] * 5
    out = imp["merge"]("mi-burp", body["token"], list(range(5))).json()
    assert out["added"] == 5 and out["skipped"] == 0
    s = S()
    try:
        rows = s.query(Finding).filter(Finding.report_id == rid).all()
        assert sorted(r.description.splitlines()[0] for r in rows if r.control_name.startswith("Open redirection")) == [
            "Data is read from input.value and passed to xhr.send.",
            "Data is read from location.search and passed to xhr.open."]
        assert all(r.source_tool == "Manual entry" and r.severity_score == 0.0 and not r.remediation_actionable
                   for r in rows)
    finally:
        s.close()
    again = imp["preview"]("mi-burp", data, "portswigger.pdf").json()
    assert {f["duplicate"] for f in again["findings"]} == {"already in this session"}
    assert imp["merge"]("mi-burp", again["token"], list(range(5))).json()["added"] == 0


def test_one_of_two_alike_burp_issues_merged_leaves_the_other_to_merge(imp):
    from dev_only.tests.test_vapt_report_accuracy import BURP_PDF
    S = imp["S"]
    rid = _session(S, "mi-burp-half")
    data = _burp_pdf(BURP_PDF + _TWO_REDIRECTS)
    body = imp["preview"]("mi-burp-half", data, "portswigger.pdf").json()
    assert imp["merge"]("mi-burp-half", body["token"], [3]).json()["added"] == 1        # 3.1 only
    again = imp["preview"]("mi-burp-half", data, "portswigger.pdf").json()
    assert [f["duplicate"] for f in again["findings"]][3:] == ["already in this session", ""]
    assert imp["merge"]("mi-burp-half", again["token"], [4]).json()["added"] == 1
    s = S()
    try:
        assert s.query(Finding).filter(Finding.report_id == rid).count() == 2
    finally:
        s.close()


def test_a_very_large_pdf_page_draws_only_its_pictures(monkeypatch):
    # PortSwigger's printed report: pages 16 x 657 inches. Drawn whole at
    # 150 dpi that is 2400 x 98623 pixels -- 2 GB while PDFium draws it.
    import numpy as np
    import pdfplumber
    from src.backend.shared import file_reader as fr
    data = _pdf_report()
    with pdfplumber.open(io.BytesIO(data)) as pdf:
        page = pdf.pages[0]
        boxes = [(i["x0"], i["top"], i["x1"], i["bottom"]) for i in page.images]
        whole = fr.pdf_page_crops(page, boxes, 150)
        monkeypatch.setattr(fr, "_OCR_MAX_PIXELS", 1_000_000)             # this page is now "very large"
        drawn = []
        real = type(page).to_image
        monkeypatch.setattr(type(page), "to_image", lambda self, **k: drawn.append(k) or real(self, **k))
        alone = fr.pdf_page_crops(page, boxes, 150)
    assert not drawn                                                     # the page was never drawn whole
    assert len(alone) == len(whole) == 1
    (a,), (b,) = whole, alone
    assert abs(a.size[0] - b.size[0]) <= 2 and abs(a.size[1] - b.size[1]) <= 2
    w, h = min(a.size[0], b.size[0]), min(a.size[1], b.size[1])
    diff = np.abs(np.asarray(a.convert("L"))[:h, :w].astype(int) - np.asarray(b.convert("L"))[:h, :w].astype(int))
    assert diff.mean() < 20                                              # the same picture


# ── after the merge ─────────────────────────────────────────────────────────

def test_a_scan_does_not_close_a_vulnerability_found_by_hand():
    prev = [
        {"id": 1, "title": "Stored XSS in the comment field", "target": "https://portal.test/blog",
         "status": "Non-Compliant", "source_tool": "Manual entry", "cve_list": [], "history": []},
        {"id": 2, "title": "SSL Self-Signed Certificate", "target": "portal.test:443",
         "status": "Non-Compliant", "source_tool": "Nessus", "cve_list": [], "history": []},
    ]
    current = [{"title": "TLS Version 1.0 Protocol Detection", "target": "portal.test:443", "status": "Non-Compliant",
                "cve_list": [], "dedup_key": "nessus:104743|target:portal.test:443"}]
    out = rt.compare(prev, current, 2)
    assert out["updates"][1]["retest_status"] == rt.NOT_RETESTED and out["updates"][1]["status"] is None
    assert out["updates"][2]["retest_status"] == rt.FIXED                         # the scanner's own: fixed


def test_the_report_says_no_recommendation_was_given_for_a_manual_finding_without_one():
    manual = {"source_tool": "Manual entry", "severity": "HIGH", "recommendation": ""}
    assert export_mod._vapt_remediation(manual) == "No recommendation was given for this finding."
    scanned = {"source_tool": "Nessus", "severity": "HIGH", "recommendation": ""}
    assert "scanner gave no remediation" in export_mod._vapt_remediation(scanned)


def test_the_page_previews_the_report_before_merging_it():
    assert 'id="btn-import-vulnerabilities"' in HTML and 'accept=".docx,.pdf,.pptx,.html,.htm,.xlsx,.xls,.csv"' in HTML
    assert 'id="manual-import-modal"' in HTML and 'id="link-vuln-template"' in HTML and 'id="vapt-manual-hint"' in HTML
    for url in ("/audit/findings/manual-import/preview", "/audit/findings/manual-import/merge",
                "/audit/findings/manual-import/${imp.token}", "/audit/vapt/manual-template"):
        assert url in JS, url
    merge = JS[JS.index("async function confirmManualImport("):]
    assert "await loadFindings();" in merge[:merge.index("\n}\n")]
    assert 'String((f && f.source_tool) || "").trim().toLowerCase() === "manual entry"' in JS
