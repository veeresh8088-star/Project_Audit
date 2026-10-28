# -*- coding: utf-8 -*-
"""What an uploaded pentest report becomes, checked as a senior VAPT auditor
checks a report before it goes to the client.

    pytest dev_only/tests/test_vapt_review_accuracy.py -v

A review of an imported report and a scanned one, field by field against the
tester's own reports, found seven things the client would have read wrong:

1. CIA impact was guessed from keywords that missed whole classes: an SQL
   injection read "C:NONE | I:HIGH | A:NONE" beside a screenshot of the users
   table it dumped, an OTP brute force "A:MEDIUM", weak TLS "not determined",
   and Burp's informational "Cacheable HTTPS response" "C:HIGH". It is now
   read from the weakness -- MITRE CWE's Common Consequences -- at the level
   of the finding's severity, and marked estimated. A vector still decides.
2. A report with a summary table and a section per finding lost the section's
   words: the description was the table row again.
3. The Word report's 2.4 Tactical Recommendations, with no AI summary, told
   every client to disable CBC cipher suites and add HSTS.
4. The Word report's 1.3 said "CVSSv4.0 base metrics are calculated"; none are.
5. A two-page PDF's footer was read into the proof of concept above it.
6. A manual finding was described in a scanner's words ("Scanner: Manual
   entry", "Plugin Output:", "Confidence: Certain", "Tools Used: Manual entry").
7. The generic developer steps said to re-run the scan, under findings no
   scan finds again.
"""
import io
import json
import os

import pytest
from docx import Document
from PIL import Image, ImageDraw
from pypdf import PdfReader

from src.backend.vapt import manual_report as mr
from src.backend.vapt.parsers import control_mapper as cm
from src.backend.vapt.parsers.finding_schema import Finding as PF
from src.backend.reports import export as rx
import src.backend.api.audit as audit_ep
from src.database.db import AuditReport, Finding

from dev_only.tests.test_vapt_retest_flow import (  # noqa: F401  (env is a fixture)
    _evidence, _scan, _session, env)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
JS = io.open(os.path.join(ROOT, "src", "frontend", "app.js"), encoding="utf-8").read()
HTML = io.open(os.path.join(ROOT, "src", "frontend", "index.html"), encoding="utf-8").read()


def _png(text):
    im = Image.new("RGB", (520, 240), (248, 250, 252))
    d = ImageDraw.Draw(im)
    d.rectangle([0, 0, 519, 30], fill=(30, 41, 59))
    d.text((10, 50), text, fill=(15, 23, 42))
    buf = io.BytesIO()
    im.save(buf, "PNG")
    return buf.getvalue()


def _cia(title, severity, refs=(), **kw):
    f = PF(title=title, severity=severity, cve_list=list(refs), description="", remediation="", **kw)
    return cm.evaluate_cia_and_pii_impact(f)[0]


# ── 1. CIA impact, from the weakness ─────────────────────────────────────────

@pytest.mark.parametrize("title,severity,refs,expected", [
    ("SQL Injection in login", "CRITICAL", ["CWE-89"], "C:HIGH | I:HIGH | A:HIGH (estimated from CWE-89)"),
    ("No rate limiting on OTP verification", "MEDIUM", ["CWE-307"],
     "C:MEDIUM | I:MEDIUM | A:NONE (estimated from CWE-307)"),
    ("TLS 1.0 and weak ciphers enabled", "MEDIUM", ["CWE-326"], "C:MEDIUM | I:NONE | A:NONE (estimated from CWE-326)"),
    ("Directory listing on the backup folder", "LOW", ["CWE-548"], "C:LOW | I:NONE | A:NONE (estimated from CWE-548)"),
    ("Cacheable HTTPS response", "INFO", ["CWE-524", "CWE-525"], "C:NONE | I:NONE | A:NONE"),
    ("Stored Cross-Site Scripting in product reviews", "HIGH", ["CWE-79"],
     "C:HIGH | I:HIGH | A:NONE (estimated from CWE-79)"),
    ("Server-Side Request Forgery in image import", "CRITICAL", ["CWE-918"],
     "C:HIGH | I:HIGH | A:NONE (estimated from CWE-918)"),
    ("Insecure Direct Object Reference on invoice download", "HIGH", ["CWE-639"],
     "C:HIGH | I:HIGH | A:NONE (estimated from CWE-639)"),
])
def test_the_cia_impact_is_the_weaknesss_at_the_findings_severity(title, severity, refs, expected):
    assert _cia(title, severity, refs) == expected


def test_a_finding_with_no_cwe_is_read_by_its_title_and_otherwise_not_determined():
    assert _cia("OS Command Injection in ping tool", "CRITICAL") == "C:HIGH | I:HIGH | A:HIGH (estimated from CWE-78)"
    assert _cia("No rate limiting on OTP verification", "MEDIUM").endswith("(estimated from CWE-307)")
    assert _cia("Rate limiting missing on the search API", "LOW") == "C:NONE | I:NONE | A:LOW (estimated from CWE-770)"
    assert _cia("Something the tester named oddly", "HIGH") == "Not determined - requires auditor assessment"


def test_a_category_or_a_too_broad_cwe_is_passed_over():
    """Burp files a cookie flag under CWE-16, a category, not a weakness."""
    assert _cia("Cookie without HttpOnly flag set", "LOW", ["CWE-16"]) == \
        "C:LOW | I:LOW | A:NONE (estimated from CWE-1004)"
    assert _cia("SQL Injection in login", "HIGH", ["CWE-20", "CWE-89"]).endswith("(estimated from CWE-89)")


def test_xss_claims_no_availability_and_deserialization_claims_confidentiality():
    """MITRE lists availability for XSS only combined with other flaws, and
    files deserialization's code execution under "Other"."""
    assert _cia("Reflected XSS", "HIGH", ["CWE-79"]) == "C:HIGH | I:HIGH | A:NONE (estimated from CWE-79)"
    assert _cia("Insecure deserialization", "CRITICAL", ["CWE-502"]) == \
        "C:HIGH | I:HIGH | A:HIGH (estimated from CWE-502)"


def test_a_vector_still_decides_and_is_not_marked_estimated():
    v = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    assert _cia("SQL Injection in login", "HIGH", ["CWE-89"], cvss_vector=v) == "C:HIGH | I:NONE | A:NONE"


def test_pqc_findings_keep_their_own_rules():
    assert _cia("RSA-2048 certificate", "HIGH", source_tool="PQC-Scan") == "C:HIGH | I:HIGH | A:NONE"
    # PQC's risk score reads a level out of the estimated string as before.
    assert cm._cia_letter_score("C:HIGH | I:LOW | A:HIGH (estimated from CWE-89)", "A") == 5
    assert cm._cia_letter_score("C:MEDIUM | I:NONE | A:NONE (estimated from CWE-326)", "C") == 3


def test_the_consequences_ship_in_the_cwe_file_beside_its_mitigations():
    with io.open(os.path.join(ROOT, "src", "backend", "knowledge", "cwe_mitigations.json"), encoding="utf-8") as fh:
        data = json.load(fh)
    assert data["impact"]["CWE-89"]["scopes"][:3] == ["Confidentiality", "Integrity", "Availability"]
    assert data["impact"]["CWE-307"]["scopes"] == ["Access Control"]
    assert data["impact"]["CWE-548"]["scopes"] == ["Confidentiality"]
    assert data["cwe"]["CWE-89"]["mitigations"], "the mitigations are still there"


# ── 2. a summary table, then a section per finding ───────────────────────────

def _summary_and_sections_docx(overview=False):
    """A findings table, then each finding's heading with the tester's words
    and screenshots under it -- no Severity line: the table rates them."""
    import docx
    from docx.shared import Cm
    doc = docx.Document()
    doc.add_heading("Web Application Security Assessment", 0)
    doc.add_heading("Findings Summary", 1)
    rows = [("Sr. No", "Vulnerability", "Severity", "CVE/CWE", "Affected Host"),
            ("1", "Reflected Cross-Site Scripting", "High", "CWE-79", "https://shop.test/search"),
            ("2", "SQL Injection in login", "Critical", "CWE-89", "https://shop.test/login")]
    t = doc.add_table(rows=len(rows), cols=5)
    for r, row in enumerate(rows):
        for c, v in enumerate(row):
            t.rows[r].cells[c].text = v
    if overview:
        doc.add_paragraph("The two issues below need fixing:")
        doc.add_paragraph("Reflected Cross-Site Scripting")
        doc.add_paragraph("SQL Injection in login")
    for title, words, shot in (
            ("1. Reflected Cross-Site Scripting", "The q parameter of /search is reflected without encoding.",
             "Alert box after injecting a script in q"),
            ("2. SQL Injection in login", "The username field is concatenated into the SQL query.",
             "Users table dumped with UNION SELECT")):
        doc.add_heading(title, 2)
        doc.add_paragraph(words)
        doc.add_paragraph().add_run().add_picture(io.BytesIO(_png(shot)), width=Cm(12))
        doc.add_paragraph(f"Figure: {shot}")
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


@pytest.mark.parametrize("overview", [False, True])
def test_imported_each_finding_keeps_its_sections_words_and_screenshots(overview):
    read = mr.read_report("pentest.docx", _summary_and_sections_docx(overview))
    by = {f["title"]: f for f in read["findings"]}
    assert set(by) == {"Reflected Cross-Site Scripting", "SQL Injection in login"}, read
    sqli = by["SQL Injection in login"]
    assert sqli["description"] == "The username field is concatenated into the SQL query."
    assert (sqli["severity"], sqli["target"], sqli["refs"]) == ("CRITICAL", "https://shop.test/login", ["CWE-89"])
    assert [i["description"] for i in sqli["images"]] == ["Users table dumped with UNION SELECT"]
    assert by["Reflected Cross-Site Scripting"]["description"] == \
        "The q parameter of /search is reflected without encoding."


def test_the_scan_takes_each_findings_description_from_its_section(env):
    S = env["S"]
    rid = _session(S, "summary-sections")
    result = _scan("summary-sections", [_evidence(env, rid, "vapt_report.docx", _summary_and_sections_docx())])
    s = S()
    try:
        rows = {r.control_name: r for r in s.query(Finding).filter(Finding.report_id == rid).all()}
    finally:
        s.close()
    assert set(rows) == {"Reflected Cross-Site Scripting", "SQL Injection in login"}, result
    sqli = rows["SQL Injection in login"]
    assert sqli.description == "The username field is concatenated into the SQL query."
    assert "Row as written" not in rows["Reflected Cross-Site Scripting"].description
    assert sqli.source_tool == "Pentest Report"
    assert sqli.cia_impact == "C:HIGH | I:HIGH | A:HIGH (estimated from CWE-89)"


# ── 5. a two-page PDF's footer ───────────────────────────────────────────────

def _two_page_pdf():
    from fpdf import FPDF

    class Report(FPDF):
        def footer(self):
            self.set_y(-15)
            self.set_font("Helvetica", "", 8)
            self.cell(0, 5, "Example Shop - Confidential", align="C", new_x="LMARGIN", new_y="NEXT")
            self.cell(0, 4, f"Page {self.page_no()} of 2", align="C")

    pdf = Report()
    for n, (title, sev, host, proof) in enumerate((
            ("TLS 1.0 and weak ciphers enabled", "Medium", "10.20.30.40:443",
             "sslscan 10.20.30.40:443 lists TLSv1.0 enabled and DES-CBC3-SHA accepted."),
            ("Directory listing on the backup folder", "Low", "http://10.20.30.41/backup/",
             "Browsing to /backup/ shows 'Index of /backup'.")), 1):
        pdf.add_page()
        pdf.set_font("Helvetica", "B", 13)
        pdf.cell(0, 9, f"{n}. {title} ({sev})", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 10)
        for line in (f"Affected Host: {host}", "Description: Found by hand during the test.",
                     f"Proof of Concept: {proof}"):
            pdf.cell(0, 6, line, new_x="LMARGIN", new_y="NEXT")
    return bytes(pdf.output())


def test_a_two_page_reports_footer_is_not_read_into_a_finding():
    read = mr.read_report("infra.pdf", _two_page_pdf())
    by = {f["title"]: f for f in read["findings"]}
    assert by["TLS 1.0 and weak ciphers enabled"]["poc"] == \
        "sslscan 10.20.30.40:443 lists TLSv1.0 enabled and DES-CBC3-SHA accepted."
    assert "Confidential" not in json.dumps([{k: v for k, v in f.items() if k != "images"} for f in read["findings"]])


# ── 3. Tactical Recommendations ──────────────────────────────────────────────

def _f(title, severity, recommendation, **kw):
    return dict({"title": title, "severity": severity, "recommendation": recommendation,
                 "status": "Non-Compliant", "source_tool": "Manual entry"}, **kw)


def test_tactical_recommendations_are_the_open_findings_own_fixes_most_severe_first():
    fs = rx._vapt_severity_order([
        _f("Directory listing on the backup folder", "LOW", "Turn off directory listing and move backups out of the web root."),
        _f("SQL Injection in login", "CRITICAL",
           "- The /login endpoint is vulnerable to SQL injection via the login query.\n"
           "- Replace all dynamic SQL queries with parameterized statements or prepared statements.\n"
           "- This fix prevents unauthorized database access."),
        _f("An old finding the retest closed", "HIGH", "Patch it.", status="Closed"),
        _f("Cacheable HTTPS response", "INFO", "Return Cache-Control: no-store."),
    ])
    lines = rx._vapt_tactical_lines(fs)
    assert lines[1:] == [
        "1. Critical (P1, immediate) - SQL Injection in login (FN-01): Replace all dynamic SQL queries with "
        "parameterized statements or prepared statements.",
        "2. Low (P4, administrative) - Directory listing on the backup folder (FN-03): Turn off directory listing "
        "and move backups out of the web root."]
    assert "CBC" not in " ".join(lines)


def test_mitres_guidance_standing_in_for_a_missing_fix_stays_labelled_as_mitres():
    """A report that gave no fix: section 3 prints MITRE's guidance under its
    label; 2.4 printed its first sentence as if the tester had written it."""
    sqli = _f("SQL Injection in login", "CRITICAL", "", remediation_actionable=cm.get_actionable_remediation(
        PF(title="SQL Injection in login", severity="CRITICAL", remediation="")))
    line = rx._vapt_tactical_lines([sqli])[1]
    assert line.startswith("1. Critical (P1, immediate) - SQL Injection in login (FN-01): General guidance "
                           "(MITRE CWE-89), not from the report: "), line


def test_the_summarys_own_recommendations_still_come_first_and_the_rest_are_counted():
    assert rx._vapt_tactical_lines([_f("x", "HIGH", "Fix x.")], "1. Fix SQLi now.") == ["1. Fix SQLi now."]
    many = [_f(f"Finding {n}", "MEDIUM" if n < 9 else "LOW", "Fix it.") for n in range(11)]
    lines = rx._vapt_tactical_lines(many)
    assert len(lines) == 10 and lines[-1] == "9. The remaining 3 (1 Medium, 2 Low), as section 3 describes for each."
    assert rx._vapt_tactical_lines([_f("x", "INFO", "")]) == ["No open vulnerability needs remediation in this assessment."]


# ── 6 and 7. the words of a manual finding; the re-test step ─────────────────

def test_a_manual_finding_is_named_as_manual_testing():
    m = {"source_tool": "Manual entry", "confidence": "Certain"}
    assert rx._vapt_scanner(m) == "Manual testing" and rx._vapt_confidence(m) == "Confirmed (manual)"
    assert rx._vapt_no_score(m) == "No CVSS score given by the tester"
    assert rx._vapt_scanner({"source_tool": "Pentest Report"}) == "Manual testing"
    burp = {"source_tool": "Burp Suite", "confidence": "firm"}
    assert rx._vapt_scanner(burp) == "Burp Suite" and rx._vapt_confidence(burp) == "Firm"
    assert rx._vapt_no_score(burp) == "No CVSS score assigned by Burp Suite"
    poc = "Target Host: x\nCWE(s):      CWE-89\nScanner:     Manual entry (auditor)\nPlugin Output:\nGET /x"
    assert rx._vapt_manual_poc(poc, m) == "Target Host: x\nCWE(s):      CWE-89\nTested by:   Manual testing\nProof:\nGET /x"
    assert rx._vapt_manual_poc(poc, burp) == poc
    assert rx._vapt_tools([m, {"source_tool": "Pentest Report"}, burp]) == ["Manual testing", "Burp Suite"]
    assert rx._vapt_tools([m], "Burp Suite Professional, sslscan, nmap") == ["Burp Suite Professional, sslscan, nmap"]


def test_the_generic_steps_say_re_test_not_re_run_the_scan():
    steps = cm.get_actionable_remediation(PF(title="Odd", severity="MEDIUM", remediation="Lock the OTP after 5 tries."))
    assert "Re-test the affected target after the fix" in steps and "re-running the scan" not in steps
    patch = cm.get_actionable_remediation(PF(title="Old Apache", severity="HIGH", cve_list=["CVE-2021-41773"]))
    assert "re-running the scan" not in patch


# ── the rendered reports ─────────────────────────────────────────────────────

MANUAL_ROWS = [
    dict(control_id="VAPT-1", control_name="Server-Side Request Forgery in image import", severity="CRITICAL",
         severity_score=9.1, status="Non-Compliant", target="https://media.example.test/import?url=",
         description="The image import fetches any URL the user gives.",
         recommendation="Allow only external image hosts; block private and link-local address ranges.",
         evidence_snippet="Target Host: https://media.example.test/import?url=\nCWE(s):      CWE-918\n"
                          "Scanner:     Manual entry (auditor)\nPlugin Output:\nGET /import?url=http://169.254.169.254/",
         source_tool="Manual entry", confidence="Certain", cve_refs="CWE-918",
         cia_impact="C:HIGH | I:HIGH | A:NONE (estimated from CWE-918)"),
    dict(control_id="VAPT-2", control_name="No rate limiting on OTP verification", severity="MEDIUM",
         severity_score=0.0, status="Non-Compliant", target="https://shop.example.test/api/otp/verify",
         description="The OTP accepts unlimited attempts.", recommendation="Lock the OTP after 5 wrong attempts.",
         evidence_snippet="Target Host: https://shop.example.test/api/otp/verify\nScanner:     Manual entry (auditor)\n"
                          "Plugin Output:\nBurp Intruder sent 1,000 guesses.",
         source_tool="Manual entry", confidence="Certain", cve_refs="CWE-307"),
]


@pytest.fixture
def exported(env):
    S = env["S"]
    s = S()
    rep = AuditReport(session_id="review-export", session_title="review-export", framework="VAPT Framework Controls",
                      created_by="a", status="Completed")
    s.add(rep)
    s.flush()
    for row in MANUAL_ROWS:
        s.add(Finding(report_id=rep.id, **row))
    s.commit()
    s.close()
    q = "session_id=review-export&brand_tools_used=Burp%20Suite%20Professional,%20sslscan,%20nmap"
    c = env["client"]
    docx = Document(io.BytesIO(c.get(f"/api/audit/export/docx?{q}").content))
    word = "\n".join(p.text for p in docx.paragraphs) + "\n" + "\n".join(
        cell.text for t in docx.tables for r in t.rows for cell in r.cells)
    pdf = c.get(f"/api/audit/export/pdf?{q}")
    assert pdf.status_code == 200, pdf.text[:300]
    text = " ".join(" ".join(p.extract_text() or "" for p in PdfReader(io.BytesIO(pdf.content)).pages).split())
    return word, text


def test_both_reports_print_the_fixes_the_findings_give_as_tactical_recommendations(exported):
    word, pdf = exported
    first = ("1. Critical (P1, immediate) - Server-Side Request Forgery in image import (FN-01): Allow only external "
             "image hosts; block private and link-local address ranges.")
    assert first in word and first in pdf
    for text in (word, pdf):
        assert "CBC" not in text and "Strict-Transport-Security" not in text
        assert "secure SDLC" not in text


def test_both_reports_say_how_scores_and_cia_impact_were_arrived_at(exported):
    word, pdf = exported
    assert "CVSSv4.0 base metrics are calculated" not in word
    assert "No score is calculated for this report" in word
    for text in (word, pdf):
        assert "estimated from its weakness (MITRE CWE, Common Consequences)" in text


def test_both_reports_name_a_manual_finding_as_manual_testing(exported):
    word, pdf = exported
    assert "Confidence: Confirmed (manual)" in word and "Tool: Manual testing" in word
    assert "No CVSS score given by the tester" in word and "No CVSS score given by the tester" in pdf
    for text in (word, pdf):
        assert "Tested by:" in text and "Manual entry (auditor)" not in text and "Plugin Output" not in text
        assert "Burp Suite Professional, sslscan, nmap" in text


# ── the page ─────────────────────────────────────────────────────────────────

def test_report_exporter_takes_the_tools_used_for_this_session():
    assert 'id="brand-tools-used"' in HTML
    assert '"brand-order-ref", "brand-tools-used"]' in JS
    assert "&brand_tools_used=${toolsUsed}" in JS
    assert "brand_tools_used" in audit_ep._REPORT_BRANDING_FIELDS
