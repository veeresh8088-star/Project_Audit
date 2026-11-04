# -*- coding: utf-8 -*-
"""The VAPT report on the owner's template, "VAPT report Sample.docx".

    pytest dev_only/tests/test_vapt_report_template.py -v

The owner asked for the VAPT Word and PDF report to be the template line for
line, every page but the first, which is the app's own cover; the template's
blank tables filled with what the app knows; a retest's report adding a Status
row to each vulnerability. The template is beside the app on the owner's
machines and in the image, not in git: without it these tests skip and the
programmatic report (its own tests) is used.
"""
import io
import os
import re

import pytest

from src.backend.reports import vapt_template as vt

pytestmark = [pytest.mark.vapt_template,
              pytest.mark.skipif(vt.template_path() is None, reason="VAPT report Sample.docx is not here")]

META = {"brand_firm": "Acme Security Labs", "brand_client": "Bank of Testland", "brand_auditor": "Asha Rao",
        "brand_reviewer": "Vikram Shah", "brand_approver": "Meera Iyer", "brand_docid": "ACME-VAPT-0042",
        "brand_report_date": "02-November-2026", "brand_audit_dates": "20-24 October 2026"}


def _findings():
    base = {"recommendation": "Use parameterised queries.", "source_tool": "Burp Suite"}
    return [
        dict(base, control_id="VAPT-1", title="SQL injection (/catalog/filter [category parameter])", severity="HIGH",
             target="https://shop.test/catalog/filter", description="The category parameter is injectable.",
             evidence_snippet="GET /catalog/filter?category=1' HTTP/1.1", cve_list=["CVE-2021-1234", "CWE-89"],
             status="Non-Compliant", final_result="NON_COMPLIANT",
             custom_fields='[{"name": "Ticket", "value": "JIRA-77"}]'),
        dict(base, control_id="VAPT-2", title="Telnet open", severity="MEDIUM", source_tool="Nessus",
             target="10.0.0.5:23/tcp", description="Telnet sends credentials in clear text.",
             evidence_snippet="23/tcp open telnet", status="Non-Compliant", final_result="NON_COMPLIANT"),
        dict(base, control_id="VAPT-3", title="Server banner", severity="INFO", source_tool="Nessus",
             target="93.184.216.34:443/tcp", description="Server: nginx", evidence_snippet="Server: nginx",
             status="Informational", final_result="NON_COMPLIANT"),
    ]


def _doc(findings=None, meta=None):
    from docx import Document
    data = vt.build_docx("VAPT - shop", _findings() if findings is None else findings, [], "FINAL",
                         metadata=META if meta is None else meta)
    assert data
    return Document(io.BytesIO(data)), data


def _texts(doc):
    from docx.oxml.ns import qn
    return [" ".join("".join(t.text or "" for t in p.iter(qn("w:t"))).split())
            for p in doc.element.body.iter(qn("w:p"))]


def _table(doc, *words):
    return next(t for t in doc.tables if all(w in " ".join(c.text for c in t.rows[0].cells) for w in words))


def test_page_one_is_the_apps_cover_and_the_templates_is_gone():
    doc, data = _doc()
    text = " ".join(_texts(doc))
    assert doc.element.body[0].tag.endswith("tbl") and "Registered Office" in doc.tables[0].rows[0].cells[0].text
    # The offices stand along the foot of the cover (test_vapt_cover.py), here too.
    from docx.oxml.ns import qn
    place = doc.tables[0]._tbl.tblPr.find(qn("w:tblpPr"))
    assert place is not None and place.get(qn("w:tblpYSpec")) == "bottom"
    assert "For: Bank of Testland" in text
    assert "Clinet Address" not in text and "Submitted to:" not in text
    # Its pictures leave the file too: only the template's two diagrams and the logo remain.
    import zipfile
    media = [n for n in zipfile.ZipFile(io.BytesIO(data)).namelist() if n.startswith("word/media/")]
    assert len(media) <= 3, media


def test_every_other_page_is_the_template_line_for_line():
    """Each line of the template after its cover is in the report, in order
    -- its placeholders filled -- with the findings in its tables."""
    from docx import Document
    tpl = _texts(Document(vt.template_path()))
    tpl = [t for t in tpl[tpl.index("Document Control"):] if t]
    doc, _ = _doc()
    out = [t for t in _texts(doc) if t]
    fill = {"<Company>": "Acme Security Labs", "<Client Details>": "Bank of Testland", "<Client>": "Bank of Testland",
            "STPI aids": "Acme Security Labs aids", "STPI rigorously": "Acme Security Labs rigorously",
            "from Dates": "from 20-24 October 2026", "Details of web App": "https://shop.test/",
            "Application details": "https://shop.test/"}
    # The cells the app fills, and the template's own sample rows it replaces.
    filled = {"ID", "Date", "DAte", "1.0", "NMAP", "7.94", "HCL Appscan", "10.10.0", "Kali Linux", "2025.2",
              "Manual Audit", "-", "Open Source", "Licensed"}
    i = 0
    missing = []
    for line in tpl:
        if "Vulnerability No" in line or line in ("Vulnerability Name", "Severity", "Description", "Location", "Impact",
                                                   "Vulnerable Parameter", "Recommendation") \
                or line.startswith(("References (CVE", "Proof of Concept")):
            continue                       # the template's own observation tables are the findings' now
        if line in filled or line.isdigit():
            continue
        for a, b in fill.items():
            line = line.replace(a, b)
        try:
            i = out.index(line, i) + 1
        except ValueError:
            missing.append(line)
    assert missing == []


def test_the_document_control_tables_hold_what_the_app_knows():
    doc, _ = _doc()
    prep = {r.cells[0].text.strip(): r.cells[-1].text.strip() for r in _table(doc, "Document Preparation").rows[1:]}
    assert prep["Document ID"] == "ACME-VAPT-0042" and prep["Prepared by"] == "Asha Rao"
    assert prep["Reviewed & Approved by"] == "Vikram Shah / Meera Iyer" and prep["Released by"] == "Meera Iyer"
    assert prep["Release date"] == "02-November-2026" and prep["Document Version"] == "1.0"
    hist = _table(doc, "Document Change History").rows
    assert [c.text.strip() for c in hist[2].cells] == ["1.0", "02-November-2026",
                                                       "Round-I Report - First submission to customer"]
    team = [[c.text.strip() for c in r.cells][:3] for r in _table(doc, "Designation", "Email").rows[1:4]]
    assert team == [["1", "Asha Rao", "Lead Auditor"], ["2", "Vikram Shah", "Reviewer"], ["3", "Meera Iyer", "Approver"]]


def test_scope_and_tools_come_from_the_findings():
    doc, _ = _doc()
    scope = {r.cells[1].text.strip(): r.cells[-1].text.strip() for r in _table(doc, "Asset Description").rows[1:]}
    assert scope["URL"] == "https://shop.test/"
    assert scope["Internal IP Address"] == "10.0.0.5" and scope["Public IP Address"] == "93.184.216.34"
    tools = [[c.text.strip() for c in r.cells] for r in _table(doc, "Name of Tool").rows[1:]]
    assert tools == [["1", "Burp Suite", "-", "Licensed"], ["2", "Nessus", "-", "Licensed"]]


def test_each_finding_is_a_row_of_the_list_and_a_table_of_its_own():
    doc, _ = _doc()
    rows = [[c.text.strip() for c in r.cells] for r in _table(doc, "Vulnerable location").rows[1:]]
    assert [r[0] for r in rows] == ["1", "2", "3"]
    assert rows[0][1:4] == ["https://shop.test/catalog/filter", "category parameter",
                            "SQL injection (/catalog/filter [category parameter])"]
    vt_tables = [t for t in doc.tables if t.rows[0].cells[0].text.startswith("Vulnerability No")]
    assert [t.rows[0].cells[0].text for t in vt_tables] == ["Vulnerability No. 1", "Vulnerability No. 2",
                                                           "Vulnerability No. 3"]
    first = {r.cells[0].text.strip(): r.cells[-1].text.strip() for r in vt_tables[0].rows[1:]}
    assert first["Vulnerability Name"].startswith("SQL injection") and first["Severity"] == "High"
    assert first["Location"] == "https://shop.test/catalog/filter" and first["Vulnerable Parameter"] == "category parameter"
    assert "Use parameterised queries." in first["Recommendation"]
    assert "GET /catalog/filter?category=1'" in first["Proof of Concept and Steps of Verification of Vulnerability"]
    assert first.get("Ticket") == "JIRA-77"                     # the auditor's own field
    assert "Status" not in first                                # a first report: as the template


def test_the_severity_cell_takes_the_templates_colour():
    from docx.oxml.ns import qn
    doc, _ = _doc()
    fills = []
    for t in doc.tables:
        if t.rows[0].cells[0].text.startswith("Vulnerability No"):
            row = next(r for r in t.rows if r.cells[0].text.strip() == "Severity")
            fills.append(row.cells[-1]._tc.find(qn("w:tcPr")).find(qn("w:shd")).get(qn("w:fill")))
    assert fills == ["FF0000", "ED7D31", "8EAADB"]


def test_a_retests_report_adds_a_status_row():
    meta = dict(META, vapt_rounds=[{"round": 1, "date": "2026-10-20"}, {"round": 2, "date": "2026-11-01"}],
                vapt_report_round=2)
    findings = _findings()
    findings[1].update(status="Closed", final_result="CLOSED")
    doc, _ = _doc(findings, meta)
    status = []
    for t in doc.tables:
        if t.rows[0].cells[0].text.startswith("Vulnerability No"):
            labels = [r.cells[0].text.strip() for r in t.rows]
            assert labels[labels.index("Severity") + 1] == "Status"
            status.append(t.rows[labels.index("Status")].cells[-1].text.strip())
    assert sorted(status) == ["Closed", "Open", "Open"]
    hist = [[c.text.strip() for c in r.cells] for r in _table(doc, "Document Change History").rows[2:]]
    assert [h[0] for h in hist] == ["1.0", "2.0"] and hist[1][2].startswith("Round-II Report")


def test_no_findings_still_gives_the_templates_report():
    doc, _ = _doc([])
    rows = [[c.text.strip() for c in r.cells] for r in _table(doc, "Vulnerable location").rows[1:]]
    assert rows == [["-", "-", "-", "No vulnerabilities were found", "-"]]


# ── The Executive Summary (the owner, 2026-11-04: the old report's bars, and
# a structured summary rather than two lines) ────────────────────────────────

def _summary(doc):
    """What stands between "Executive Summary" and "List of Vulnerable Points":
    ("p", text, bold) for a paragraph, ("tbl", element) for a table."""
    from docx.oxml.ns import qn
    body = list(doc.element.body)
    texts = ["".join(t.text or "" for t in el.iter(qn("w:t"))).strip() for el in body]
    start = texts.index("Executive Summary")
    end = next(i for i in range(start, len(body)) if texts[i].startswith("List of Vulnerable Points"))
    out = []
    for el, text in zip(body[start + 1:end], texts[start + 1:end]):
        if el.tag == qn("w:tbl"):
            out.append(("tbl", el))
        else:
            out.append(("p", " ".join(text.split()), el.find(".//" + qn("w:b")) is not None))
    return out


def _grid(tbl):
    from docx.oxml.ns import qn
    return [["".join(t.text or "" for t in tc.iter(qn("w:t"))).strip() for tc in tr.findall(qn("w:tc"))]
            for tr in tbl.findall(qn("w:tr"))]


def test_the_executive_summary_is_in_parts():
    doc, _ = _doc()
    parts = _summary(doc)
    labels = [x[1] for x in parts if x[0] == "p" and x[2]]
    assert labels == ["Overall Risk Rating", "Findings by Severity", "Graphical Summary", "Key Findings",
                      "Recommended Actions"]
    assert parts[0][1] == ("Based on the assessment, 2 open vulnerabilities have been found in the target scope "
                           "which are categorized as follows, with 1 further informational observation(s):")
    # The labels are bold lines, not headings: the Contents stay the template's.
    from docx.oxml.ns import qn
    for kind, *rest in parts:
        if kind == "p" and rest[1]:
            p_el = next(el for el in doc.element.body.iter(qn("w:p"))
                        if " ".join("".join(t.text or "" for t in el.iter(qn("w:t"))).split()) == rest[0])
            pstyle = p_el.find(qn("w:pPr") + "/" + qn("w:pStyle"))
            assert pstyle is None or not pstyle.get(qn("w:val")).lower().startswith("heading"), rest[0]


def test_the_overall_risk_and_the_counts_by_severity():
    doc, _ = _doc()
    tables = [x[1] for x in _summary(doc) if x[0] == "tbl"]
    assert _grid(tables[0]) == [["Overall risk", "High", "Highest CVSS score", "Not scored"]]
    assert _grid(tables[1]) == [["Critical", "High", "Medium", "Low", "Informational", "Open", "Closed", "Total"],
                                ["0", "1", "1", "0", "1", "3", "0", "3"]]
    from docx.oxml.ns import qn
    fills = [tc.find(qn("w:tcPr")).find(qn("w:shd")).get(qn("w:fill"))
             for tc in tables[1].findall(qn("w:tr"))[0].findall(qn("w:tc"))]
    assert fills[:5] == ["C00000", "FF0000", "ED7D31", "FFFF00", "8EAADB"]   # the template's severity colours


def test_the_bars_are_as_long_as_their_counts():
    """The old report's Graphical Summary: a bar per row, its length its count
    against the longest, the count after it; no bar for a zero."""
    from docx.oxml.ns import qn
    doc, _ = _doc()
    bars = [x[1] for x in _summary(doc) if x[0] == "tbl"][2]
    got = {}
    for tr in bars.findall(qn("w:tr")):
        label_tc, bar_tc = tr.findall(qn("w:tc"))
        label = "".join(t.text or "" for t in label_tc.iter(qn("w:t")))
        runs = bar_tc.findall(".//" + qn("w:r"))
        shd = runs[0].find(qn("w:rPr") + "/" + qn("w:shd"))
        got[label] = (len(runs[0].find(qn("w:t")).text) if shd is not None else 0,
                      shd.get(qn("w:fill")) if shd is not None else None,
                      "".join(t.text or "" for t in bar_tc.iter(qn("w:t"))).strip(chr(160) + " "))
    assert got == {"Critical": (0, None, "0"), "High": (16, "FF0000", "1"), "Medium": (16, "ED7D31", "1"),
                   "Low": (0, None, "0"), "Informational": (16, "8EAADB", "1"), "Open": (48, "B91C1C", "3"),
                   "Closed": (0, None, "0")}


def test_key_findings_and_actions_name_each_vulnerability_by_its_number():
    doc, _ = _doc()
    lines = [x[1] for x in _summary(doc) if x[0] == "p" and not x[2]]
    assert "1. SQL injection (/catalog/filter [category parameter]) - High (Vulnerability No. 1)" in lines
    assert "2. Telnet open - Medium (Vulnerability No. 2)" in lines
    assert not any("Server banner" in x for x in lines)       # informational: not a vulnerability
    assert "1. P2 (High) - Vulnerability No. 1: Use parameterised queries." in lines


def test_the_scans_own_recommendations_replace_the_list():
    meta = dict(META, report_narrative={"overview": "The shop's catalogue is injectable.",
                                        "recommendations": "Fix the SQL injection first.\nThen close telnet."})
    doc, _ = _doc(meta=meta)
    lines = [x[1] for x in _summary(doc) if x[0] == "p" and not x[2]]
    assert lines[1] == "The shop's catalogue is injectable."
    actions = lines[lines.index("Fix the SQL injection first."):]
    assert actions[:2] == ["Fix the SQL injection first.", "Then close telnet."]
    assert not any(x.startswith("1. P2") for x in lines)


def test_a_retest_counts_closed_and_gives_its_status():
    meta = dict(META, vapt_rounds=[{"round": 1, "date": "2026-10-20"}, {"round": 2, "date": "2026-11-01"}],
                vapt_report_round=2)
    findings = _findings()
    findings[1].update(status="Closed", final_result="CLOSED")
    doc, _ = _doc(findings, meta)
    parts = _summary(doc)
    tables = [x[1] for x in parts if x[0] == "tbl"]
    assert _grid(tables[1])[1] == ["0", "1", "0", "0", "1", "2", "1", "3"]
    labels = [x[1] for x in parts if x[0] == "p" and x[2]]
    assert labels[-1] == "Retest Status"
    assert parts[-1][1].startswith("Status after the retest of")
    assert not any("Telnet open" in x[1] for x in parts if x[0] == "p")    # closed: not a key finding


def test_a_report_with_no_findings_says_so_in_its_summary():
    doc, _ = _doc([])
    parts = _summary(doc)
    assert _grid([x[1] for x in parts if x[0] == "tbl"][0])[0][1] == "None"
    lines = [x[1] for x in parts if x[0] == "p"]
    assert "No open vulnerability was found in this assessment." in lines
    assert "No open vulnerability needs remediation in this assessment." in lines


def test_a_control_character_in_any_field_does_not_break_it():
    from src.backend.reports.export import export_docx_report
    bad = "HTTP/1.1 200 OK" + chr(27) + "[0m" + chr(0) + " body"
    f = dict(_findings()[0], description=bad, evidence_snippet=bad, title="Unencrypted" + chr(2))
    out = export_docx_report("VAPT", [f], [], "FINAL", audit_type="vapt", metadata=META)
    from docx import Document
    doc = Document(io.BytesIO(out))
    cells = " ".join(c.text for t in doc.tables for r in t.rows for c in r.cells)
    assert "Unencrypted" in cells and chr(0) not in cells and chr(27) not in cells


def test_the_contents_page_numbers_are_read_off_the_rendering():
    """The page each heading is on, from a rendering's text."""
    from docx import Document
    doc, data = _doc()
    pages = ["cover", "document control", "contents introduction about vapt",
             "introduction the security team about vapt", "", "flowchart of vapt", "classification of threats",
             "engagement scope", "details of the auditing team", "audit activities", "audit methodology and criteria /"
             " standard referred for audit tools / software used", "executive summary", "list of vulnerable points",
             "detailed observations", "observation exclusion", "best practices /recommendation to secure the webapp/website."]

    class _Page:
        def __init__(self, t):
            self.t = t

        def extract_text(self):
            return self.t

    import pypdf
    orig = pypdf.PdfReader
    pypdf.PdfReader = lambda _b: type("R", (), {"pages": [_Page(t) for t in pages]})()
    try:
        out = vt.set_toc_pages(data, b"%PDF-fake")
    finally:
        pypdf.PdfReader = orig
    from docx.oxml.ns import qn
    sdt = Document(io.BytesIO(out)).element.body.find(qn("w:sdt"))
    entries = [" ".join("".join(t.text or "" for t in p.iter(qn("w:t"))).split()) for p in sdt.iter(qn("w:p"))]
    got = {re.sub(r"\d+$", "", e).strip(): int(re.search(r"(\d+)$", e).group(1)) for e in entries if re.search(r"\d+$", e)}
    assert got["Introduction"] == 4 and got["Engagement Scope"] == 8 and got["Executive Summary"] == 12
    assert got["Detailed Observations"] == 14 and got["Exclusion"] == 15


def test_a_sentence_naming_a_heading_does_not_move_its_contents_entry():
    """The Executive Summary says "... listed under List of Vulnerable Points."
    and a finding may say "exclusion": a heading is the page's line of its own."""
    from docx import Document
    doc, data = _doc()
    pages = ["cover", "document control", "contents\nintroduction", "introduction", "", "flowchart of vapt",
             "classification of threats", "engagement scope", "details of the auditing team", "audit activities",
             "audit methodology and criteria /\nstandard referred for audit\ntools / software used",
             "executive summary\n5 more open vulnerabilities are listed under List of Vulnerable Points.",
             "list of vulnerable points", "detailed observations\nCSP exclusion list is too broad.",
             "observation\nexclusion", "best practices /recommendation to secure the webapp/website."]

    class _Page:
        def __init__(self, t):
            self.t = t

        def extract_text(self):
            return self.t

    import pypdf
    orig = pypdf.PdfReader
    pypdf.PdfReader = lambda _b: type("R", (), {"pages": [_Page(t) for t in pages]})()
    try:
        out = vt.set_toc_pages(data, b"%PDF-fake")
    finally:
        pypdf.PdfReader = orig
    from docx.oxml.ns import qn
    sdt = Document(io.BytesIO(out)).element.body.find(qn("w:sdt"))
    entries = [" ".join("".join(t.text or "" for t in p.iter(qn("w:t"))).split()) for p in sdt.iter(qn("w:p"))]
    got = {re.sub(r"\d+$", "", e).strip(): int(re.search(r"(\d+)$", e).group(1)) for e in entries if re.search(r"\d+$", e)}
    assert got["Executive Summary"] == 12 and got["List of Vulnerable Points"] == 13
    assert got["Detailed Observations"] == 14 and got["Exclusion"] == 15


def test_the_word_report_asks_word_to_number_its_contents():
    """No rendering for the Word report: Word numbers the Contents on opening."""
    from docx import Document
    from docx.oxml.ns import qn
    data = vt.build("VAPT - shop", _findings(), [], "FINAL", metadata=META)
    upd = Document(io.BytesIO(data)).settings.element.find(qn("w:updateFields"))
    assert upd is not None and upd.get(qn("w:val")) == "true"


# ── OWASP Top 10:2025 in the Vulnerability Name (the owner, 2026-11-04: the
# category and OWASP's sentence, no source on the finding; once at the end) ──

INJECTION_2025 = ("An injection vulnerability is an application flaw that allows untrusted user input to be sent to "
                  "an interpreter (e.g. a browser, database, the command line) and causes the interpreter to execute "
                  "parts of that input as commands.")


def _vuln_rows(doc):
    """{finding number: {row label: [cell paragraphs]}} of the Vulnerability No. n tables."""
    out = {}
    for t in doc.tables:
        head = t.rows[0].cells[0].text.strip()
        if head.startswith("Vulnerability No"):
            out[int(head.split()[-1])] = {r.cells[0].text.strip(): [p.text for p in r.cells[-1].paragraphs]
                                          for r in t.rows[1:]}
    return out


def test_the_vulnerability_name_carries_its_owasp_2025_category_and_sentence():
    doc, _ = _doc()
    rows = _vuln_rows(doc)
    assert rows[1]["Vulnerability Name"] == ["SQL injection (/catalog/filter [category parameter]) (A05:2025 Injection)",
                                            INJECTION_2025]
    refs = " ".join(next(v for k, v in rows[1].items() if k.startswith("References")))
    assert "OWASP: A03:2021 Injection; A05:2025 Injection" in refs
    # Nothing names Telnet's class: its name alone, no guessed category.
    assert rows[2]["Vulnerability Name"] == ["Telnet open"]


def test_a_screenshot_findings_name_loses_visual_poc():
    findings = _findings()
    findings[0].update(title="Visual PoC: Stored Cross-Site Scripting", cve_list=[])
    doc, _ = _doc(findings)
    assert _vuln_rows(doc)[1]["Vulnerability Name"][0] == "Stored Cross-Site Scripting (A05:2025 Injection)"
    names = [r.cells[3].text.strip() for r in _table(doc, "Vulnerable location").rows[1:]]
    assert names[0] == "Stored Cross-Site Scripting"
    assert not any("Visual PoC" in x for x in _texts(doc))


def test_owasp_is_credited_once_at_the_end_and_only_when_quoted():
    from src.backend.vapt import owasp2025
    doc, _ = _doc()
    texts = [x for x in _texts(doc) if x]
    # The last line before the template's "=====End of Report=====".
    assert "End of Report" in texts[-1] and texts[-2] == owasp2025.credit()
    assert texts.count(owasp2025.credit()) == 1
    nothing = [dict(_findings()[1])]                         # Telnet open: no category, nothing quoted
    doc, _ = _doc(nothing)
    assert owasp2025.credit() not in _texts(doc)
