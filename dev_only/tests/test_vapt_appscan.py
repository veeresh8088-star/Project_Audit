# -*- coding: utf-8 -*-
"""HCL AppScan's web application report, read by its own parser.

    pytest dev_only/tests/test_vapt_appscan.py -v

It had none: the PDF was read as a tester's written report, and each issue's
request/response box -- text in the PDF -- was cut from the page as a blurred
picture. The sample below follows AppScan's "Issues Grouped by Issue Type"
pages; its second issue is the one in the owner's screenshot (2026-10-28).
"""
import io

from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, Preformatted, SimpleDocTemplate, Spacer, Table

from src.backend.vapt.parsers import ALL_PARSERS, AppScanParser, parse_tool_file
from test_vapt_generic_report import S, _scan  # noqa: F401  (S is a fixture)

ISSUES = [
    {"type": "Cross-Site Scripting", "n": 1, "m": 1, "severity": "High", "cvss": "7.5",
     "vector": "AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N/E:X/RL:X/RC:X",
     "url": "https://uat.example.test/hi/content/search", "entity": "q (Parameter)",
     "risk": "It is possible to steal or manipulate customer session and cookies",
     "cause": "Sanitation of hazardous characters was not performed correctly on user input",
     "fix": "Review possible solutions for hazardous character injection",
     "difference": "Parameter q manipulated from: abc to: <script>alert(1)</script>",
     "reasoning": "The test result seems to indicate a vulnerability because the response contains the script.",
     "traffic": "GET /hi/content/search?q=%3Cscript%3E HTTP/1.1\nHost: uat.example.test\n\nHTTP/1.1 200 OK\n"
                "Content-Type: text/html\n\n<html>...<script>alert(1)</script>...</html>"},
    {"type": "Application Error", "n": 1, "m": 2, "severity": "Medium", "cvss": "5.0",
     "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N/E:X/RL:X/RC:X/CR:X/IR:X/AR:X",
     "url": "https://uat.example.test/hi/content/search", "entity": "s (Parameter)",
     "risk": "It is possible to gather sensitive debugging information",
     "cause": "Proper bounds checking were not performed on incoming parameter values\n"
              "No validation was done in order to make sure that user input matches the data type expected",
     "fix": "Verify that parameter values are in their expected ranges and types. Do not output debugging error "
            "messages and exceptions",
     "difference": "Parameter s manipulated from: 1234 to: 99999999999999999999",
     "reasoning": "The application has responded with an error message, indicating an undefined state that may "
                  "expose sensitive information.",
     "traffic": "Accept-Language: en-US\nHost: uat.example.test\nContent-Length: 0\n\n"
                "HTTP/1.1 503 Service Unavailable\nDate: Wed, 08 Apr 2026 14:34:59 GMT\n"
                "x-frame-options: SameOrigin\nx-content-type-options: nosniff"},
    {"type": "Application Error", "n": 2, "m": 2, "severity": "Medium", "cvss": "5.0", "vector": "",
     "url": "https://uat.example.test/hi/content/878", "entity": "page (Parameter)",
     "risk": "It is possible to gather sensitive debugging information",
     "cause": "Proper bounds checking were not performed on incoming parameter values",
     "fix": "Verify that parameter values are in their expected ranges and types",
     "difference": "Parameter page manipulated from: 2 to: -1",
     "reasoning": "The application has responded with an error message.",
     "traffic": "HTTP/1.1 500 Internal Server Error"},
    {"type": "Missing \"Content-Security-Policy\" header", "n": 1, "m": 1, "severity": "Low", "cvss": "5.0",
     "vector": "", "url": "https://uat.example.test/", "entity": "uat.example.test (Page)",
     "risk": "It is possible to persuade a naive user to supply sensitive information",
     "cause": "Insecure web application programming or configuration",
     "fix": "Config your server to use the \"Content-Security-Policy\" header with secure policies",
     "difference": "", "reasoning": "AppScan detected that the Content-Security-Policy response header is missing.",
     "traffic": "HTTP/1.1 200 OK"},
]


def _text():
    out = ["HCL AppScan Standard", "Web Application Report", "Issues Grouped by Issue Type"]
    for i in ISSUES:
        if i["n"] == 1:
            out += [f"{i['severity'][0]} {i['type']} {i['m']} TOC"]
        out += [f"Issue {i['n']} of {i['m']} TOC", i["type"], f"Severity: {i['severity']}",
                f"CVSS Score: {i['cvss']}"]
        out += [f"CVSS Vector: {i['vector']}"] if i["vector"] else []
        out += [f"URL: {i['url']}", f"Entity: {i['entity']}", f"Risk: {i['risk']}"]
        cause = i["cause"].split("\n")
        out += [f"Cause: {cause[0]}"] + cause[1:] + [f"Fix: {i['fix']}", ""]
        out += [f"Difference: {i['difference']}"] if i["difference"] else []
        out += [f"Reasoning: {i['reasoning']}", "Raw Test Response:"] + i["traffic"].split("\n") + [""]
    out += ["How to Fix", "Cross-Site Scripting", "Fix: Review possible solutions for hazardous character injection."]
    return "\n".join(out)


def _pdf():
    st = getSampleStyleSheet()
    flow = [Paragraph("HCL AppScan Standard - Web Application Report", st["Title"])]
    for i in ISSUES:
        if i["n"] == 1:
            flow.append(Paragraph(f"{i['severity'][0]} {i['type'].replace(chr(34), '&quot;')} {i['m']}", st["Heading2"]))
        flow += [Paragraph(f"Issue {i['n']} of {i['m']}", st["Heading3"]),
                 Paragraph(i["type"].replace('"', "&quot;"), st["Heading4"])]
        rows = [("Severity:", i["severity"]), ("CVSS Score:", i["cvss"])] + (
            [("CVSS Vector:", i["vector"])] if i["vector"] else []) + [
            ("URL:", i["url"]), ("Entity:", i["entity"]), ("Risk:", i["risk"]),
            ("Cause:", i["cause"].replace("\n", " ")), ("Fix:", i["fix"])]
        flow.append(Table([[a, Paragraph(b.replace("<", "&lt;").replace('"', "&quot;"), st["Normal"])]
                           for a, b in rows], colWidths=[90, 380]))
        if i["difference"]:
            flow.append(Paragraph("Difference: " + i["difference"].replace("<", "&lt;"), st["Normal"]))
        flow += [Paragraph("Reasoning: " + i["reasoning"], st["Normal"]), Paragraph("Raw Test Response:", st["Normal"]),
                 Preformatted(i["traffic"], st["Code"]), Spacer(1, 12)]
    flow += [Paragraph("How to Fix", st["Heading1"]), Paragraph("Review possible solutions.", st["Normal"])]
    b = io.BytesIO()
    SimpleDocTemplate(b, pagesize=A4).build(flow)
    return b.getvalue()


def _esc(t):
    return str(t).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def _html():
    """AppScan's HTML report: the PDF's pages as HTML -- headings, a label |
    value table per issue, the traffic in a <pre>."""
    out = ["<!DOCTYPE html><html><head><title>HCL AppScan Report</title></head><body>",
           "<h1>Web Application Report</h1><h2>Issues Grouped by Issue Type</h2>"]
    for i in ISSUES:
        if i["n"] == 1:
            out.append(f"<h3>{i['severity'][0]} {_esc(i['type'])} {i['m']}</h3>")
        rows = [("Severity:", i["severity"]), ("CVSS Score:", i["cvss"])] + (
            [("CVSS Vector:", i["vector"])] if i["vector"] else []) + [
            ("URL:", i["url"]), ("Entity:", i["entity"]), ("Risk:", i["risk"]),
            ("Cause:", i["cause"].replace("\n", "<br>")), ("Fix:", i["fix"])]
        out.append(f"<div class='issue'><h4>Issue {i['n']} of {i['m']}</h4><h5>{_esc(i['type'])}</h5><table>"
                   + "".join(f"<tr><td><b>{a}</b></td><td>{_esc(b) if a != 'Cause:' else b}</td></tr>" for a, b in rows)
                   + "</table>"
                   + (f"<p><b>Difference:</b> {_esc(i['difference'])}</p>" if i["difference"] else "")
                   + f"<p><b>Reasoning:</b> {_esc(i['reasoning'])}</p><p><b>Raw Test Response:</b></p>"
                   + f"<pre>{_esc(i['traffic'])}</pre></div>")
    out.append("<h2>How to Fix</h2><p>Review possible solutions.</p></body></html>")
    return "".join(out)


def _rtf():
    def esc(t):
        return t.replace("\\", "\\\\").replace("{", "\\{").replace("}", "\\}")
    return "{\\rtf1\\ansi\\deff0{\\fonttbl{\\f0 Arial;}}{\\info{\\title AppScan}}\n" + "".join(
        esc(line) + "\\par\n" for line in _text().splitlines()) + "}"


def _xml():
    """AppScan's XML report: issues pointing by <ref> to their issue type,
    URL and entity; the advisory and fix of each issue type."""
    types, urls, ents, issues = {}, {}, {}, []
    for k, i in enumerate(ISSUES):
        tid = "att" + "".join(ch for ch in i["type"] if ch.isalnum())
        types.setdefault(tid, i)
        urls.setdefault(i["url"], f"url{len(urls)}")
        name, kind = i["entity"].rsplit(" (", 1)
        ents.setdefault(i["entity"], (f"ent{len(ents)}", name, kind.rstrip(")")))
        issues.append(
            f"<item id='issue{k}'><issue-type><ref>{tid}</ref></issue-type><severity>{i['severity']}</severity>"
            f"<cvss-score>{i['cvss']}</cvss-score><url><ref>{urls[i['url']]}</ref></url>"
            f"<entity><ref>{ents[i['entity']][0]}</ref></entity><variant-group><item>"
            + (f"<difference>{_esc(i['difference'])}</difference>" if i["difference"] else "")
            + f"<reasoning>{_esc(i['reasoning'])}</reasoning><test-http-traffic>{_esc(i['traffic'])}</test-http-traffic>"
            "</item></variant-group></item>")
    tgroup = "".join(
        f"<item id='{tid}' severity='{i['severity']}'><name>{_esc(i['type'])}</name><advisory><ref>adv{tid}</ref>"
        f"</advisory><fix-recommendation><ref>fix{tid}</ref></fix-recommendation><cwe>79</cwe></item>"
        for tid, i in types.items())
    adv = "".join(
        f"<item id='adv{tid}'><advisory><name>{_esc(i['type'])}</name><securityRisks><securityRisk>{_esc(i['risk'])}"
        f"</securityRisk></securityRisks><causes><cause>{_esc(i['cause'])}</cause></causes></advisory></item>"
        for tid, i in types.items())
    fixes = "".join(f"<item id='fix{tid}'><general><fixRecommendation><text>{_esc(i['fix'])}</text>"
                    f"</fixRecommendation></general></item>" for tid, i in types.items())
    return ("<?xml version='1.0' encoding='utf-8'?><xml-report name='AppScan Report'>"
            "<scan-information><product-name>HCL AppScan Standard</product-name></scan-information>"
            f"<issue-type-group>{tgroup}</issue-type-group><advisory-group>{adv}</advisory-group>"
            f"<fix-recommendation-group>{fixes}</fix-recommendation-group><issue-group>{''.join(issues)}</issue-group>"
            "<url-group>" + "".join(f"<item id='{u}'><name>{_esc(url)}</name></item>" for url, u in urls.items())
            + "</url-group><entity-group>" + "".join(
                f"<item id='{e}'><name>{_esc(n)}</name><entity-type>{t}</entity-type></item>" for e, n, t in ents.values())
            + "</entity-group></xml-report>")


def _issue_list_rows():
    return [["Issue Type", "Severity", "Location", "Entity", "Status", "CVSS"]] + [
        [i["type"], i["severity"], i["url"], i["entity"], "Open", i["cvss"]] for i in ISSUES]


def _check(found):
    got = {(f.title, f.target): f for f in found}
    assert len(got) == len(ISSUES), sorted(got)
    for i in ISSUES:
        f = got.get((i["type"], f"{i['url']} [{i['entity']}]"))
        assert f is not None, (i["type"], sorted(got))
        assert f.severity == i["severity"].upper() and f.severity_score == float(i["cvss"])
        assert f.source_tool == "HCL AppScan" and f.severity_source == ""
        assert i["risk"] in f.description and i["cause"].split("\n")[0] in f.description
        assert f.remediation.startswith(i["fix"].split(".")[0])
        assert i["reasoning"].split(".")[0] in f.evidence
        assert i["traffic"].split("\n")[0] in f.evidence                    # the request/response, as text
        if i["difference"]:
            assert i["difference"].split(":")[0] in f.evidence


def test_appscan_report_text_is_read_issue_by_issue():
    a, i = parse_tool_file("appscan_report.txt", _text(), framework="vapt")
    _check(list(a) + list(i or []))


def test_the_screenshot_issue():
    a, i = parse_tool_file("report.txt", _text(), framework="vapt")
    f = next(f for f in list(a) + list(i or []) if f.target.endswith("[s (Parameter)]"))
    assert f.title == "Application Error" and f.severity == "MEDIUM" and f.severity_score == 5.0
    assert "No validation was done" in f.description                       # the cause's second line
    assert "HTTP/1.1 503 Service Unavailable" in f.evidence and "x-content-type-options: nosniff" in f.evidence
    assert "How to Fix" not in f.evidence


def test_two_parameters_of_one_page_stay_two_findings():
    a, i = parse_tool_file("report.txt", _text(), framework="vapt")
    errors = [f for f in list(a) + list(i or []) if f.title == "Application Error"]
    assert len(errors) == 2 and errors[0].target != errors[1].target


def test_a_pdf_through_the_scan_keeps_every_issue_and_no_picture(S, tmp_path):
    result, rows = _scan(S, tmp_path, "appscan-pdf", [("appscan_report.pdf", _pdf())])
    names = sorted((r.control_name, r.severity) for r in rows)
    assert names == sorted((i["type"], i["severity"].upper()) for i in ISSUES), names
    assert all("HCL AppScan" in (r.evidence_snippet or "") for r in rows)
    assert not any(r.poc_snapshots and r.poc_snapshots not in ("[]", "") for r in rows), "the proof is text, not a picture"
    assert result["notice"] == ""


def _want():
    return sorted((i["type"], i["severity"].upper()) for i in ISSUES)


def _rows_of(rows):
    return sorted((r.control_name, r.severity) for r in rows)


def _docx(tables=False):
    from docx import Document
    d = Document()
    lines = _text().splitlines()
    if not tables:
        for line in lines:
            d.add_paragraph(line)
    else:
        # Each issue's fields as a label | value table, as a Word export lays them.
        for line in lines:
            m = __import__("re").match(r"^(Severity|CVSS Score|CVSS Vector|URL|Entity|Risk|Cause|Fix):\s*(.*)$", line)
            if m:
                t = d.add_table(rows=1, cols=2)
                t.rows[0].cells[0].text, t.rows[0].cells[1].text = m.group(1) + ":", m.group(2)
            else:
                d.add_paragraph(line)
    b = io.BytesIO()
    d.save(b)
    return b.getvalue()


def _xlsx(rows):
    import openpyxl
    wb = openpyxl.Workbook()
    for r in rows:
        wb.active.append(r)
    b = io.BytesIO()
    wb.save(b)
    return b.getvalue()


def _zip(files):
    import zipfile
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for name, data in files:
            z.writestr(name, data)
    return b.getvalue()


import pytest  # noqa: E402


@pytest.mark.parametrize("name, data", [
    ("appscan_report.txt", lambda: _text().encode()),
    ("appscan_report.html", lambda: _html().encode()),
    ("appscan_report.rtf", lambda: _rtf().encode()),
    ("appscan_report.docx", lambda: _docx()),
    ("appscan_tables.docx", lambda: _docx(tables=True)),
    ("appscan_report.xml", lambda: _xml().encode()),
    ("appscan_bundle.zip", lambda: _zip([("appscan_report.xml", _xml())])),
], ids=["txt", "html", "rtf", "docx", "docx-tables", "xml", "zip"])
def test_every_appscan_file_type_through_the_scan(S, tmp_path, name, data):
    result, rows = _scan(S, tmp_path, "appscan-" + name.replace(".", "-"), [(name, data())])
    assert _rows_of(rows) == _want(), _rows_of(rows)
    assert all("HCL AppScan" in (r.evidence_snippet or "") for r in rows)
    err = next(r for r in rows if "[s (Parameter)]" in (r.evidence_snippet or ""))
    assert err.control_name == "Application Error"
    assert "It is possible to gather sensitive debugging information" in (err.description or "")
    assert "Verify that parameter values" in (err.recommendation or "")
    assert "503 Service Unavailable" in (err.evidence_snippet or "")
    assert result["notice"] == ""


@pytest.mark.parametrize("name", ["appscan_issues.csv", "appscan_issues.xlsx"])
def test_an_appscan_issue_list_csv_or_excel(S, tmp_path, name):
    import csv
    rows_in = _issue_list_rows()
    if name.endswith(".csv"):
        buf = io.StringIO()
        csv.writer(buf, lineterminator="\n").writerows(rows_in)
        data = buf.getvalue().encode()
    else:
        data = _xlsx(rows_in)
    result, rows = _scan(S, tmp_path, "appscan-list-" + name[-4:], [(name, data)])
    assert _rows_of(rows) == _want(), _rows_of(rows)
    snip = " ".join(r.evidence_snippet or "" for r in rows)
    assert "https://uat.example.test/hi/content/878" in snip


def test_a_screenshot_of_an_appscan_issue(S, tmp_path):
    """One issue's page as a picture: read by OCR, then by the AppScan reader."""
    from PIL import Image, ImageDraw, ImageFont
    i = ISSUES[1]
    lines = ["HCL AppScan Standard - Web Application Report", f"Issue {i['n']} of {i['m']}", i["type"],
             f"Severity: {i['severity']}", f"CVSS Score: {i['cvss']}", f"URL: {i['url']}",
             f"Entity: {i['entity']}", f"Risk: {i['risk']}", f"Cause: {i['cause'].splitlines()[0]}",
             f"Fix: {i['fix'][:60]}", f"Reasoning: {i['reasoning'][:60]}", "Raw Test Response:",
             "HTTP/1.1 503 Service Unavailable"]
    try:
        font = ImageFont.truetype("arial.ttf", 26)
    except OSError:
        # No Arial (Linux CI): Pillow's own scalable font, not its tiny bitmap one, which OCR cannot read.
        font = ImageFont.load_default(size=26)
    im = Image.new("RGB", (1500, 60 + 44 * len(lines)), "white")
    d = ImageDraw.Draw(im)
    for k, line in enumerate(lines):
        d.text((30, 30 + 44 * k), line, fill="black", font=font)
    b = io.BytesIO()
    im.save(b, "PNG")
    result, rows = _scan(S, tmp_path, "appscan-png", [("appscan_issue.png", b.getvalue())])
    got = [(r.control_name, r.severity) for r in rows]
    assert ("Application Error", "MEDIUM") in got, got
    err = next(r for r in rows if r.control_name == "Application Error")
    # As OCR reads it: on this picture it took the "/" before "search" for "'".
    assert "https://uat.example.test/hi/content" in (err.evidence_snippet or "")
    from src.backend.vapt import severities as sv
    assert err.severity_source == sv.OCR                                    # read by OCR: under Others


@pytest.mark.parametrize("name, data", [
    ("appscan_report.pdf", lambda: _pdf()), ("appscan_report.docx", lambda: _docx()),
    ("appscan_tables.docx", lambda: _docx(tables=True)), ("appscan_report.html", lambda: _html().encode()),
], ids=["pdf", "docx", "docx-tables", "html"])
def test_import_manual_findings_reads_it_as_appscan(name, data):
    """Read as written the PDF gave one finding of four."""
    from src.backend.vapt import manual_report
    out = manual_report.read_report(name, data())
    assert out["scanner"] == "HCL AppScan"
    assert sorted((f["title"], f["severity"]) for f in out["findings"]) == _want()


def test_it_does_not_claim_other_reports():
    parser = next(p for p in ALL_PARSERS if isinstance(p, AppScanParser))
    assert not parser.can_parse("r.txt", "Issue 1 of 3\nThe meeting covered three topics.\nFix: later.")
    assert not parser.can_parse("shot.png", _text())
