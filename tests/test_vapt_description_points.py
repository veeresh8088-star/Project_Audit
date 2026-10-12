# -*- coding: utf-8 -*-
"""A VAPT finding's description: the finding's own detail, shown as points.

Burp's HTML and XML imports appended the issue type's general background --
Burp's essay on the issue type, the same on every finding of it -- to the
finding's own detail, so one PortSwigger report read as a three-line
description from its PDF and a page-long one from its HTML. The imports now
keep the detail (the background only when there is no detail), as the PDF
import does; findings saved before are shown without it. On the PortSwigger
sample HTML: 35 findings, titles / targets / severities / CVEs / remediation
unchanged, descriptions 52,324 -> 12,280 characters.

The description is shown as points in both reports and on the VAPT card: the
scanner's own list lines one point each, the prose one point per sentence.
"""
import io
import os
import re

from src.core import report_exporter as rx
from src.core.parsers.burp_parser import BurpParser

from tests.fixtures.scanner_formats import S

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP_JS = os.path.join(ROOT, "src", "api", "static", "app.js")

DETAIL = ("The value of the term request parameter is copied into a JavaScript string. "
          "The payload 78175';alert(1)//749 was submitted in the term parameter.\n"
          "This input was echoed unmodified in the application's response.")
BACKGROUND = ("Reflected cross-site scripting vulnerabilities arise when data is copied from a request "
              "and echoed into the application's immediate response in an unsafe way.")


# -- the import -----------------------------------------------------------------

def test_a_burp_xml_finding_keeps_its_own_detail_not_the_background():
    name, content, _ = S["burp_xml"]
    act, info = BurpParser().parse(name, content)
    by = {f.title.split(" (")[0]: f for f in act + info}
    sqli = by["SQL injection"]
    # the detail as the XML gives it (its HTML markup is a separate matter)
    assert "parameter appears to be vulnerable to SQL injection attacks." in sqli.description
    assert "arise when user-controllable data" not in sqli.description
    assert "Background" not in sqli.description
    # no detail: the background is what there is, and stays
    frame = next(f for t, f in by.items() if "Frameable" in t)
    assert "X-Frame-Options" in frame.description


def test_the_html_import_no_longer_appends_a_background():
    src = io.open(os.path.join(ROOT, "src", "core", "parsers", "burp_parser.py"), encoding="utf-8").read()
    assert 'full_desc = (issue_detail or cat_bg).strip()' in src
    assert '[Background]' not in src.split("full_desc = (issue_detail or cat_bg).strip()")[1][:200]
    # CVE ids are still read from the detail and the background
    assert 'f"{issue_detail}\\n{cat_bg}\\n{evidence}"' in src


# -- the helpers ----------------------------------------------------------------

def test_a_saved_description_with_a_background_shows_without_it():
    saved = f"{DETAIL}\n\n[Background]\n{BACKGROUND}"
    assert rx._vapt_description(saved) == DETAIL
    assert rx._vapt_description(f"{DETAIL}\n\n[Issue Background]\n{BACKGROUND}") == DETAIL
    assert rx._vapt_description(BACKGROUND) == BACKGROUND             # nothing else: kept


def test_points_one_per_sentence_with_wrapped_lines_joined():
    assert rx._vapt_desc_points(DETAIL) == [
        "The value of the term request parameter is copied into a JavaScript string.",
        "The payload 78175';alert(1)//749 was submitted in the term parameter.",
        "This input was echoed unmodified in the application's response."]
    wrapped = "Nessus regards medium strength as any encryption that uses key lengths at least 64 bits\nand less than 112 bits."
    assert rx._vapt_desc_points(wrapped) == [wrapped.replace("\n", " ")]


def test_the_scanners_own_list_lines_stay_one_point_each():
    text = ("The following protocols are affected:\n  - SSL 2.0\n  - SSL 3.0\n  - TLS 1.0\n\n"
            "Upgrade the service.")
    assert rx._vapt_desc_points(text) == [
        "The following protocols are affected:", "SSL 2.0", "SSL 3.0", "TLS 1.0", "Upgrade the service."]


# -- the reports -----------------------------------------------------------------

def _finding(desc):
    return {"control_id": "VAPT-1", "title": "Cross-site scripting (reflected)", "severity": "HIGH",
            "status": "Non-Compliant", "final_result": "NON_COMPLIANT", "source_tool": "Burp Suite",
            "target": "https://shop.test/catalog/search/4 [term parameter]", "description": desc,
            "recommendation": "Encode output.", "evidence_snippet": "GET /x HTTP/1.1"}


def test_the_word_report_shows_the_description_as_points_without_the_background():
    from docx import Document
    d = Document(io.BytesIO(rx.export_docx_report("t", [_finding(f"{DETAIL}\n\n[Background]\n{BACKGROUND}")],
                                                   [], "FINAL", audit_type="vapt")))
    paras = [p.text for p in d.paragraphs]
    start = paras.index("Issue Description:")
    points = [p for p in paras[start + 1:start + 6] if p.startswith("•\t")]
    assert [p[2:] for p in points] == rx._vapt_desc_points(DETAIL)
    assert not [p for p in paras if "Reflected cross-site scripting vulnerabilities arise" in p]


def test_the_pdf_report_shows_the_description_as_points_without_the_background():
    from pypdf import PdfReader
    out = rx.export_pdf_report("t", [_finding(f"{DETAIL}\n\n[Background]\n{BACKGROUND}")], [], "FINAL",
                               audit_type="vapt")
    text = "\n".join((p.extract_text() or "") for p in PdfReader(io.BytesIO(out)).pages)
    section = text[text.index("Issue Description:"):text.index("Proof of Vulnerability:")]
    lines = [ln.strip() for ln in section.splitlines()[1:] if ln.strip()]
    # one line per sentence -- each starts a new bullet
    assert lines[:3] == rx._vapt_desc_points(DETAIL)
    assert "arise when data is copied" not in section


# -- the card -------------------------------------------------------------------

def test_the_vapt_card_shows_the_description_as_points():
    src = io.open(APP_JS, encoding="utf-8").read()
    assert "isVaptOnlySession() ? formatVaptDescription(_desc) :" in src
    for fn in ("function vaptDescriptionText(", "function vaptDescriptionPoints(", "function formatVaptDescription("):
        assert fn in src
    body = src[src.index("function vaptDescriptionText("):src.index("function vaptDescriptionPoints(")]
    assert re.search(r"Background\|Issue Background", body)
