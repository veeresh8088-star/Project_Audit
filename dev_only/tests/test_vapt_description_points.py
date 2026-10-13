# -*- coding: utf-8 -*-
"""A VAPT finding's full description, as points: its own detail, then its
issue type's background -- the same from a Burp PDF, HTML or XML export.

The PDF import kept the detail only and the HTML and XML imports both, so one
PortSwigger report read three lines long from its PDF and a page from its HTML.
All three now store the detail, then "[Background]" and the issue type's
general background; the PDF reads the background from the issue's own section
(not from a block that runs on into the next issue). On PortSwigger's sample
report: 35 findings from the PDF and 35 from the HTML, every background the
same text from both, every other fact (title, target, severity, CVEs,
remediation, proof) unchanged.

Burp's XML stores its prose fields as HTML ("The <b>category</b> parameter")
and they were published as it; they are converted to text when they hold
formatting tags, and left as they are when they do not, so a raw payload in
them survives.

Both reports and the VAPT card show the detail as points, then the background
under "Background", as points.
"""
import io
import os
import re

from src.backend.reports import export as rx
from src.backend.vapt.parsers.burp_parser import BurpParser, _burp_html_text, _join_detail_background

from dev_only.tests.fixtures.scanner_formats import S

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
APP_JS = os.path.join(ROOT, "src", "frontend", "app.js")
PARSER = os.path.join(ROOT, "src", "backend", "vapt", "parsers", "burp_parser.py")

DETAIL = ("The value of the term request parameter is copied into a JavaScript string. "
          "The payload 78175';alert(1)//749 was submitted in the term parameter.\n"
          "This input was echoed unmodified in the application's response.")
BACKGROUND = ("Reflected cross-site scripting vulnerabilities arise when data is copied from a request "
              "and echoed into the application's immediate response in an unsafe way. An attacker can "
              "use the vulnerability to construct a request.")
FULL = f"{DETAIL}\n\n[Background]\n{BACKGROUND}"


# -- the imports ----------------------------------------------------------------

def test_detail_then_background_and_either_alone():
    assert _join_detail_background(DETAIL, BACKGROUND) == FULL
    assert _join_detail_background(DETAIL, "") == DETAIL
    assert _join_detail_background("", BACKGROUND) == BACKGROUND


def test_a_burp_xml_finding_gets_detail_then_background_as_text():
    name, content, _ = S["burp_xml"]
    act, info = BurpParser().parse(name, content)
    by = {f.title.split(" (")[0]: f for f in act + info}
    assert by["SQL injection"].description == (
        "The category parameter appears to be vulnerable to SQL injection attacks.\n\n[Background]\n"
        "SQL injection vulnerabilities arise when user-controllable data is incorporated into database "
        "SQL queries in an unsafe manner.")
    assert "<p>" not in by["SQL injection"].remediation
    frame = next(f for t, f in by.items() if "Frameable" in t)      # no detail: the background alone
    assert frame.description.startswith("If a page fails to set an appropriate X-Frame-Options")


def test_xml_html_becomes_text_and_a_raw_payload_survives():
    assert _burp_html_text("The <b>category</b> parameter is injectable.") == "The category parameter is injectable."
    assert _burp_html_text("<p>One.</p><p>Two.</p>") == "One.\n\nTwo."
    assert _burp_html_text("Found:<ul><li>jQuery 1.7.1</li><li>A &amp; B</li></ul>") == "Found:\n\n- jQuery 1.7.1\n\n- A & B"
    # an escaped payload in Burp's HTML comes back literally
    assert _burp_html_text("The payload <b>&lt;script&gt;alert(1)&lt;/script&gt;</b> was submitted.") == \
        "The payload <script>alert(1)</script> was submitted."
    # plain text with a payload in it is not HTML, and is left exactly as it is
    for raw in ('The tag <!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://x.test">]> was submitted.',
                "The payload <script>alert(1)</script> was echoed."):
        assert _burp_html_text(raw) == raw


def test_the_html_and_pdf_imports_join_the_same_way():
    src = io.open(PARSER, encoding="utf-8").read()
    assert "full_desc = _join_detail_background(issue_detail, cat_bg)" in src          # HTML
    assert "full_desc = _join_detail_background(desc_detail, desc_bg)" in src          # XML
    assert "desc = _join_detail_background(_cap(desc), _cap(background))" in src       # PDF
    # the PDF reads the background from the issue's own section when it is known
    assert "_bg_scope = content[_sec[0]:_sec[2]] if _sec is not None else body_text" in src
    # and a missing proof is stood in for by the detail alone
    assert 'desc.split(f"\\n\\n{_BACKGROUND_MARK}\\n")[0]' in src


# -- the helpers ----------------------------------------------------------------

def test_a_description_splits_into_detail_and_background():
    assert rx._vapt_desc_parts(FULL) == (DETAIL, BACKGROUND)
    assert rx._vapt_desc_parts(f"{DETAIL}\n\n[Issue Background]\n{BACKGROUND}") == (DETAIL, BACKGROUND)  # older XML
    assert rx._vapt_desc_parts(f"[Background]\n{BACKGROUND}") == ("", BACKGROUND)                    # older HTML
    assert rx._vapt_desc_parts(DETAIL) == (DETAIL, "")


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


def test_the_word_report_shows_detail_points_then_the_background_points():
    from docx import Document
    d = Document(io.BytesIO(rx.export_docx_report("t", [_finding(FULL)], [], "FINAL", audit_type="vapt")))
    paras = [p.text for p in d.paragraphs]
    s = paras.index("Issue Description:")
    block = paras[s + 1:paras.index("Proof of Vulnerability:", s)]
    assert block == (["•\t" + p for p in rx._vapt_desc_points(DETAIL)] + ["Background:"]
                     + ["•\t" + p for p in rx._vapt_desc_points(BACKGROUND)])


def test_the_pdf_report_shows_detail_points_then_the_background_points():
    from pypdf import PdfReader
    out = rx.export_pdf_report("t", [_finding(FULL)], [], "FINAL", audit_type="vapt")
    text = "\n".join((p.extract_text() or "") for p in PdfReader(io.BytesIO(out)).pages)
    section = text[text.index("Issue Description:"):text.index("Proof of Vulnerability:")]
    lines = [ln.strip() for ln in section.splitlines()[1:] if ln.strip()]
    assert lines[:3] == rx._vapt_desc_points(DETAIL)
    assert lines[3] == "Background:"
    assert " ".join(lines[4:]).startswith("Reflected cross-site scripting vulnerabilities arise")


# -- the card -------------------------------------------------------------------

def test_the_vapt_card_shows_detail_points_then_the_background():
    src = io.open(APP_JS, encoding="utf-8").read()
    # the scanner's description as stored (what the reports print), not the
    # ISO-cleaned _desc, which has every line break collapsed
    assert 'formatVaptDescription(String(f.description || "").trim() || _desc)' in src
    for fn in ("function vaptDescriptionParts(", "function vaptDescriptionPoints(", "function formatVaptDescription("):
        assert fn in src
    body = src[src.index("function vaptDescriptionParts("):src.index("function vaptDescriptionPoints(")]
    assert re.search(r"Background\|Issue Background", body)
    fmt = src[src.index("function formatVaptDescription("):]
    fmt = fmt[:fmt.index("\n}\n")]
    assert "vapt-desc-background-label" in fmt and ">Background</div>" in fmt
