# -*- coding: utf-8 -*-
"""A Burp finding's remediation: its own remediation detail, then its issue
type's general remediation, with no mark between.

The HTML import wrote "[Remediation]" between the two, and in front of the
general text when the finding had no detail of its own (32 of the 35 findings of
PortSwigger's sample report); the XML import wrote "[Remediation Background]".
Both reports and the VAPT card printed the mark as text: "[Remediation] Set the
HttpOnly flag on session cookies." The imports now join the two with a blank
line, as the PDF import always did, and a finding saved before is shown without
the mark.
"""
import io

from src.backend.reports import export as rx
from src.backend.vapt.parsers.burp_parser import BurpParser, _join_remediation

import dev_only.tests.test_scanner_parser_accuracy as T
from dev_only.tests.fixtures.scanner_formats import S

OWN = "Parameterise the category filter query."
GENERAL = "Use parameterized queries for all database access."


def test_own_advice_then_the_general_and_either_alone():
    assert _join_remediation(OWN, GENERAL) == f"{OWN}\n\n{GENERAL}"
    assert _join_remediation("", GENERAL) == GENERAL
    assert _join_remediation(OWN, "") == OWN
    assert _join_remediation(GENERAL, GENERAL) == GENERAL


def test_a_burp_html_finding_has_no_mark():
    act, info = BurpParser().parse("burp_small.html", T.BURP_HTML)
    by = {f.title.split(" (")[0]: f.remediation for f in act + info}
    assert by["SQL injection"] == f"{OWN}\n\n{GENERAL}"                   # own detail, then the general
    assert by["Cookie without HttpOnly flag set"] == "Set the HttpOnly flag on session cookies."


def test_a_burp_xml_finding_with_both_parts_has_no_mark():
    name, content, _ = S["burp_xml"]
    content = content.replace("<remediationBackground>",
                              f"<remediationDetail><![CDATA[<p>{OWN}</p>]]></remediationDetail>\n"
                              "    <remediationBackground>", 1)
    act, info = BurpParser().parse(name, content)
    sqli = next(f for f in act + info if f.title.startswith("SQL injection"))
    assert sqli.remediation.startswith(f"{OWN}\n\nThe most effective way to prevent SQL injection")
    assert "[Remediation" not in sqli.remediation


def test_a_finding_saved_with_the_mark_is_shown_without_it():
    for saved, shown in ((f"{OWN}\n\n[Remediation]\n{GENERAL}", f"{OWN}\n\n{GENERAL}"),             # HTML
                         (f"[Remediation]\n{GENERAL}", GENERAL),
                         (f"{OWN}\n\n[Remediation]", OWN),
                         (f"{OWN}\n\n[Remediation Background]\n{GENERAL}", f"{OWN}\n\n{GENERAL}"),  # XML
                         (f"{OWN} [Remediation] {GENERAL}", f"{OWN}\n\n{GENERAL}"),                # flattened
                         (GENERAL, GENERAL)):
        assert rx._vapt_strip_remediation_mark(saved) == shown, saved
        assert rx._vapt_remediation({"recommendation": saved, "severity": "HIGH"}) == shown, saved
    # nothing but the mark: the report's usual "no remediation" line
    assert "[Remediation" not in rx._vapt_remediation({"recommendation": "[Remediation]", "severity": "HIGH"})
    # a closed finding's advice, kept for reference
    _, text, _ = rx._vapt_remediation_parts({"status": "Closed", "recommendation": f"[Remediation]\n{GENERAL}"})
    assert text.endswith(f"Original recommendation (for reference): {GENERAL}")


def _finding(recommendation):
    return [dict(control_id="VAPT-4", title="SQL injection", severity="HIGH", status="Non-Compliant",
                 final_result="NON_COMPLIANT", source_tool="Burp Suite", target="https://shop.test/catalog/filter",
                 description="The category parameter appears to be vulnerable to SQL injection attacks.",
                 evidence_snippet="Target Host: https://shop.test/catalog/filter\nScanner:     Burp Suite",
                 recommendation=recommendation)]


def test_both_reports_print_a_saved_finding_without_the_mark():
    from docx import Document
    from pypdf import PdfReader
    saved = f"{OWN}\n\n[Remediation]\n{GENERAL}"
    pdf = rx.export_pdf_report("t", _finding(saved), [], "FINAL", audit_type="vapt")
    pdf_text = " ".join(" ".join((p.extract_text() or "").split()) for p in PdfReader(io.BytesIO(pdf)).pages)
    doc = Document(io.BytesIO(rx.export_docx_report("t", _finding(saved), [], "FINAL", audit_type="vapt")))
    doc_text = " ".join(p.text for p in doc.paragraphs)
    doc_text += " ".join(c.text for t in doc.tables for r in t.rows for c in r.cells)
    for text in (pdf_text, doc_text):
        assert "[Remediation" not in text
        assert OWN in text and GENERAL in text
