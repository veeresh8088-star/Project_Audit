# -*- coding: utf-8 -*-
"""With AI recommendations on, the Word report prints the scan's own summary.

The VAPT Word report never read the executive summary and tactical
recommendations the model writes: with AI on, the PDF's 2.2 and 2.4 were the
scan's own, while the Word report still said "It is recommended to follow the
guidelines suggested by OWASP, OSSTMM and NIST..." -- the text the summary was
written to replace. Without a summary, 2.4 lists the open findings' own fixes
(test_vapt_review_accuracy): that standard text went on to advise disabling CBC
cipher suites and adding HSTS, on reports that found neither.
"""
import io

from docx import Document

from src.backend.reports import export as rx

STANDARD = "It is recommended to follow the guidelines suggested by OWASP, OSSTMM and NIST."
NARRATIVE = {"overview": "The assessment of 10.20.30.40:443 found a self-signed certificate and TLS 1.0.",
             "recommendations": "1. Replace the self-signed certificate. 2. Disable TLS 1.0."}


def _word(metadata):
    f = dict(control_id="VAPT-14", title="SSL Self-Signed Certificate", severity="MEDIUM", status="Non-Compliant",
             final_result="NON_COMPLIANT", source_tool="Nessus", target="10.20.30.40:443/tcp",
             description="d", recommendation="r", evidence_snippet="Target Host: 10.20.30.40:443/tcp")
    d = Document(io.BytesIO(rx.export_docx_report("t", [f], [], "FINAL", audit_type="vapt", metadata=metadata)))
    return "\n".join(p.text for p in d.paragraphs)


def test_the_word_report_prints_the_scans_own_summary():
    text = _word({"report_narrative": NARRATIVE})
    assert NARRATIVE["overview"] in text
    assert NARRATIVE["recommendations"] in text
    assert STANDARD not in text
    # where the PDF has them: the overview with the scope, the actions under 2.4
    assert text.index(NARRATIVE["overview"]) < text.rindex("2.2 Assessment Date")       # (the body, not the contents)
    assert text.rindex("2.4 Tactical Recommendations") < text.index(NARRATIVE["recommendations"])


def test_without_a_summary_2_4_lists_the_findings_own_fixes():
    for meta in ({}, {"report_narrative": None}, {"report_narrative": {"overview": "", "recommendations": ""}}):
        text = _word(meta)
        assert STANDARD not in text and "CBC" not in text
        assert "1. Medium (P3, planned) - SSL Self-Signed Certificate (FN-01): r" in text
