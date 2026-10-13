# -*- coding: utf-8 -*-
"""A VAPT report's 2.3.2 table counts what it reports, and nothing when it
reports nothing.

"Total Findings" fell back to a fixed 2 when a scan had no findings, so a clean
sqlmap run's report printed seven zeros and a total of 2: Open + Closed = Total
held only when there were findings.
"""
import io
import re

from pypdf import PdfReader

from src.backend.reports import export as rx

HEAD = "Critical High Medium Low Informational Open Closed Total Findings"


def _summary_row(pdf_bytes):
    text = " ".join(" ".join((p.extract_text() or "").split()) for p in PdfReader(io.BytesIO(pdf_bytes)).pages)
    m = re.search(re.escape(HEAD) + r" ((?:\d+ ){7}\d+)", text)
    assert m, "no 2.3.2 table"
    return [int(n) for n in m.group(1).split()]


def _finding(i, severity, status="Non-Compliant", final_result="NON_COMPLIANT"):
    return dict(control_id=f"VAPT-{i}", title=f"Finding {i}", severity=severity, status=status,
                final_result=final_result, source_tool="Nessus", target="10.0.0.5",
                description="d", recommendation="r", evidence_snippet="Target Host: 10.0.0.5")


def test_a_report_with_nothing_to_report_counts_nothing():
    assert _summary_row(rx.export_pdf_report("t", [], [], "FINAL", audit_type="vapt")) == [0] * 8


def test_open_and_closed_make_the_total():
    fs = [_finding(1, "HIGH"), _finding(2, "LOW"), _finding(3, "INFO"),
          _finding(4, "MEDIUM", status="Closed", final_result="CLOSED")]
    #                     Crit High Med Low Info Open Closed Total
    assert _summary_row(rx.export_pdf_report("t", fs, [], "FINAL", audit_type="vapt")) == [0, 1, 0, 1, 1, 3, 1, 4]
