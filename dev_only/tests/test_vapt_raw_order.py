# -*- coding: utf-8 -*-
"""VAPT findings in the raw report's order.

  * The cards list them as the uploaded report does. A parser returns its
    actionable and informational findings as two lists and the worker joined
    them one after the other, so every informational finding moved to the end;
    then the findings API sorted by control id as text (VAPT-10 before VAPT-3).
  * The PDF and Word reports list Critical first, down to Informational, and
    within one severity keep the raw report's order. The PDF broke ties by
    control id, then by CVSS score with web findings first, and listed section
    3 with every Burp finding before every network one -- so summary row 3 and
    FN-03 could be different findings; the Word report did not sort at all.
"""
import io
import os
import re

from src.backend.reports import export as rx
from src.backend.vapt.parsers import parse_tool_file
from src.backend.vapt.parsers.finding_schema import Finding, raw_order

from dev_only.tests.fixtures.scanner_formats import S

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


# -- reading ---------------------------------------------------------------------

def test_findings_come_back_in_the_order_they_were_read():
    a, i1, b, i2 = (Finding(title=t, severity=s) for t, s in
                    (("A", "HIGH"), ("I1", "INFO"), ("B", "LOW"), ("I2", "INFO")))
    actionable, informational = [a, b], [i1, i2]          # as a parser returns them
    assert [f.title for f in raw_order(actionable + informational)] == ["A", "I1", "B", "I2"]


def test_a_scan_with_informational_findings_between_others_keeps_its_order():
    name, content, _ = S["nuclei_console"]
    act, info = parse_tool_file(name, content, framework="vapt")
    found = raw_order(list(act) + list(info or []))
    assert len(info) and len(found) == 4
    low = content.lower()
    positions = [low.find(f.target.lower()) if "nuclei: " not in f.title else
                 low.find(f.title.split("nuclei: ", 1)[1].lower()) for f in found]
    assert all(p >= 0 for p in positions) and positions == sorted(positions), positions


def test_the_worker_and_the_api_keep_that_order():
    worker = io.open(os.path.join(ROOT, "src", "backend", "jobs", "runner.py"), encoding="utf-8").read()
    assert "combined_tool_findings = raw_order(actionable + info_findings)" in worker
    api = io.open(os.path.join(ROOT, "src", "backend", "api", "audit.py"), encoding="utf-8").read()
    block = api[api.index("_fw_order = (report.framework or \"\").upper()"):][:400]
    assert "findings = query.order_by(Finding.id).all()" in block          # VAPT: as saved
    assert "findings = query.order_by(Finding.control_id).all()" in block  # other frameworks as before


# -- the reports -------------------------------------------------------------------

def _f(title, severity, tool="Burp Suite", target="https://shop.test/x"):
    return dict(control_id="VAPT-4", title=title, severity=severity, status="Non-Compliant",
                final_result="NON_COMPLIANT", source_tool=tool, target=target, description="d",
                recommendation="r", evidence_snippet=f"Target Host: {target}")


# As uploaded: Burp first, a network CRITICAL after its LOW, two HIGHs.
RAW = [_f("Burp low cookie", "LOW"), _f("Burp high second", "HIGH"),
       _f("Nessus critical", "CRITICAL", "Nessus", "10.0.0.5:443/tcp"),
       _f("Nessus high first", "HIGH", "Nessus", "10.0.0.5:22/tcp"), _f("Burp medium", "MEDIUM")]
EXPECTED = ["Nessus critical", "Burp high second", "Nessus high first", "Burp medium", "Burp low cookie"]


def test_severity_first_then_the_raw_order():
    assert [f["title"] for f in rx._vapt_severity_order(RAW)] == EXPECTED


def test_the_pdf_summary_and_its_findings_follow_one_order():
    from pypdf import PdfReader
    out = rx.export_pdf_report("t", [dict(f) for f in RAW], [], "FINAL", audit_type="vapt")
    text = " ".join(" ".join((p.extract_text() or "").split()) for p in PdfReader(io.BytesIO(out)).pages)
    summary = text[text.index("Sr. No. Vulnerabilities", text.index("2.3.4 Vulnerabilities Summary", 3000)):]
    assert [t for t in EXPECTED if t in summary[:600]] == EXPECTED
    assert sorted(EXPECTED, key=lambda t: summary.index(t)) == EXPECTED
    fn = {t: int(re.search(r"FN-(\d\d) " + re.escape(t), text).group(1)) for t in EXPECTED}
    assert [fn[t] for t in EXPECTED] == [1, 2, 3, 4, 5]                  # FN-03 is summary row 3


def test_the_word_report_follows_the_same_order():
    from docx import Document
    d = Document(io.BytesIO(rx.export_docx_report("t", [dict(f) for f in RAW], [], "FINAL", audit_type="vapt")))
    text = "\n".join(p.text for p in d.paragraphs) + "\n" + "\n".join(
        c.text for t in d.tables for r in t.rows for c in r.cells)
    first = [text.index(t) for t in EXPECTED]
    assert first == sorted(first), [t for t in sorted(EXPECTED, key=text.index)]
