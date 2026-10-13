# -*- coding: utf-8 -*-
"""With AI recommendations on, the PQC PDF prints the assessment's own summary.

The PQC Word report printed the AI overview and its priority migration
actions; the PQC PDF never read them and kept its standard paragraph (found
with the 12B model on a PQC session through the app). The Word report also put
"3.2 Priority Migration Actions" above "3.1 Risk Summary".
"""
import io

from docx import Document
from pypdf import PdfReader

from src.backend.reports import export as rx

STANDARD = "Assets using these algorithms are exposed to the 'Harvest Now, Decrypt Later' (HNDL) threat"
NARR = {"overview": "The posture is mixed: two quantum-safe implementations and RSA2048 on portal_cert.txt.",
        "recommendations": "Replace RSA2048 with ML-DSA-65 (FIPS 204). Migrate X25519 to ML-KEM (FIPS 203)."}
FINDINGS = [dict(control_id="PQC-1", control_name="Quantum-Vulnerable Algorithm Detected: RSA2048", severity="CRITICAL",
                 status="Non-Compliant", quantum_status="VULNERABLE", asset_name="portal_cert.txt",
                 description="d", recommendation="r", evidence_snippet="e")]


def _pdf(meta):
    out = rx._export_pqc_pdf("t", [dict(f) for f in FINDINGS], [], "FINAL", metadata=meta)
    return " ".join(" ".join((p.extract_text() or "").split()) for p in PdfReader(io.BytesIO(out)).pages)


def test_the_pdf_prints_the_assessments_own_summary():
    text = _pdf({"report_narrative": NARR})
    assert NARR["overview"] in text and NARR["recommendations"] in text
    assert "Priority Migration Actions" in text
    assert STANDARD not in text
    assert "identified 1 quantum-vulnerable, 0 classically-weak, and 0 quantum-safe" in text   # the counts stay


def test_without_a_summary_the_pdf_keeps_its_standard_text():
    text = _pdf({})
    assert STANDARD in text and "Priority Migration Actions" not in text


def test_the_word_report_numbers_its_sections_in_order():
    d = Document(io.BytesIO(rx.export_docx_report("t", [dict(f) for f in FINDINGS], [], "FINAL", audit_type="pqc",
                                                  metadata={"report_narrative": NARR})))
    paras = [p.text for p in d.paragraphs]
    i31 = next(i for i, p in enumerate(paras) if p.startswith("3.1 Risk Summary"))
    i32 = next(i for i, p in enumerate(paras) if p.startswith("3.2 Priority Migration Actions"))
    assert i31 < i32 and NARR["recommendations"] in paras[i32 + 1]
