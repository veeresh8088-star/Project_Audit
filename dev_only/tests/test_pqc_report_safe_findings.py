# -*- coding: utf-8 -*-
"""A PQC report counts the quantum-safe findings and names every algorithm.

Found running a PQC session through the app (five configuration files, 23
findings, 9 of them quantum-safe):
  * the PDF export dropped every INFO finding outside VAPT -- and a PQC
    report's quantum-safe findings are INFO -- so its summary told a client
    running X25519MLKEM768 and ML-DSA-65 "0 quantum-safe" algorithms, while the
    Word report listed all nine;
  * the Word report's asset register (CBOM), QBOM and dependency tables read
    the algorithm from a "title" the Word export never sets, and printed "-"
    for every algorithm.
"""
import io
import os

from docx import Document

from src.backend.reports import export as rx

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _f(name, qs, sev):
    prefix = {"VULNERABLE": "Quantum-Vulnerable Algorithm Detected: ", "WEAK": "Classically Weak / Deprecated "
              "Algorithm Detected: ", "SAFE": "Quantum-Safe Algorithm Confirmed: "}[qs]
    # As the Word export builds them: control_name, no title.
    return dict(control_id="PQC-2", control_name=prefix + name, control=prefix + name, severity=sev,
                status="Non-Compliant" if qs != "SAFE" else "Informational", quantum_status=qs,
                asset_name="nginx_pqc_hybrid.conf", asset_category="Load Balancer", description="d",
                recommendation="r", evidence_snippet="e")


FINDINGS = [_f("Curve25519 / X25519", "VULNERABLE", "CRITICAL"), _f("SHA-1", "WEAK", "HIGH"),
            _f("X25519MLKEM768", "SAFE", "INFO"), _f("ML-DSA-65 (Dilithium3)", "SAFE", "INFO")]


def test_the_word_asset_register_names_each_algorithm():
    d = Document(io.BytesIO(rx.export_docx_report("t", [dict(f) for f in FINDINGS], [], "FINAL", audit_type="pqc")))
    rows = [[c.text.strip() for c in r.cells] for t in d.tables for r in t.rows]
    cbom = [r for r in rows if len(r) == 7 and r[3] in ("VULNERABLE", "WEAK", "SAFE")]
    assert [r[2] for r in cbom] == ["Curve25519 / X25519", "SHA-1", "X25519MLKEM768", "ML-DSA-65 (Dilithium3)"]


def test_the_pdf_export_keeps_a_pqc_sessions_quantum_safe_findings():
    src = io.open(os.path.join(ROOT, "src", "backend", "api", "audit.py"), encoding="utf-8").read()
    block = src[src.index("_vapt_only_pdf = \"VAPT\" in _fw_up and \"PQC\" not in _fw_up"):][:400]
    assert "if not (_vapt_only_pdf or \"PQC\" in _fw_up):" in block      # ISO alone drops INFO


def test_the_pdf_summary_counts_them():
    from pypdf import PdfReader
    out = rx._export_pqc_pdf("t", [dict(f) for f in FINDINGS], [], "FINAL")      # as api_export_pdf calls it
    text = " ".join(" ".join((p.extract_text() or "").split()) for p in PdfReader(io.BytesIO(out)).pages)
    assert "1 quantum-vulnerable, 1 classically-weak, and 2 quantum-safe" in text
