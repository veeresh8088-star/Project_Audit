"""ISO/IEC 42001 (AI management system) as a framework, and the frameworks it must not disturb.

ISO 42001 shares control numbers with ISO 27001 (5.1, 6.2, 7.2, 8.2 ...). Each test
below pins one place where a shared number could have crossed over, in both
directions: ISO 42001 resolves to its own controls, ISO 27001 to exactly what it
resolved to before ISO 42001 existed.
"""
import pathlib
import re

import pytest

from src.backend.iso.controls import USE_CASES
from src.backend.iso.controls_iso42001 import ANNEX_A_IDS, ISO42001_USE_CASES

ROOT = pathlib.Path(__file__).resolve().parents[2]

ANNEX_A_EXPECTED = [
    "A.2.2", "A.2.3", "A.2.4",
    "A.3.2", "A.3.3",
    "A.4.2", "A.4.3", "A.4.4", "A.4.5", "A.4.6",
    "A.5.2", "A.5.3", "A.5.4", "A.5.5",
    "A.6.1.2", "A.6.1.3", "A.6.2.2", "A.6.2.3", "A.6.2.4", "A.6.2.5", "A.6.2.6", "A.6.2.7", "A.6.2.8",
    "A.7.2", "A.7.3", "A.7.4", "A.7.5", "A.7.6",
    "A.8.2", "A.8.3", "A.8.4", "A.8.5",
    "A.9.2", "A.9.3", "A.9.4",
    "A.10.2", "A.10.3", "A.10.4",
]
CLAUSES_EXPECTED = [
    "4.1", "4.2", "4.3", "4.4", "5.1", "5.2", "5.3",
    "6.1.1", "6.1.2", "6.1.3", "6.1.4", "6.2", "6.3",
    "7.1", "7.2", "7.3", "7.4", "7.5", "8.1", "8.2", "8.3", "8.4",
    "9.1", "9.2", "9.3", "10.1", "10.2",
]


def _std(name):
    return [u for u in USE_CASES if u["standard"] == name]


def _cid(uc):
    return uc["use_case"].split(" ")[0]


def _uc(standard, cid):
    return next(u for u in USE_CASES if u["standard"] == standard and _cid(u) == cid)


# ── The catalogue ────────────────────────────────────────────────────────────

def test_iso42001_has_27_clause_requirements_and_38_annex_a_controls():
    iso = _std("ISO 42001")
    assert len(iso) == 65
    assert [_cid(u) for u in iso if not _cid(u).startswith("A.")] == CLAUSES_EXPECTED
    assert ANNEX_A_IDS == ANNEX_A_EXPECTED
    assert [_cid(u) for u in iso if _cid(u).startswith("A.")] == ANNEX_A_EXPECTED


def test_other_frameworks_keep_their_controls():
    counts = {s: len(_std(s)) for s in ("ISO 27001", "SOC2", "XBOM", "NIST CSF 2.0", "VAPT", "DPDP", "PQC", "BCMS")}
    assert counts == {"ISO 27001": 93, "SOC2": 33, "XBOM": 23, "NIST CSF 2.0": 22,
                      "VAPT": 15, "DPDP": 23, "PQC": 12, "BCMS": 4}
    # 2026-12-14: DPDP's 15 controls were replaced by the Act's 23 (controls_dpdp.py),
    # added after ISO 42001; every other framework keeps its place.
    assert USE_CASES[:202] == [u for u in USE_CASES if u["standard"] not in ("ISO 42001", "DPDP")]


def test_sl_numbers_stay_unique_and_iso42001_comes_after_the_rest():
    sls = [u["sl"] for u in USE_CASES]
    assert len(sls) == len(set(sls))
    assert [u["sl"] for u in ISO42001_USE_CASES] == list(range(218, 283))


def test_each_entry_has_the_fields_the_pipeline_reads():
    for u in ISO42001_USE_CASES:
        for key in ("sl", "standard", "category", "label", "icon", "use_case", "expected", "format",
                    "prompt_hint", "scope_tags", "severity", "finding", "recommendation"):
            assert u.get(key) not in (None, ""), (u["use_case"], key)
        assert u["severity"] in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        assert u["category"].startswith("ISO 42001 — ")
        assert u["label"].endswith(f"({_cid(u)})")


def test_knowledge_reaches_iso42001_only():
    """The knowledge files key on the number alone; neither side's questions may
    land on the other's control of the same number."""
    for u in ISO42001_USE_CASES:
        assert "Sub-questions to verify:" in u["prompt_hint"], u["use_case"]
    iso42_51 = _uc("ISO 42001", "5.1")
    iso27_51 = _uc("ISO 27001", "5.1")
    assert "top management" in iso42_51["prompt_hint"].lower()
    assert "Information Security Policy" not in iso42_51["prompt_hint"]
    assert "AI policy" not in iso27_51["prompt_hint"]
    assert "top management approved the AI policy" not in iso27_51["prompt_hint"]
    assert iso27_51["prompt_hint"].count("Sub-questions to verify:") == 1


def test_knowledge_file_covers_exactly_the_65_controls():
    import json
    data = json.loads((ROOT / "src/backend/knowledge/iso42001_knowledge.json").read_text(encoding="utf-8"))
    assert set(data) == set(CLAUSES_EXPECTED) | set(ANNEX_A_EXPECTED)
    for cid, entry in data.items():
        assert entry["sub_questions"] and entry["remediation_guidance"], cid


# ── Licence names ────────────────────────────────────────────────────────────

def test_licence_names_iso42001_on_its_own():
    from src.backend.security.licence_check import Entitlements, _normalise
    assert _normalise("ISO 42001") == "ISO42001"
    assert _normalise("ISO/IEC 42001:2023") == "ISO42001"
    assert _normalise("ISO 27001") == "ISO27001"
    assert _normalise("ISO/IEC 27001:2022") == "ISO27001"
    assert _normalise("ISO") == "ISO27001"
    ent = Entitlements(True, {"ISO27001"})
    assert ent.permits("ISO 27001")
    assert not ent.permits("ISO 42001")


# ── Excel scope sheets ───────────────────────────────────────────────────────

def test_framework_filter_keeps_each_iso_standard_apart():
    from src.backend.iso.excel import filter_use_cases_by_framework
    iso42 = filter_use_cases_by_framework(USE_CASES, "ISO 42001")
    assert len(iso42) == 65 and {u["standard"] for u in iso42} == {"ISO 42001"}
    iso27 = filter_use_cases_by_framework(USE_CASES, "ISO 27001")
    assert len(iso27) == 93 and {u["standard"] for u in iso27} == {"ISO 27001"}


@pytest.mark.parametrize("text,framework,expected", [
    ("A.6.2.4", "ISO 42001", ("ISO 42001", "A.6.2.4")),
    ("Control A.10.3 suppliers", "ISO 42001", ("ISO 42001", "A.10.3")),
    ("5.2", "ISO 42001", ("ISO 42001", "5.2")),
    ("6.1.2", "ISO 42001", ("ISO 42001", "6.1.2")),
    ("5.2", "ISO 27001", ("ISO 27001", "5.2")),
    ("A.5.1", "ISO 27001", ("ISO 27001", "5.1")),       # ISO 27001 sheets write Annex A as A.5.1
    ("A.8.24", "ISO 27001", ("ISO 27001", "8.24")),
    ("A.5.2", None, ("ISO 27001", "5.2")),               # framework unknown: as before
])
def test_control_numbers_resolve_inside_the_framework(text, framework, expected):
    from src.backend.iso.excel import _resolve_control_by_id, filter_use_cases_by_framework
    cands = filter_use_cases_by_framework(USE_CASES, framework) if framework else USE_CASES
    uc = _resolve_control_by_id(text, cands)
    assert uc is not None
    assert (uc["standard"], _cid(uc)) == expected


def test_scope_payload_takes_the_control_the_row_names():
    """The row's label decides between two controls of the same number; a number
    no other framework uses resolves exactly as before."""
    from src.backend.api.controls import _build_scope_payload
    rows = [
        {"control_id": "5.1", "control_label": "5.1 Leadership and commitment", "question": "q1", "files": []},
        {"control_id": "5.1", "control_label": "5.1 Policies for Information Security", "question": "q2", "files": []},
        {"control_id": "A.6.2.4", "control_label": "A.6.2.4 AI system verification and validation",
         "question": "q3", "files": []},
        {"control_id": "8.24", "control_label": "8.24 Use of Cryptography", "question": "q4", "files": []},
    ]
    out = _build_scope_payload(rows)
    assert out["matched_sls"] == [_uc("ISO 42001", "5.1")["sl"], _uc("ISO 27001", "5.1")["sl"],
                                  _uc("ISO 42001", "A.6.2.4")["sl"], _uc("ISO 27001", "8.24")["sl"]]
    assert rows[0]["standard"] == "ISO 42001" and rows[1]["standard"] == "ISO 27001"


def test_excel_rows_are_judged_under_their_own_standard():
    from src.backend.jobs.runner import _build_controls_for_audit
    items = [
        {"control_id": "A.2.2", "control_label": "A.2.2 AI policy", "question": "Is there an AI policy?",
         "files": [], "standard": "ISO 42001"},
        {"control_id": "5.1", "control_label": "5.1 Policies for Information Security", "question": "Policy?",
         "files": [], "standard": "ISO 27001"},
        {"control_id": "CC6.1", "control_label": "CC6.1 Logical Access Security", "question": "Access?",
         "files": [], "standard": "SOC2"},
        {"control_id": "8.24", "control_label": "8.24 Use of Cryptography", "question": "Crypto?", "files": []},
    ]
    controls = _build_controls_for_audit(custom_evidence={"excel_items": items}, scoping_mode="EXCEL")
    assert [c["standard"] for c in controls] == ["ISO 42001", "ISO 27001", "ISO 27001", "ISO 27001"]


def test_selective_mode_runs_the_iso42001_control_with_its_own_text():
    from src.backend.jobs.runner import _build_controls_for_audit
    sl = _uc("ISO 42001", "A.6.2.4")["sl"]
    controls = _build_controls_for_audit(selected_sls=[sl])
    assert len(controls) == 1
    c = controls[0]
    assert c["control"] == "A.6.2.4 AI system verification and validation"
    assert c["standard"] == "ISO 42001"
    assert "acceptance criteria" in c["expected"]


# ── Findings, chat, reports ──────────────────────────────────────────────────

def test_chat_numbers_stay_iso27001():
    from src.backend.api.audit import _chat_control_reference
    lines = " ".join(_chat_control_reference("What does ISO control 8.2 require?"))
    assert "8.2 Privileged Access Rights" in lines
    assert "AI risk assessment" not in lines


def test_report_names_the_standard():
    from src.backend.reports.export import _resolve_framework_label
    assert _resolve_framework_label("ISO 42001") == "ISO/IEC 42001:2023 AI Management System"
    assert _resolve_framework_label("ISO 27001") == "ISO 27001"


def test_custom_controls_can_be_iso42001():
    from src.backend.api.controls import FRAMEWORK_CHOICES, _resolve_category_for_framework
    assert "ISO 42001" in FRAMEWORK_CHOICES
    assert _resolve_category_for_framework("ISO 42001", "anything") == "ISO 42001 Framework Controls"


# ── The page ─────────────────────────────────────────────────────────────────

def test_every_framework_dropdown_offers_iso42001():
    html = (ROOT / "src/frontend/index.html").read_text(encoding="utf-8")
    for select_id in ("framework-select", "new-ctrl-framework", "modal-ctrl-framework", "new-session-framework"):
        block = re.search(r'<select id="%s".*?</select>' % select_id, html, re.S).group(0)
        assert 'value="ISO 42001"' in block, select_id


def test_the_page_files_iso42001_controls_under_their_own_groups():
    js = (ROOT / "src/frontend/app.js").read_text(encoding="utf-8")
    assert 'if (v.includes("42001")) return "ISO42001";' in js
    # before the ISO 27001 catch-all of _frameworkFamily
    fam = js[js.index("function _frameworkFamily"):]
    assert fam.index('"42001"') < fam.index('if (v.includes("ISO")) return "ISO";')
    assert 'if (selectedStd === "ISO 42001") return isIso42001;' in js
    group = js[js.index('const is42001 = '):]
    assert group.index("if (is42001)") < group.index('cid.startsWith("5.")')


# ── Statement of Applicability ───────────────────────────────────────────────

def _f(cid, result, status="Pending Review"):
    return {"control_id": cid, "final_result": result, "status": status}


def test_soa_lists_every_annex_a_control_with_what_the_audit_did():
    from src.backend.reports import soa
    findings = [
        _f("A.2.2 AI policy", "COMPLIANT"),
        _f("A.6.2.4 AI system verification and validation", "COMPLIANT"),
        _f("A.6.2.4 AI system verification and validation", "NON_COMPLIANT"),
        _f("5.2 AI policy", "NON_COMPLIANT"),             # a clause, not Annex A: no row of its own
        _f("A.7.4 Quality of data for AI systems", "NON_COMPLIANT", status="Rejected"),
    ]
    rows = {r["id"]: r for r in soa.rows(findings, {"A.4.4": "Tools are a vendor's managed service", "5.2": "x"})}
    assert list(rows) == ANNEX_A_EXPECTED
    assert (rows["A.2.2"]["applicable"], rows["A.2.2"]["result"]) == ("Yes", "Compliant")
    assert rows["A.6.2.4"]["result"] == "Not compliant"         # any finding not compliant
    assert (rows["A.4.4"]["applicable"], rows["A.4.4"]["justification"]) == ("No", "Tools are a vendor's managed service")
    assert rows["A.7.4"]["applicable"] == "Not assessed"         # a rejected finding is not in the report
    assert rows["A.3.2"]["justification"] == soa.NOT_RECORDED


def test_soa_reasons_keep_annex_a_ids_only():
    from src.backend.reports import soa
    assert soa.clean_exclusions({"A.4.4": "  managed   by vendor ", "5.1": "no", "A.9.9": "x", "A.2.3": " "}) \
        == {"A.4.4": "managed by vendor"}
    assert soa.load_exclusions('{"exclusions": {"A.4.4": "r", "bogus": "x"}}') == {"A.4.4": "r"}
    assert soa.load_exclusions("not json") == {} and soa.load_exclusions(None) == {}


def _docx_text(blob):
    import io
    import docx
    d = docx.Document(io.BytesIO(blob))
    parts = [p.text for p in d.paragraphs]
    for t in d.tables:
        for row in t.rows:
            parts.extend(c.text for c in row.cells)
    return "\n".join(parts)


@pytest.mark.parametrize("framework,has_soa", [("ISO 42001", True), ("ISO 27001", False), ("SOC2", False)])
def test_word_report_prints_the_soa_for_iso42001_only(framework, has_soa):
    from src.backend.reports import export
    findings = [{"control_id": "A.2.2 AI policy", "control_name": "AI policy", "final_result": "COMPLIANT",
                 "status": "Pending Review", "severity": "N/A", "description": "Policy approved.",
                 "recommendation": "None."}]
    meta = {"framework": framework, "soa_exclusions": {"A.4.4": "Tools are a vendor's managed service"}}
    blob = export._export_iso_template_docx("AI audit", findings, [], "Draft", metadata=meta) \
        or export.export_docx_report("AI audit", findings, [], "Draft", metadata=meta)
    text = _docx_text(blob)
    assert ("Statement of Applicability (ISO/IEC 42001 Annex A)" in text) is has_soa
    if has_soa:
        assert "Tools are a vendor's managed service" in text
        assert all(cid in text for cid in ANNEX_A_EXPECTED)
