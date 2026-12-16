# -*- coding: utf-8 -*-
"""DPDP: India's Digital Personal Data Protection Act 2023 and Rules 2025 (iso/controls_dpdp.py).

2026-12-14, the owner: the 15 generic "DPDP / GDPR" controls were replaced by 23 controls of
the Act and the Rules, judged like ISO 27001 and ISO 42001 (the same retrieve -> generate ->
validate -> reflect pipeline and the same hybrid search), with their own checklist questions
(knowledge/dpdp_knowledge.json) and their own keywords. Every other framework is unchanged.
"""
import json
import os
import re

from src.backend.iso.controls import USE_CASES
from src.backend.iso.controls_dpdp import DPDP_KEYWORDS, DPDP_USE_CASES
from src.backend.iso.excel import _resolve_control, filter_use_cases_by_framework
from src.backend.iso.keyword_weights import CONTROL_KEYWORDS, _weighted_keywords
from src.backend.shared import paths

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
IDS = [f"DPDP-{i}" for i in range(1, 24)]


def _dpdp():
    return [u for u in USE_CASES if u["standard"] == "DPDP"]


def _cid(u):
    return u["use_case"].split(" ")[0]


def test_the_act_s_23_controls_replace_the_old_15():
    assert [_cid(u) for u in _dpdp()] == IDS
    assert _dpdp() == DPDP_USE_CASES
    assert not any("GDPR" in json.dumps(u, ensure_ascii=False) for u in _dpdp())


def test_ids_1_to_15_keep_their_sl_numbers():
    sls = [u["sl"] for u in _dpdp()]
    assert sls == list(range(135, 150)) + list(range(283, 291))
    every = [u["sl"] for u in USE_CASES]
    assert len(every) == len(set(every))


def test_each_entry_has_the_fields_the_pipeline_reads():
    for u in _dpdp():
        for key in ("sl", "standard", "category", "label", "icon", "use_case", "expected", "format",
                    "prompt_hint", "scope_tags", "severity", "finding", "recommendation"):
            assert u.get(key) not in (None, ""), (u["use_case"], key)
        assert u["severity"] in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        assert u["category"].startswith("DPDP Act 2023 — ")        # app.js files it under DPDP
        assert u["label"].endswith(f"({_cid(u)})")
        assert re.search(r"Sections? \d+", u["expected"]), u["use_case"]   # each names its section


def test_each_gets_its_checklist_questions_once():
    kb = json.load(open(os.path.join(paths.KNOWLEDGE_DIR, "dpdp_knowledge.json"), encoding="utf-8"))
    assert sorted(kb, key=lambda k: int(k.split("-")[1])) == IDS
    for u in _dpdp():
        assert u["prompt_hint"].count("Sub-questions to verify:") == 1, u["use_case"]
        assert kb[_cid(u)]["remediation_guidance"] in u["recommendation"]
    assert not os.path.exists(os.path.join(paths.KNOWLEDGE_DIR, "dpdp_gdpr_knowledge.json"))


def test_no_other_framework_gets_dpdp_questions():
    for u in USE_CASES:
        if u["standard"] != "DPDP":
            assert "Data Principal" not in u.get("prompt_hint", ""), u["use_case"]


def test_dpdp_keywords_are_its_own_and_others_are_unchanged():
    for u in USE_CASES:
        kw = CONTROL_KEYWORDS[u["use_case"]]
        if u["standard"] == "DPDP":
            for word in DPDP_KEYWORDS[_cid(u)]:
                assert kw[word] >= 1.5, (u["use_case"], word)
            assert not {"llm", "machine learning", "they", "can"} & set(kw), u["use_case"]
        else:
            assert kw == _weighted_keywords(u["use_case"], u.get("label", ""), u.get("expected", "")), u["use_case"]


def test_a_dpdp_session_resolves_its_ids_inside_dpdp():
    cands = filter_use_cases_by_framework(USE_CASES, "DPDP")
    assert [_cid(u) for u in cands] == IDS
    for cid in IDS:
        got = _resolve_control(id_text=cid, use_cases=cands) or {}
        assert got.get("control_id") == cid, cid


def test_the_reports_and_prompts_name_the_act():
    prompts = open(os.path.join(ROOT, "src", "backend", "iso", "prompts.py"), encoding="utf-8").read()
    export = open(os.path.join(ROOT, "src", "backend", "reports", "export.py"), encoding="utf-8").read()
    assert '"DPDP": "DPDP Act 2023' in prompts and '"DPDP": "DPDP Act 2023"' in export
    assert "DPDP / GDPR" not in prompts and "DPDP / GDPR" not in export


def test_the_framework_lists_offer_dpdp():
    html = open(os.path.join(ROOT, "src", "frontend", "index.html"), encoding="utf-8").read()
    assert html.count('<option value="DPDP">') == 4
    assert '<option value="GDPR">' not in html
