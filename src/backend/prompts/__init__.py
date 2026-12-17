# -*- coding: utf-8 -*-
"""Every prompt this appliance sends to its language model, in one place.

One file per area. Each prompt is a template: its caller fills the
{placeholders} with str.format(), so "{{" and "}}" in a template are one
literal brace.

  audit_judge.py   judging a control or finding (iso/prompts.py's chains)
    GENERATOR_PROMPT_TEMPLATE            Selective or automatic scope, every framework but VAPT
    EXCEL_SCOPING_JUDGE_PROMPT_TEMPLATE  Control scope (the Excel checklist)
    RAG_QA_PROMPT_TEMPLATE               Checklist scope (the auditor's own questions)
    REFLECTION_PROMPT_TEMPLATE           the reflect step, after a failed validation
    VAPT_GENERATOR_PROMPT_TEMPLATE       the generator, in a VAPT audit
    VAPT_REFLECTION_PROMPT_TEMPLATE      the reflect step, in a VAPT audit
  evidence.py      before an ISO run judges anything (jobs/runner.py)
    CONTEXT_SUMMARY_PROMPT               the evidence's scope, at the start of a run
    EVIDENCE_TOPICS_PROMPT               the evidence's topics, for an automatic scope
  vapt_report.py   a VAPT or PQC report (vapt/fixes.py, vapt/summary.py)
    REMEDIATION_POINTWISE_PROMPT         AI recommendations, VAPT scan (as points)
    PQC_REMEDIATION_PROMPT               AI recommendations, PQC scan (as points, from the scanner's facts)
    REMEDIATION_PROMPT                   AI recommendations as prose (no scan sends it since PQC has its own)
    EXECUTIVE_SUMMARY_PROMPT             the report's executive summary, VAPT
    PQC_EXECUTIVE_SUMMARY_PROMPT         the report's executive summary, PQC
  assistant.py     the AI Compliance Assistant (api/audit.py, /chats/send)
    ASSISTANT_PROMPT                     the chat's prompt
    APP_GUIDE                            the guide to the app's screens it is given

The modules that send them still name them as they did (iso/prompts.py
GENERATOR_PROMPT_TEMPLATE, vapt/fixes.py _PROMPT_TEMPLATE, api/audit.py
_APP_GUIDE ...): the same objects, imported from here.

A prompt's words decide the model's verdicts. One added instruction once
inverted them on a compliant host ("write ONE sentence" stopped the model
re-reading the evidence -- CLAUDE.md, How to work here). So the text of every
prompt is pinned by dev_only/tests/test_prompts_in_one_place.py: change one on
purpose, confirm the change with a live run, then update its pin.
"""
from .assistant import APP_GUIDE, ASSISTANT_PROMPT
from .audit_judge import (
    EXCEL_SCOPING_JUDGE_PROMPT_TEMPLATE,
    GENERATOR_PROMPT_TEMPLATE,
    RAG_QA_PROMPT_TEMPLATE,
    REFLECTION_PROMPT_TEMPLATE,
    VAPT_GENERATOR_PROMPT_TEMPLATE,
    VAPT_REFLECTION_PROMPT_TEMPLATE,
)
from .evidence import CONTEXT_SUMMARY_PROMPT, EVIDENCE_TOPICS_PROMPT
from .vapt_report import (
    EXECUTIVE_SUMMARY_PROMPT,
    PQC_EXECUTIVE_SUMMARY_PROMPT,
    PQC_REMEDIATION_PROMPT,
    REMEDIATION_POINTWISE_PROMPT,
    REMEDIATION_PROMPT,
)

# Every prompt by name -- what the pin test reads.
ALL_PROMPTS = {
    "GENERATOR_PROMPT_TEMPLATE": GENERATOR_PROMPT_TEMPLATE,
    "EXCEL_SCOPING_JUDGE_PROMPT_TEMPLATE": EXCEL_SCOPING_JUDGE_PROMPT_TEMPLATE,
    "RAG_QA_PROMPT_TEMPLATE": RAG_QA_PROMPT_TEMPLATE,
    "REFLECTION_PROMPT_TEMPLATE": REFLECTION_PROMPT_TEMPLATE,
    "VAPT_GENERATOR_PROMPT_TEMPLATE": VAPT_GENERATOR_PROMPT_TEMPLATE,
    "VAPT_REFLECTION_PROMPT_TEMPLATE": VAPT_REFLECTION_PROMPT_TEMPLATE,
    "CONTEXT_SUMMARY_PROMPT": CONTEXT_SUMMARY_PROMPT,
    "EVIDENCE_TOPICS_PROMPT": EVIDENCE_TOPICS_PROMPT,
    "REMEDIATION_POINTWISE_PROMPT": REMEDIATION_POINTWISE_PROMPT,
    "REMEDIATION_PROMPT": REMEDIATION_PROMPT,
    "PQC_REMEDIATION_PROMPT": PQC_REMEDIATION_PROMPT,
    "EXECUTIVE_SUMMARY_PROMPT": EXECUTIVE_SUMMARY_PROMPT,
    "PQC_EXECUTIVE_SUMMARY_PROMPT": PQC_EXECUTIVE_SUMMARY_PROMPT,
    "ASSISTANT_PROMPT": ASSISTANT_PROMPT,
    "APP_GUIDE": APP_GUIDE,
}

__all__ = list(ALL_PROMPTS) + ["ALL_PROMPTS"]
