# -*- coding: utf-8 -*-
"""Every prompt the app sends is in src/backend/prompts/, with its text pinned.

The prompts were in five files, three of them written inside the code that
sends them (f-strings in jobs/runner.py and api/audit.py). They moved, word for
word: the pins below are the SHA-256 of each prompt's text as it was before the
move, and each sender is checked to fill the template it is meant to.

A prompt's words decide the model's verdicts (CLAUDE.md: "A prompt change can
invert verdicts"). To change one: change it in src/backend/prompts/, confirm the
change with a live run, then update its pin here.
"""
import ast
import hashlib
import os

import pytest

from src.backend import prompts as P

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BACKEND = os.path.join(ROOT, "src", "backend")

PINS = {
    "GENERATOR_PROMPT_TEMPLATE": "ed2a8fcb3fdbf2a73b6f96f1328cde053a553f0398fcf97f4fe58b7a1b69dd06",
    "EXCEL_SCOPING_JUDGE_PROMPT_TEMPLATE": "7c742da2bc86fd7c9b10926956e0b7ba1cd86c1847b5c3436a499b081358647d",
    "RAG_QA_PROMPT_TEMPLATE": "22313e604786265bce61c9dd4041879b28cc3296a886d51b58f6d31503a50299",
    "REFLECTION_PROMPT_TEMPLATE": "c851464099757faa4fbe27842716a098e112f2289a98cec2ba4c0c0c53c0455d",
    "VAPT_GENERATOR_PROMPT_TEMPLATE": "d2e11bc56240e368ccec80115e4c670e274a38acbfe1bf41847aee22b6eefe2a",
    "VAPT_REFLECTION_PROMPT_TEMPLATE": "39bcc8342dd77a5130ad5c115cead4b946aa44d32ac526d671822559be8b7b08",
    "CONTEXT_SUMMARY_PROMPT": "8097f24c8e332ae4fef93e13fccd99e1bd502b83fc735134524a6bbcb94a60a5",
    "EVIDENCE_TOPICS_PROMPT": "6800affb7f0b7111a1ba49c84b05cfd113433a7810458190e838b5f8c9444cfe",
    "REMEDIATION_POINTWISE_PROMPT": "7b34d0dde704ff556357d90759664397bad93678db31608c8e2c177e128a7f10",
    "REMEDIATION_PROMPT": "5238a51b60505db76f91040445c05d5ec86999301ecda1fcb8daf332813e4214",
    "EXECUTIVE_SUMMARY_PROMPT": "2e22f22f111468592ad60cbe00948433a0a6af5ca5421d7dae165a605cf9d2db",
    "PQC_EXECUTIVE_SUMMARY_PROMPT": "852ca577c74db32ed1012044e3432a82221ec4d5534e75248c881ecaf65b3bc7",
    "PQC_REMEDIATION_PROMPT": "5d4f7133f37380acbc08f7926c2d9b0f1058f96e5d6a9856efb45777b726456d",
    "ASSISTANT_PROMPT": "02bea65ef49ea1d9cf6ae4a0396c29055bac932c6c67a1ed8de8be2e71fca45c",
    "APP_GUIDE": "9f869fc3011b7643cc2d589dca2656eb34351d0661b564edf47aa54b54dc4c87",
}


def test_every_prompt_is_listed_and_its_text_is_the_pinned_one():
    assert set(P.ALL_PROMPTS) == set(PINS)
    changed = [name for name, text in P.ALL_PROMPTS.items()
               if hashlib.sha256(text.encode("utf-8")).hexdigest() != PINS[name]]
    assert not changed, f"prompt text changed: {changed} -- confirm with a live run, then update PINS"


def test_no_prompt_is_written_anywhere_else():
    """A prompt is a string the model is told who it is in ("You are ..."):
    none outside src/backend/prompts/ -- not as a constant, not as an f-string."""
    found = []
    for dirpath, _dirs, files in os.walk(BACKEND):
        if os.path.normpath(dirpath).startswith(os.path.normpath(os.path.join(BACKEND, "prompts"))):
            continue
        for name in files:
            if not name.endswith(".py"):
                continue
            path = os.path.join(dirpath, name)
            for node in ast.walk(ast.parse(open(path, encoding="utf-8").read())):
                text = None
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    text = node.value
                elif isinstance(node, ast.JoinedStr) and node.values and isinstance(node.values[0], ast.Constant):
                    text = str(node.values[0].value)
                if text and text.lstrip().startswith("You are") and len(text) > 80:
                    found.append(f"{os.path.relpath(path, ROOT)}:{node.lineno}")
    assert not found, found


def test_the_senders_use_these_same_prompts():
    from src.backend.api import audit
    from src.backend.iso import prompts as chains
    from src.backend.vapt import fixes, summary
    for name in ("GENERATOR_PROMPT_TEMPLATE", "EXCEL_SCOPING_JUDGE_PROMPT_TEMPLATE", "RAG_QA_PROMPT_TEMPLATE",
                 "REFLECTION_PROMPT_TEMPLATE", "VAPT_GENERATOR_PROMPT_TEMPLATE", "VAPT_REFLECTION_PROMPT_TEMPLATE"):
        assert getattr(chains, name) is P.ALL_PROMPTS[name], name
    assert fixes._PROMPT_TEMPLATE is P.REMEDIATION_PROMPT
    assert fixes._POINTWISE_PROMPT_TEMPLATE is P.REMEDIATION_POINTWISE_PROMPT
    assert fixes._PQC_PROMPT_TEMPLATE is P.PQC_REMEDIATION_PROMPT
    assert summary._PROMPT is P.EXECUTIVE_SUMMARY_PROMPT and summary._PQC_PROMPT is P.PQC_EXECUTIVE_SUMMARY_PROMPT
    assert audit._APP_GUIDE is P.APP_GUIDE
    assert chains.get_generator_chain("m").prompt_template is P.GENERATOR_PROMPT_TEMPLATE
    assert chains.get_reflection_chain("m").prompt_template is P.REFLECTION_PROMPT_TEMPLATE
    assert chains.get_excel_scoping_chain("m").prompt_template is P.EXCEL_SCOPING_JUDGE_PROMPT_TEMPLATE
    assert chains.get_rag_qa_chain("m").prompt_template is P.RAG_QA_PROMPT_TEMPLATE


# ── what the senders send ───────────────────────────────────────────────────

class _Stop(BaseException):
    """Ends a run at its first model call (an Exception would be caught)."""


@pytest.fixture
def sent(monkeypatch):
    """The prompts handed to query_llm, which answers nothing."""
    import src.backend.ai.client as client
    out, mode = [], {"stop": False}

    def fake(prompt, *a, **k):
        out.append(prompt)
        if mode["stop"]:
            raise _Stop()
        return "<audit_finding><status>COMPLIANT</status></audit_finding>"

    monkeypatch.setattr(client, "query_llm", fake)
    monkeypatch.setattr(client, "count_tokens", lambda text, host=None, timeout=1.5: len(text or "") // 4)
    monkeypatch.setenv("LLM_NUM_CTX", "32768")
    return out, mode


def test_the_evidence_summary_and_topics_are_these_templates_filled(sent):
    out, mode = sent
    from src.backend.jobs import runner
    runner._generate_context_summary("--- FILE: policy.docx ---\nBackups run daily.", "gemma4:e4b")
    assert out == [P.CONTEXT_SUMMARY_PROMPT.format(sample_text="FILE: policy.docx\nBackups run daily.\n\n")]
    out.clear()
    mode["stop"] = True
    with pytest.raises(_Stop):
        runner.generate_ollama_findings("policy text\n\nlog text", ["policy.docx", "log.txt"], None, "Gemma 4 (e4b)")
    assert out == [P.EVIDENCE_TOPICS_PROMPT.format(
        files_block="FILE: policy.docx\nCONTENT: policy text\n\nFILE: log.txt\nCONTENT: log text")]


def test_a_vapt_audit_picks_the_vapt_judging_prompts(sent):
    out, _mode = sent
    from src.backend.iso import prompts as chains
    fields = {"control_id": "vapt-1", "standard": "VAPT", "session_id": "s"}
    for template in (P.VAPT_GENERATOR_PROMPT_TEMPLATE, P.VAPT_REFLECTION_PROMPT_TEMPLATE):
        for _lit, field, _spec, _conv in __import__("string").Formatter().parse(template):
            if field:
                fields.setdefault(field, f"<{field}>")
    chains.get_generator_chain("m").invoke(dict(fields))
    chains.get_reflection_chain("m").invoke(dict(fields))
    head = lambda t: t.split("{", 1)[0]
    assert out[0].startswith(head(P.VAPT_GENERATOR_PROMPT_TEMPLATE)) and "<control_id>" not in out[0]
    assert out[1].startswith(head(P.VAPT_REFLECTION_PROMPT_TEMPLATE))


def test_the_assistant_sends_its_prompt_with_the_app_guide(sent, tmp_path, monkeypatch):
    out, _mode = sent
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from src.backend.api import audit
    from src.database.db import AuditReport, Base
    eng = create_engine("sqlite:///" + str(tmp_path / "chat.db"))
    Base.metadata.create_all(eng)
    S = sessionmaker(bind=eng)
    monkeypatch.setattr(audit, "SessionLocal", S)
    monkeypatch.setattr(audit, "_require_auth", lambda _r: {"username": "a", "role": "admin"})
    monkeypatch.setattr(audit, "_assert_session_access", lambda *a, **k: None)
    monkeypatch.setattr(audit, "log_system_event", lambda *a, **k: None)
    s = S()
    s.add(AuditReport(session_id="chat-1", session_title="chat-1", framework="ISO 27001", created_by="a"))
    s.commit()
    s.close()
    app = FastAPI()
    app.include_router(audit.router, prefix="/api")
    r = TestClient(app).post("/api/audit/chats/send", json={"session_id": "chat-1", "message": "Hello {there} %s",
                                                             "username": "a", "model_choice": "Gemma 4 (e4b)"})
    assert r.status_code == 200, r.text
    assert out == [P.ASSISTANT_PROMPT.format(
        session_id="chat-1", finding_count=0,
        session_context="No active audit findings recorded yet for this session.",
        control_reference="", app_guide=P.APP_GUIDE, user_message="Hello {there} %s")]
