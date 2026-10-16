# -*- coding: utf-8 -*-
"""The assistant names a control from the appliance's catalogue, not from memory.

    pytest dev_only/tests/test_chat_control_reference.py -v

Asked "what does ISO 27001 control 8.13 require?", the assistant answered
"management of security logs" once and "access restricted by least privilege"
the next time. 8.13 is Information Backup. The controls a question names are now
looked up in the catalogue the audits run on and given to the model with the
question, with the rule to keep their titles and not to guess a number the
catalogue does not hold. Checked live on the 12B model.
"""
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import src.backend.ai.client as llm_client
import src.backend.api.audit as audit_ep
from src.backend.api.audit import _chat_control_reference
from src.database.db import AuditReport, Base


@pytest.fixture(autouse=True)
def no_custom_controls(monkeypatch):
    import src.database.db as db
    monkeypatch.setattr(db, "get_all_custom_controls", lambda active_only=True: [])


@pytest.mark.parametrize("question, expected", [
    ("In one sentence, what does ISO 27001:2022 control 8.13 require?", "8.13 Information Backup (ISO 27001)"),
    ("Explain A.5.15 please", "5.15 Access Control (ISO 27001)"),
    ("what is covered by VAPT-5?", "VAPT-5 Internal Network Penetration Test (VAPT)"),
    ("and vapt 5?", "VAPT-5 Internal Network Penetration Test (VAPT)"),
])
def test_a_named_control_is_looked_up(question, expected):
    lines = _chat_control_reference(question)
    assert len(lines) == 1 and lines[0].startswith("- " + expected)


def test_each_named_control_once_in_question_order():
    lines = _chat_control_reference("Compare 8.15 with 8.16, then 8.15 again")
    assert [l.split(" (")[0] for l in lines] == ["- 8.15 Logging", "- 8.16 Monitoring Activities"]


@pytest.mark.parametrize("question", [
    "What is the purpose of an information security audit?",
    "ISO 27001:2022 has how many controls?",          # 27001 and 2022 are not control numbers
    "Version 5.0 of the policy",                       # a bare number is not taken as a control
])
def test_nothing_is_added_without_a_control_number(question):
    assert _chat_control_reference(question) == []


@pytest.mark.parametrize("question, cid", [
    ("In one sentence, what does ISO 27001 control 8.99 require?", "8.99"),
    ("What is A.6.40?", "6.40"),
    ("Explain VAPT-99", "VAPT-99"),
])
def test_a_control_number_the_catalogue_lacks_is_said_outright(question, cid):
    """Told only not to guess, the 12B model described a control 8.99."""
    assert _chat_control_reference(question) == [f"- {cid}: this appliance's catalogue has no control with this number."]


def test_a_custom_control_is_looked_up(monkeypatch):
    import src.database.db as db
    monkeypatch.setattr(db, "get_all_custom_controls", lambda active_only=True: [
        {"control_id": "AI-7", "control_name": "Model access review", "description": "Quarterly review of model access.",
         "framework": "ISO 27001"}])
    lines = _chat_control_reference("What is AI-7 about?")
    assert lines == ["- AI-7 Model access review (ISO 27001, a custom control added on this appliance). "
                     "Description: Quarterly review of model access."]


@pytest.fixture
def chat(tmp_path, monkeypatch):
    eng = create_engine("sqlite:///" + str(tmp_path / "chat.db"))
    Base.metadata.create_all(eng)
    S = sessionmaker(bind=eng)
    monkeypatch.setattr(audit_ep, "SessionLocal", S)
    monkeypatch.setattr(audit_ep, "_require_auth", lambda _r: {"username": "a", "role": "auditor"})
    monkeypatch.setattr(audit_ep, "_assert_session_access", lambda *a, **k: None)
    s = S()
    s.add(AuditReport(session_id="chat-ref", session_title="c", framework="ISO 27001", created_by="a"))
    s.commit()
    s.close()
    sent = {}

    def fake_llm(prompt, **kw):
        sent["prompt"] = prompt
        return sent.get("reply", "8.13 Information Backup requires backup copies to be kept and tested.")
    monkeypatch.setattr(llm_client, "query_llm", fake_llm)
    app = FastAPI()
    app.include_router(audit_ep.router, prefix="/api")
    return TestClient(app), sent


def test_the_model_is_given_the_catalogue_entry_and_the_rule(chat):
    client, sent = chat
    r = client.post("/api/audit/chats/send", json={"session_id": "chat-ref", "message": "What does 8.13 require?",
                                                    "model_choice": "Gemma 4 (e4b)"})
    assert r.status_code == 200
    p = sent["prompt"]
    assert "Control reference -- the controls named in the question" in p
    assert "- 8.13 Information Backup (ISO 27001). Evidence an auditor looks for:" in p
    assert "never work out what a number covers from memory" in p


def test_a_question_without_a_control_gets_no_reference(chat):
    client, sent = chat
    client.post("/api/audit/chats/send", json={"session_id": "chat-ref", "message": "What is an ISMS?",
                                               "model_choice": "Gemma 4 (e4b)"})
    assert "Control reference --" not in sent["prompt"]


def test_with_no_model_reply_the_catalogue_answers(chat):
    client, sent = chat
    sent["reply"] = ""
    r = client.post("/api/audit/chats/send", json={"session_id": "chat-ref", "message": "What does 8.13 require?",
                                                    "model_choice": "Gemma 4 (e4b)"})
    body = r.json()
    reply = body.get("response") or body.get("reply") or ""
    assert "8.13 Information Backup" in reply
