# -*- coding: utf-8 -*-
"""An overdue policy is not passed for want of a retrieved date; the code step
needs the password step.

    pytest dev_only/tests/test_policy_dates_and_login_ticket.py -v

1. 8.17 Clock Synchronization came out COMPLIANT on a Logging and Monitoring
   Policy whose own "Review due | 22 February 2026" had passed: the model sees
   only the passages retrieved for the control, and the document-control table
   was not among them, so the review date was "unknown" and blocked nothing.
   When the model gives no grounded review or expiry date and the control has
   exactly one policy document in scope, that document's own labelled dates are
   read -- and its name and version, where the model had named the NTP record
   as the policy.
2. /auth/verify-otp took a username and a code alone: whoever held an
   account's authenticator signed in without its password. /auth/login now
   hands out a short-lived ticket that the code step requires.
"""
import io
import os
from datetime import datetime, timedelta, timezone

import jwt
import pyotp
import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import src.backend.api.login as login
import src.backend.security.passwords as passwords
from src.backend.security.passwords import _hash_pw
from src.backend.iso import checker
from src.database.db import Base, User

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LOGGING_POLICY = ("LOGGING AND MONITORING POLICY -- DEMO LTD\n\n1. Purpose\n\nTo detect security events early.\n\n"
                  "3.4  Clock synchronisation SHALL be maintained across all logging sources.\n\n"
                  "Document ID | POL-LOG-004\n\nVersion | 2.0\n\nEffective | 22 February 2025\n\n"
                  "Review due | 22 February 2026\n\nOwner | SOC Manager")


def _future(text):
    return text.replace("Review due | 22 February 2026", "Review due | 22 February 2099")


def _finding(**kw):
    base = {"policy_status": "FOUND", "policy_assessment": "COMPLIANT", "policy_name": "NTP Configuration Record",
            "policy_finding": "The policy requires clock synchronization (Clause 3.4).", "policy_clause": "3.4"}
    base.update(kw)
    return base


# ── 1. the policy's own dates ────────────────────────────────────────────────

def test_the_dates_a_policy_states_in_its_document_control_table():
    got = checker.policy_dates_from_document(LOGGING_POLICY)
    assert got == {"policy_review_date": "22 February 2026", "policy_version": "2.0",
                   "policy_name": "LOGGING AND MONITORING POLICY -- DEMO LTD"}
    assert checker.policy_dates_from_document("Expiry date - 01/01/2027")["policy_expiry_date"] == "01/01/2027"
    assert checker.policy_dates_from_document("Valid until: 2027-06-30")["policy_expiry_date"] == "2027-06-30"
    assert checker.policy_dates_from_document("Next review: Mar 2027")["policy_review_date"] == "Mar 2027"


def test_a_date_that_is_no_deadline_or_is_ambiguous_is_not_read():
    assert checker.policy_dates_from_document("Last reviewed: 01 March 2024\nReview date: 01 March 2025") == {}
    assert checker.policy_dates_from_document("Next review: Mar 2027\nNext review: Apr 2027") == {}
    assert checker.policy_dates_from_document("Review due | soon") == {}


def test_an_overdue_policy_the_model_did_not_date_is_review_overdue():
    f = checker.resolve_policy_validity(_finding(), LOGGING_POLICY, None,
                                        {"Logging_and_Monitoring_Policy.docx": LOGGING_POLICY})
    assert f["policy_validity"] == "REVIEW_OVERDUE" and f["policy_review_date"] == "22 February 2026"
    assert f["policy_name"] == "LOGGING AND MONITORING POLICY -- DEMO LTD" and f["policy_version"] == "2.0"
    current = checker.resolve_policy_validity(_finding(), _future(LOGGING_POLICY), None,
                                              {"Logging_and_Monitoring_Policy.docx": _future(LOGGING_POLICY)})
    assert current["policy_validity"] == "CURRENT"


def test_what_the_model_dated_is_kept_and_nothing_is_guessed():
    # The model's own grounded date stands.
    f = checker.resolve_policy_validity(_finding(policy_review_date="22 February 2099"),
                                        _future(LOGGING_POLICY), None, {"p.docx": LOGGING_POLICY})
    assert f["policy_validity"] == "CURRENT" and f["policy_name"] == "NTP Configuration Record"
    # Two policies in scope: whose date it is is not known.
    f = checker.resolve_policy_validity(_finding(), LOGGING_POLICY, None,
                                        {"a_Policy.docx": LOGGING_POLICY, "b_Policy.docx": LOGGING_POLICY})
    assert f["policy_validity"] == "UNKNOWN"
    # No policy found: its date does not matter.
    f = checker.resolve_policy_validity(_finding(policy_status="NOT_FOUND"), LOGGING_POLICY, None,
                                        {"p.docx": LOGGING_POLICY})
    assert f["policy_validity"] == "UNKNOWN"
    # As before when no document text is given.
    assert checker.resolve_policy_validity(_finding(), LOGGING_POLICY, None)["policy_validity"] == "UNKNOWN"


def test_the_policy_texts_are_never_stored_with_the_finding():
    f = _finding(control_id="8.17 Clock Synchronization", status="COMPLIANT",
                 policy_document_texts={"p.docx": LOGGING_POLICY})
    out = checker.post_process(f, LOGGING_POLICY)
    assert "policy_document_texts" not in out


def test_the_validator_sends_the_scoped_policy_documents_but_not_for_a_question_row():
    src = io.open(os.path.join(ROOT, "src", "backend", "iso", "steps.py"), encoding="utf-8").read()
    block = src[src.index('draft_copy["rag_mode"] = bool(state.get("rag_mode"))'):]
    block = block[:block.index("validated_finding = post_process(")]
    assert 'if not (state.get("customize_mode") or state.get("rag_mode")):' in block
    assert 'state.get("policy_locked_filenames")' in block and "is_policy_document_name(f)" in block
    assert checker.is_policy_document_name("Logging_and_Monitoring_Policy.docx")
    assert not checker.is_policy_document_name("NTP_Configuration_Record.txt")


# ── 2. the code step needs the password step ─────────────────────────────────

SECRET = pyotp.random_base32()
PW = "Owner@2026Box!"


@pytest.fixture
def client(tmp_path, monkeypatch):
    eng = create_engine("sqlite:///" + str(tmp_path / "auth.db"))
    Base.metadata.create_all(eng)
    S = sessionmaker(bind=eng)
    monkeypatch.setattr(login, "SessionLocal", S)
    monkeypatch.setattr(passwords, "SessionLocal", S)
    monkeypatch.setattr(login, "log_system_event", lambda *a, **k: None)
    s = S()
    for name in ("owner@testmail.com", "other@testmail.com"):
        s.add(User(username=name, password_hash=_hash_pw(PW), role="auditor", totp_secret=SECRET))
    s.commit()
    s.close()
    app = FastAPI()
    app.include_router(login.router, prefix="/api")
    return TestClient(app)


def _code(c, user, ticket):
    body = {"username": user, "otp_code": pyotp.TOTP(SECRET).now()}
    if ticket is not None:
        body["login_ticket"] = ticket
    return c.post("/api/auth/verify-otp", json=body)


def test_a_code_alone_does_not_sign_in(client):
    r = _code(client, "owner@testmail.com", None)
    assert r.status_code == 401 and "password first" in r.json()["detail"]


def test_the_password_steps_ticket_and_the_code_sign_in(client):
    ticket = client.post("/api/auth/login", json={"username": "owner@testmail.com", "password": PW}).json()["login_ticket"]
    r = _code(client, "owner@testmail.com", ticket)
    assert r.status_code == 200 and r.json()["token"]


def test_a_ticket_is_for_its_own_account_and_for_a_few_minutes(client):
    ticket = client.post("/api/auth/login", json={"username": "owner@testmail.com", "password": PW}).json()["login_ticket"]
    assert _code(client, "other@testmail.com", ticket).status_code == 401
    old = jwt.encode({"sub": "owner@testmail.com", "purpose": "otp",
                      "exp": datetime.now(timezone.utc) - timedelta(minutes=1)}, login._TICKET_SECRET, algorithm="HS256")
    assert _code(client, "owner@testmail.com", old).status_code == 401
    session = login._create_token("owner@testmail.com", "auditor")
    assert _code(client, "owner@testmail.com", session).status_code == 401      # a session token is no ticket


def test_a_ticket_is_never_a_session_token(client):
    ticket = client.post("/api/auth/login", json={"username": "owner@testmail.com", "password": PW}).json()["login_ticket"]

    class _Req:
        headers = {"Authorization": "Bearer " + ticket}

    with pytest.raises(HTTPException) as e:
        login._require_auth(_Req())
    assert e.value.status_code == 401


def test_the_page_sends_the_ticket_with_the_code():
    js = io.open(os.path.join(ROOT, "src", "frontend", "app.js"), encoding="utf-8").read()
    assert '_loginTicket = data.login_ticket || "";' in js
    assert "otp_code: otpCode, login_ticket: _loginTicket" in js
