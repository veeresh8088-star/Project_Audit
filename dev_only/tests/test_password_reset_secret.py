# -*- coding: utf-8 -*-
"""Forgot Password must not hand the account's authenticator to whoever asks.

    pytest dev_only/tests/test_password_reset_secret.py -v

The reset is proved with the 6-digit code from the authenticator app the account
set up when it registered. /auth/forgot-password/request used to answer with
that authenticator's secret and QR code -- to anyone who typed the username,
signed in or not -- and created one for an account that had none. In a browser,
knowing only a test account's username was enough to make a valid code, set a
new password and sign in as it.

Now the request step returns nothing about the authenticator and creates
nothing; the reset still works for the owner, who reads the code from their own
app; an account without an authenticator cannot be reset this way. Registration
still shows the new account its QR code once -- that is the enrolment.
"""
import io
import os
import re

import pyotp
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import src.backend.api.login as login
import src.backend.security.passwords as passwords
from src.backend.security.passwords import _hash_pw, _verify_pw
from src.database.db import Base, User

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SECRET = pyotp.random_base32()
OLD_PW, NEW_PW = "Owner@2026Box!", "Changed@2026Box!"


@pytest.fixture
def env(tmp_path, monkeypatch):
    eng = create_engine("sqlite:///" + str(tmp_path / "auth.db"))
    Base.metadata.create_all(eng)
    S = sessionmaker(bind=eng)
    monkeypatch.setattr(login, "SessionLocal", S)
    monkeypatch.setattr(passwords, "SessionLocal", S)
    monkeypatch.setattr(login, "log_system_event", lambda *a, **k: None)
    s = S()
    s.add(User(username="owner@testmail.com", password_hash=_hash_pw(OLD_PW), role="auditee", totp_secret=SECRET))
    s.add(User(username="no2fa@testmail.com", password_hash=_hash_pw(OLD_PW), role="auditee", totp_secret=None))
    s.commit()
    s.close()
    app = FastAPI()
    app.include_router(login.router, prefix="/api")
    return {"S": S, "client": TestClient(app)}


def _user(env, name):
    s = env["S"]()
    try:
        u = s.query(User).filter(User.username == name).first()
        return u.password_hash, u.totp_secret
    finally:
        s.close()


# ── the reported hole ────────────────────────────────────────────────────────

def test_the_request_step_says_nothing_about_the_authenticator(env):
    r = env["client"].post("/api/auth/forgot-password/request", json={"username": "owner@testmail.com"})
    assert r.status_code == 200
    body = r.json()
    assert "totp_secret" not in body and "qr_code_base64" not in body
    assert SECRET not in r.text


def test_the_request_step_creates_no_authenticator(env):
    r = env["client"].post("/api/auth/forgot-password/request", json={"username": "no2fa@testmail.com"})
    assert r.status_code == 400 and "administrator" in r.json()["detail"]
    assert _user(env, "no2fa@testmail.com")[1] is None


def test_a_code_made_without_the_owners_authenticator_does_not_reset(env):
    guess = pyotp.TOTP(pyotp.random_base32()).now()
    before = _user(env, "owner@testmail.com")[0]
    r = env["client"].post("/api/auth/forgot-password/reset",
                           json={"username": "owner@testmail.com", "otp_code": guess, "new_password": NEW_PW})
    assert r.status_code == 401
    assert _user(env, "owner@testmail.com")[0] == before


def test_an_account_without_an_authenticator_is_not_reset_and_gets_none(env):
    before = _user(env, "no2fa@testmail.com")[0]
    r = env["client"].post("/api/auth/forgot-password/reset",
                           json={"username": "no2fa@testmail.com", "otp_code": "123456", "new_password": NEW_PW})
    assert r.status_code == 400
    assert _user(env, "no2fa@testmail.com") == (before, None)


# ── what must keep working ───────────────────────────────────────────────────

def test_the_owner_resets_with_the_code_from_their_own_app(env):
    code = pyotp.TOTP(SECRET).now()
    r = env["client"].post("/api/auth/forgot-password/reset",
                           json={"username": "owner@testmail.com", "otp_code": code, "new_password": NEW_PW})
    assert r.status_code == 200 and r.json()["success"]
    pw_hash, secret = _user(env, "owner@testmail.com")
    assert _verify_pw(NEW_PW, pw_hash) and not _verify_pw(OLD_PW, pw_hash)
    assert secret == SECRET                          # the authenticator is unchanged


def test_the_reset_still_enforces_the_password_policy(env):
    code = pyotp.TOTP(SECRET).now()
    r = env["client"].post("/api/auth/forgot-password/reset",
                           json={"username": "owner@testmail.com", "otp_code": code, "new_password": "weak"})
    assert r.status_code == 400


def test_registration_still_shows_the_new_account_its_qr_once(env):
    r = env["client"].post("/api/auth/register",
                           json={"username": "new@testmail.com", "password": "Fresh@2026Box!", "role": "auditee"})
    assert r.status_code == 200
    body = r.json()
    assert body["totp_secret"] and body["qr_code_base64"].startswith("data:image/png;base64,")
    assert _user(env, "new@testmail.com")[1] == body["totp_secret"]


# ── the page ─────────────────────────────────────────────────────────────────

def _read(*parts):
    return io.open(os.path.join(ROOT, *parts), encoding="utf-8").read()


def test_the_reset_window_shows_no_qr_or_secret():
    js = _read("src", "frontend", "app.js")
    start = js.index("async function requestForgotPasswordTOTP(")
    body = js[start:js.index("async function submitResetPasswordTOTP(")]
    assert "totp_secret" not in body and "qr_code_base64" not in body
    html = _read("src", "frontend", "index.html")
    assert "fp-qr-img" not in html and "fp-qr-secret" not in html
    modal = html[html.index('id="fp-step-1"'):html.index("submitResetPasswordTOTP()")]
    assert "authenticator app" in modal and "QR" not in modal
