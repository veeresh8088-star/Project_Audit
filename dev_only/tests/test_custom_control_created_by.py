# -*- coding: utf-8 -*-
"""A custom control records who added it: the signed-in account.

The Manage Controls form sends no created_by, so the request's default
("auditor") was stored for every control it added. The account comes from the
sign-in token instead.
"""
from fastapi import FastAPI
from fastapi.testclient import TestClient

import src.backend.api.controls as controls_ep


def test_the_signed_in_account_is_recorded(monkeypatch):
    seen = {}
    monkeypatch.setattr(controls_ep, "_require_auth", lambda _r: {"username": "lead@firm.com", "role": "auditor"})
    monkeypatch.setattr(controls_ep, "add_custom_control", lambda **kw: seen.update(kw) or 7)
    app = FastAPI()
    app.include_router(controls_ep.router, prefix="/api")
    r = TestClient(app).post("/api/controls", json={
        "control_id": "5.99", "control_name": "AI system security", "category": "Organizational",
        "framework": "ISO 27001", "description": "Security of AI systems.", "keywords": ["ai"]})
    assert r.status_code == 200 and r.json()["success"]
    assert seen["created_by"] == "lead@firm.com"
