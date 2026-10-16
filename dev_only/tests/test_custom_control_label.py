# -*- coding: utf-8 -*-
"""A custom control is listed by its own label, without an internal number.

The controls list wrote every control as "<label> (<sl>)". A custom control's
sl is an internal index from 10000 up, so it read "AI system security (5.99)
[Custom] (10000)". The catalogue now marks custom controls and the list shows
their label alone; built-in controls are unchanged.
"""
import io
import os

from fastapi import FastAPI
from fastapi.testclient import TestClient

import src.backend.api.controls as controls_ep
import src.backend.jobs.runner as runner

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
JS = io.open(os.path.join(ROOT, "src", "frontend", "app.js"), encoding="utf-8").read()


def test_the_catalogue_marks_custom_controls(monkeypatch):
    monkeypatch.setattr(controls_ep, "_require_auth", lambda _r: {"username": "a", "role": "auditor"})
    monkeypatch.setattr(runner, "_load_custom_use_cases", lambda force=False: [
        {"sl": 10000, "use_case": "AI system security", "label": "AI system security (5.99) [Custom]",
         "category": "Organizational", "standard": "ISO 27001"}])
    app = FastAPI()
    app.include_router(controls_ep.router, prefix="/api")
    rows = TestClient(app).get("/api/controls/framework").json()["controls"]
    custom = [r for r in rows if r["sl"] == 10000]
    assert custom and custom[0]["custom"] is True
    assert all("custom" not in r for r in rows if r["sl"] != 10000)       # built-ins as before


def test_the_list_shows_a_custom_label_alone():
    assert "label.innerText = c.custom ? ctrlName : `${ctrlName} (${ctrlId})`;" in JS
