# -*- coding: utf-8 -*-
"""The Report Metadata window shows the logo the reports will use.

    pytest dev_only/tests/test_saved_logo_preview.py -v

After a reload the window showed the placeholder and no Reset button while the
reports kept printing the saved logo -- it only ever previewed a file just
picked. GET /audit/upload-logo now returns the saved logo (404 when there is
none), and opening the window shows it with its Reset button. Checked in a
browser: upload, reload, reopen -- the logo and Reset are there.
"""
import io
import os
import re

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import src.backend.api.audit as audit_ep

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
JS = io.open(os.path.join(ROOT, "src", "frontend", "app.js"), encoding="utf-8").read()
PNG = b"\x89PNG\r\n\x1a\n" + b"\0" * 32
JPG = b"\xff\xd8\xff\xe0" + b"\0" * 32


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(audit_ep._paths, "ASSETS_DIR", str(tmp_path))
    role = {"role": "auditor"}
    monkeypatch.setattr(audit_ep, "_require_auth", lambda _r: {"username": "a", **role})
    app = FastAPI()
    app.include_router(audit_ep.router, prefix="/api")
    return TestClient(app), tmp_path, role


def test_no_saved_logo_is_no_content(client):
    """204, not 404: the browser logs a 404 as a failed request."""
    c, _tmp, _role = client
    r = c.get("/api/audit/upload-logo", params={"kind": "auditor"})
    assert r.status_code == 204 and r.content == b""


def test_the_saved_logo_comes_back_as_saved(client):
    c, tmp, _role = client
    (tmp / "custom_company_logo.png").write_bytes(PNG)
    (tmp / "custom_auditee_logo.png").write_bytes(JPG)
    r = c.get("/api/audit/upload-logo", params={"kind": "auditor"})
    assert r.status_code == 200 and r.content == PNG and r.headers["content-type"] == "image/png"
    r = c.get("/api/audit/upload-logo", params={"kind": "auditee"})
    assert r.status_code == 200 and r.content == JPG and r.headers["content-type"] == "image/jpeg"


def test_only_auditors_and_admins(client):
    c, tmp, role = client
    (tmp / "custom_company_logo.png").write_bytes(PNG)
    role["role"] = "auditee"
    assert c.get("/api/audit/upload-logo", params={"kind": "auditor"}).status_code == 403


def test_an_unknown_kind_is_refused(client):
    c, _tmp, _role = client
    assert c.get("/api/audit/upload-logo", params={"kind": "other"}).status_code == 400


def test_opening_the_window_shows_the_saved_logos():
    m = re.search(r"\nfunction openBrandingModal\(.*?\n\}", JS, re.S)
    assert "refreshSavedLogoPreviews();" in m.group(0)
    body = JS[JS.index("async function refreshSavedLogoPreviews("):]
    body = body[:body.index("\n}\n")]
    for el in ("meta-logo-preview", "logo-status-tag", "btn-reset-logo",
               "meta-auditee-logo-preview", "auditee-logo-status-tag", "btn-reset-auditee-logo"):
        assert el in body, el
    assert 'reset.style.display = url ? "block" : "none";' in body
    assert "if (res.status === 200) url = URL.createObjectURL(" in body
