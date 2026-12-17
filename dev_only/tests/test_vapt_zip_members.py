# -*- coding: utf-8 -*-
"""A zip uploaded to a VAPT session keeps every file in it, whatever its
extension.

    pytest dev_only/tests/test_vapt_zip_members.py -v

The scan reads a file by what it holds, not by its name: nmap output saved as
nmap.out is read as nmap, uploaded on its own. Inside a zip, the upload kept
only a fixed list of extensions and dropped the rest unseen -- a zip of
scan.nessus and nmap.out gave 2 findings of 9, with no word about nmap.out.
Now a VAPT upload keeps every member but a program or script, and names any
member it leaves out. A PQC upload does too (its configs are .conf, .cfg, .yaml,
.pem, sshd_config ...). Other frameworks keep the list as it was.
"""
import io
import zipfile

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import src.backend.api.audit as audit_ep
from src.database.db import AuditReport, Base, EvidenceFile
from test_scanner_parser_accuracy import NMAP_TWO_HOSTS
from test_vapt_readers import NESSUS


def _zip(files):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n, d in files:
            z.writestr(n, d)
    return b.getvalue()


@pytest.fixture
def env(tmp_path, monkeypatch):
    eng = create_engine("sqlite:///" + str(tmp_path / "zip.db"))
    Base.metadata.create_all(eng)
    S = sessionmaker(bind=eng)
    monkeypatch.chdir(tmp_path)                       # evidence goes to ./data/evidence
    monkeypatch.setattr(audit_ep, "SessionLocal", S)
    monkeypatch.setattr(audit_ep, "_require_auth", lambda _r: {"username": "a", "role": "admin"})
    monkeypatch.setattr(audit_ep, "_assert_session_access", lambda *a, **k: None)
    monkeypatch.setattr(audit_ep, "_assert_session_not_running", lambda *a, **k: None)
    monkeypatch.setattr(audit_ep, "_bg_extract_and_chunk", lambda *a, **k: None)
    monkeypatch.setattr(audit_ep, "log_system_event", lambda *a, **k: None)
    app = FastAPI()
    app.include_router(audit_ep.router, prefix="/api")
    return S, TestClient(app)


def _upload(S, client, sid, framework, name, data):
    s = S()
    s.add(AuditReport(session_id=sid, session_title=sid, framework=framework, created_by="a"))
    s.commit()
    s.close()
    body = client.post("/api/audit/upload", data={"session_id": sid, "username": "a"},
                       files=[("files", (name, data))]).json()
    s = S()
    rep = s.query(AuditReport).filter(AuditReport.session_id == sid).first()
    stored = sorted(e.filename for e in s.query(EvidenceFile).filter(EvidenceFile.report_id == rep.id))
    s.close()
    return body, stored


MIXED = [("scan.nessus", NESSUS), ("nmap.out", NMAP_TWO_HOSTS), ("notes/scan.dat", NESSUS)]


def test_a_vapt_zip_keeps_every_member_whatever_its_extension(env):
    S, client = env
    body, stored = _upload(S, client, "z-vapt", "VAPT Framework Controls", "bundle.zip", _zip(MIXED))
    assert stored == ["nmap.out", "scan.dat", "scan.nessus"]
    assert body["blocked"] == []


def test_a_program_or_script_inside_is_left_out_and_named(env):
    S, client = env
    body, stored = _upload(S, client, "z-prog", "VAPT Framework Controls", "bundle.zip",
                           _zip(MIXED[:2] + [("run.sh", "#!/bin/sh\necho hi\n"), ("tool.exe", "MZ")]))
    assert stored == ["nmap.out", "scan.nessus"]
    assert sorted(b["filename"] for b in body["blocked"]) == ["run.sh", "tool.exe"]
    assert all("not uploaded" in b["reason"] for b in body["blocked"])


def test_a_zip_of_only_a_program_stores_nothing(env):
    S, client = env
    body, stored = _upload(S, client, "z-only", "VAPT Framework Controls", "only.zip", _zip([("x.ps1", "Write-Host")]))
    assert stored == [] and [b["filename"] for b in body["blocked"]] == ["x.ps1"]


def test_operating_system_files_are_not_evidence(env):
    S, client = env
    _body, stored = _upload(S, client, "z-os", "VAPT Framework Controls", "bundle.zip",
                            _zip(MIXED[:1] + [("Thumbs.db", b"\x00\x01"), ("desktop.ini", "[.ShellClassInfo]"),
                                              (".DS_Store", b"\x00")]))
    assert stored == ["scan.nessus"]


@pytest.mark.parametrize("framework", ["ISO 27001"])
def test_other_frameworks_keep_the_list_as_it_was(env, framework):
    """VAPT and PQC changed: an ISO zip still keeps its listed types only."""
    S, client = env
    body, stored = _upload(S, client, "z-" + framework[:3], framework, "bundle.zip", _zip(MIXED))
    assert stored == ["scan.nessus"] and body["blocked"] == []


def test_a_pqc_zip_of_configs_keeps_them_all(env):
    """A PQC session follows VAPT's rule (the owner, 2026-11-06: "same as vapt"). The list kept .txt and
    .json but not .conf, .cfg, .yaml or .pem, nor sshd_config: a zip of configs lost most of them unseen."""
    S, client = env
    configs = [("nginx.conf", "ssl_protocols TLSv1.2;\n"), ("sshd_config", "KexAlgorithms curve25519-sha256\n"),
               ("haproxy.cfg", "ssl-default-bind-ciphers ECDHE-RSA-AES128-GCM-SHA256\n"),
               ("k8s/ingress.yaml", "tls:\n- secretName: web\n"), ("certs/server.pem", "-----BEGIN CERTIFICATE-----\n"),
               ("deploy.sh", "#!/bin/sh\nopenssl req -newkey rsa:2048\n")]
    body, stored = _upload(S, client, "z-pqc", "PQC Readiness", "configs.zip", _zip(configs))
    assert stored == ["haproxy.cfg", "ingress.yaml", "nginx.conf", "server.pem", "sshd_config"]
    assert [b["filename"] for b in body["blocked"]] == ["deploy.sh"]           # a script: named, not stored
