# -*- coding: utf-8 -*-
"""Each scan version keeps the executive summary written for it.

The report row kept one AI summary, rewritten by each AI run. After a v2
retest, v1 exported as it stood printed v2's summary -- "no critical or
high-severity vulnerabilities ... self-signed certificate and TLS 1.0" on a
report whose findings were SWEET32 (High) and the certificate, without TLS 1.0
(found running v1 -> v2 with AI through the page). A run without AI left the
previous run's summary on a report it no longer described.
"""
import json

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from src.backend.api import audit as audit_ep
from src.backend.jobs import runner as bg_worker
from src.database.db import AuditReport, Base

V1 = {"overview": "v1: SWEET32 (High) and a self-signed certificate.", "recommendations": "1. Disable 3DES."}
V2 = {"overview": "v2: a self-signed certificate and TLS 1.0.", "recommendations": "1. Disable TLS 1.0."}


class _Row:
    def __init__(self, raw, session_id="s-1"):
        self.report_narrative_json = raw
        self.session_id = session_id


def test_each_version_is_exported_with_its_own_summary():
    row = _Row(json.dumps(dict(V2, by_round={"1": V1, "2": V2})))
    assert audit_ep._load_report_narrative(row, 1, 2)["overview"] == V1["overview"]
    assert audit_ep._load_report_narrative(row, 2, 2)["overview"] == V2["overview"]
    assert audit_ep._load_report_narrative(row, None, 2)["overview"] == V2["overview"]     # the latest


def test_a_version_written_without_ai_has_no_summary():
    row = _Row(json.dumps({"overview": "", "recommendations": "", "by_round": {"1": V1}}))
    assert audit_ep._load_report_narrative(row, 2, 2) is None
    assert audit_ep._load_report_narrative(row, 1, 2)["overview"] == V1["overview"]


def test_a_summary_saved_before_versions_were_kept_is_the_latest_only():
    row = _Row(json.dumps(V2))
    assert audit_ep._load_report_narrative(row, 1, 2) is None
    assert audit_ep._load_report_narrative(row, 2, 2)["overview"] == V2["overview"]
    assert audit_ep._load_report_narrative(row)["overview"] == V2["overview"]          # PQC, ISO: no versions


def _db(tmp_path, monkeypatch):
    eng = create_engine("sqlite:///" + str(tmp_path / "t.db"))
    Base.metadata.create_all(eng)
    S = sessionmaker(bind=eng)
    s = S()
    s.add(AuditReport(session_id="sess-n", session_title="t", framework="VAPT"))
    s.commit()
    s.close()
    monkeypatch.setattr(bg_worker, "SessionLocal", S)
    bg_worker._bg_store.get("report_narrative", {}).pop("sess-n", None)
    return S


def _stored(S):
    s = S()
    try:
        raw = s.query(AuditReport).filter(AuditReport.session_id == "sess-n").first().report_narrative_json
        return json.loads(raw) if raw else None
    finally:
        s.close()


def test_the_worker_keeps_each_versions_summary(tmp_path, monkeypatch):
    S = _db(tmp_path, monkeypatch)
    bg_worker._save_report_narrative("sess-n", V1, 1)
    bg_worker._save_report_narrative("sess-n", V2, 2)
    got = _stored(S)
    assert got["by_round"] == {"1": V1, "2": V2} and got["overview"] == V2["overview"]
    # a v3 retest without AI: v3 has none, v1 and v2 keep theirs
    bg_worker._save_report_narrative("sess-n", None, 3)
    got = _stored(S)
    assert got["by_round"] == {"1": V1, "2": V2} and got["overview"] == ""
    assert audit_ep._load_report_narrative(_Row(json.dumps(got), "sess-n"), None, 3) is None
    # a start-over (version 1) without AI: no summary left at all
    bg_worker._save_report_narrative("sess-n", None, 1)
    assert _stored(S) is None
    assert "sess-n" not in (bg_worker._bg_store.get("report_narrative") or {})
