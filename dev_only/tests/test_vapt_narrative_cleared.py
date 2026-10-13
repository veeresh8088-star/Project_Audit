# -*- coding: utf-8 -*-
"""A scan without AI recommendations does not keep an earlier run's summary.

The report row kept the AI executive summary of the last AI run; rescanned
without AI, the report printed a summary of findings it no longer had.
"""
import io
import json
import os

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from src.backend.jobs import runner as bg_worker
from src.database.db import AuditReport, Base

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OLD = {"overview": "SWEET32 (High) and a self-signed certificate.", "recommendations": "1. Disable 3DES."}


def test_a_run_without_ai_forgets_the_earlier_summary(tmp_path, monkeypatch):
    eng = create_engine("sqlite:///" + str(tmp_path / "t.db"))
    Base.metadata.create_all(eng)
    S = sessionmaker(bind=eng)
    s = S()
    s.add(AuditReport(session_id="sess-c", session_title="t", framework="VAPT", report_narrative_json=json.dumps(OLD)))
    s.commit()
    s.close()
    monkeypatch.setattr(bg_worker, "SessionLocal", S)
    bg_worker._bg_store.setdefault("report_narrative", {})["sess-c"] = OLD
    bg_worker._clear_report_narrative("sess-c")
    s = S()
    assert s.query(AuditReport).filter(AuditReport.session_id == "sess-c").first().report_narrative_json is None
    s.close()
    assert "sess-c" not in bg_worker._bg_store["report_narrative"]


def test_the_worker_clears_it_when_it_writes_none():
    src = io.open(os.path.join(ROOT, "src", "backend", "jobs", "runner.py"), encoding="utf-8").read()
    assert ("        if not (all_findings and ai_recommendations):\n"
            "            _clear_report_narrative(bg_key)\n"
            "        if all_findings and ai_recommendations:") in src
