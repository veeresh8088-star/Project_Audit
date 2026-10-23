# -*- coding: utf-8 -*-
"""The admin's Live Server Metrics and benchmark show what really happened.

    pytest dev_only/tests/test_admin_live_metrics.py -v

Checked against a real one-control ISO audit (e2e v21), the panel and the
benchmark were wrong in seven ways:
  - the table showed the 25 OLDEST of 71 sessions, so the audit just run was
    not in it;
  - "Avg / Control" read 1 s for a 137 s control: the measured time was divided
    by every row's controls, measured or not;
  - a session with no files was shown with 1, and a session never run as
    "done" with 350 tokens and 1 control (a per-finding formula filled in what
    was not measured);
  - a VAPT/PQC scan was never measured at all;
  - the benchmark recorded a 109 KB upload as 4 KB (twice the text's length);
  - the audit's first model step (the documents' scope) was in neither total.
"""
import io
import os
import time
from datetime import datetime, timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import src.database.db as dbmod
from src.backend.ai import client as llm_client
from src.backend.ai import metrics
from src.database.db import AuditReport, Base, EvidenceFile, Finding

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RUNNER = io.open(os.path.join(ROOT, "src", "backend", "jobs", "runner.py"), encoding="utf-8").read()
JS = io.open(os.path.join(ROOT, "src", "frontend", "app.js"), encoding="utf-8").read()


class FakeRedis:
    """The few Redis commands metrics.py uses, in memory."""

    def __init__(self):
        self.kv, self.sets, self.lists = {}, {}, {}

    def ping(self):
        return True

    def pipeline(self):
        return self

    def execute(self):
        return []

    def get(self, k):
        return self.kv.get(k)

    def set(self, k, v):
        self.kv[k] = str(v)

    def expire(self, *_a):
        return True

    def incrby(self, k, n):
        self.kv[k] = str(int(float(self.kv.get(k) or 0)) + int(n))

    def incrbyfloat(self, k, n):
        self.kv[k] = str(float(self.kv.get(k) or 0) + float(n))

    def sadd(self, k, *v):
        self.sets.setdefault(k, set()).update(v)

    def srem(self, k, *v):
        self.sets.setdefault(k, set()).difference_update(v)

    def smembers(self, k):
        return set(self.sets.get(k, set()))

    def lpush(self, k, v):
        self.lists.setdefault(k, []).insert(0, v)

    def lrem(self, k, _n, v):
        self.lists[k] = [x for x in self.lists.get(k, []) if x != v]

    def ltrim(self, k, a, b):
        self.lists[k] = self.lists.get(k, [])[a:b + 1]

    def lrange(self, k, a, b):
        return self.lists.get(k, [])[a:b + 1]


@pytest.fixture
def live(tmp_path, monkeypatch):
    eng = create_engine("sqlite:///" + str(tmp_path / "m.db"))
    Base.metadata.create_all(eng)
    S = sessionmaker(bind=eng)
    monkeypatch.setattr(dbmod, "SessionLocal", S)
    r = FakeRedis()
    monkeypatch.setattr(metrics, "_get_redis", lambda: r)
    return {"S": S, "r": r}


def _report(S, sid, framework="ISO 27001", status="Draft", age_days=1, findings=0, files=0, deleted=0):
    s = S()
    rep = AuditReport(session_id=sid, session_title=sid, framework=framework, status=status, created_by="aud",
                      created_at=datetime.utcnow() - timedelta(days=age_days))
    s.add(rep)
    s.commit()
    for i in range(findings):
        s.add(Finding(report_id=rep.id, control_id=f"5.{i}", control_name=f"c{i}", status="Non-Compliant"))
    for i in range(files):
        s.add(EvidenceFile(report_id=rep.id, filename=f"f{i}.pdf", file_path="x", is_deleted=i < deleted))
    s.commit()
    s.close()


def _measured_iso_run(sid, control_s=137.0, scope_s=34.0):
    metrics.session_start(sid, auditor="aud", files_count=4, file_mb=0.106)
    metrics.push_session_usage(sid, 700, 143, scope_s)               # the documents' scope step
    metrics.push_control_metrics(sid, 4574, 770, control_s)
    metrics.session_done(sid, "done")


def test_the_newest_session_is_shown_first(live):
    for i in range(30):
        _report(live["S"], f"old-{i:02d}", status="Pending Review", age_days=2 + i, findings=1, files=1)
    _report(live["S"], "just-run", status="Pending Review", age_days=0, findings=1, files=4)
    _measured_iso_run("just-run")
    rows = metrics.get_live_metrics()["active_sessions"]
    assert rows[0]["session_id"] == "just-run" and not rows[0]["is_estimated"]
    assert [r["session_id"] for r in rows[1:4]] == ["old-00", "old-01", "old-02"]      # then the newest


def test_avg_per_control_is_the_controls_own_time(live):
    for i in range(20):
        _report(live["S"], f"iso-{i}", status="Pending Review", findings=7, files=2)   # unmeasured: 140 controls
    _measured_iso_run("run-1")
    m = metrics.get_live_metrics()
    assert m["avg_latency_per_ctrl_str"] == "2m 17.0s"                    # 137 s over 1 control (was 1 s)
    assert m["global_tokens"] == 700 + 143 + 4574 + 770                    # with the scope step
    assert m["global_latency_str"] == "2m 51.0s"                            # 137 + 34
    assert m["global_files"] == 4


def test_an_unmeasured_session_shows_its_real_files_and_nothing_invented(live):
    _report(live["S"], "never-run", status="Draft", files=0)
    _report(live["S"], "ran-iso", status="Reviewed & Finalized", findings=3, files=3, deleted=1)
    _report(live["S"], "ran-vapt", framework="VAPT Framework Controls", status="Pending Review", findings=5, files=1)
    rows = {r["session_id"]: r for r in metrics.get_live_metrics()["active_sessions"]}
    never = rows["never-run"]
    assert (never["status"], never["files"], never["tokens"], never["controls"], never["latency_str"]) == \
        ("not run", 0, 0, 0, None)
    assert (rows["ran-iso"]["status"], rows["ran-iso"]["files"], rows["ran-iso"]["controls"]) == ("done", 2, 3)
    assert rows["ran-vapt"]["controls"] == 0                    # a scan has no controls
    assert all(r["is_estimated"] for r in rows.values())


def test_without_redis_the_totals_are_unknown_not_zero(live, monkeypatch):
    monkeypatch.setattr(metrics, "_get_redis", lambda: None)
    _report(live["S"], "s1", status="Pending Review", findings=2, files=2)
    m = metrics.get_live_metrics()
    assert m["redis_available"] is False and m["global_tokens"] is None and m["avg_latency_per_ctrl_str"] is None
    assert m["active_sessions"][0]["files"] == 2


def test_the_running_count_reads_the_running_sessions_only(live, monkeypatch):
    metrics.session_start("a", "aud", 1, 0.1)
    metrics.session_start("b", "aud", 1, 0.1)
    metrics.session_done("b")
    monkeypatch.setattr(metrics, "_fetch_db_completed_sessions",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("read the database")))
    assert metrics.get_running_session_count() == 1


def test_a_vapt_scan_is_measured(live, monkeypatch):
    from dev_only.tests.test_vapt_retest_flow import V1_NESSUS
    from src.backend.jobs import runner as worker
    monkeypatch.setattr(worker, "SessionLocal", live["S"])
    _report(live["S"], "scan-1", framework="VAPT Framework Controls")
    worker._vapt_metrics_start("scan-1", [{"name": "v1.nessus", "bytes": V1_NESSUS}])
    assert live["r"].get("session:scan-1:status") == "running" and live["r"].get("session:scan-1:files") == "1"
    llm_client._note_session_usage("scan-1", 900, 300, 40.0)        # its AI recommendations' calls
    worker._vapt_metrics_finish("scan-1", time.time() - 52)
    row = next(r for r in metrics.get_live_metrics()["active_sessions"] if r["session_id"] == "scan-1")
    assert (row["status"], row["tokens"], row["controls"], row["files"]) == ("done", 1200, 0, 1)
    assert 51 <= row["latency_sec"] <= 54 and not row["is_estimated"]
    assert llm_client.take_session_usage("scan-1") == (0, 0, 0.0)  # taken, forgotten


def test_the_benchmark_and_registration_use_the_files_real_size():
    assert "sz = (file_sizes or {}).get(fname) or max(512, txt_c * 2)" in RUNNER
    assert 'file_sizes={f.get("name"): len(f.get("bytes") or b"") for f in files_data if f.get("name")}' in RUNNER
    assert '_total_file_bytes_pre = sum(len(f_data.get("bytes") or b"") for f_data in files_data)' in RUNNER


def test_the_audits_first_model_step_is_counted():
    assert "summary_text = _generate_context_summary(context, llm_model, token_stats=_ctx_stats)" in RUNNER
    assert "_audit_real_prompt_toks += int(_ctx_stats.get(\"prompt_tokens\") or 0)" in RUNNER
    assert "_rm.push_session_usage(checkpoint_session_id or bg_key" in RUNNER


def test_the_page_shows_what_is_not_measured_as_not_measured():
    live_js = JS[JS.index("async function loadLiveMetrics("):]
    live_js = live_js[:live_js.index("\n}\n")]
    assert "const tokCell = est ? _notMeasured" in live_js and "~${" not in live_js
    assert "most recent of ${sessions.length} sessions" in live_js


def test_the_benchmark_window_lists_the_most_recent_first():
    # It showed the first 10 records of the file, oldest first: the audit just
    # run was behind "Show More" (e2e v21).
    load = JS[JS.index("async function loadBenchmarkSessionsData("):]
    load = load[:load.index("\n}\n")]
    assert load.index("data.sessions.sort((a, b) => String(b.timestamp") < load.index("window.allBenchmarkSessionsCache = data.sessions;")
