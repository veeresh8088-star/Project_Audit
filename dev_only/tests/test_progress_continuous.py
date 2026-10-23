# -*- coding: utf-8 -*-
"""The progress bar moves continuously, on every framework.

    pytest dev_only/tests/test_progress_continuous.py -v

A run reported progress only at its milestones, so the bar sat still for
minutes while the model worked and then jumped (10% to 30%). Each step now
records where it starts, the next milestone and how long it is expected to
take -- what that kind of step took lately on this machine -- and the status
endpoint moves the bar through the band at an even pace. A run's bar is shared
out by its steps' expected times, so a step of seconds no longer takes a
quarter of the bar from one of minutes (the model step took 2 minutes where a
fixed guess said 4 to 10: the bar crept, then jumped 44 -> 70). The page never
shows the bar going back, climbs to a new value instead of leaping, and shows
how long the current step has run.
"""
import io
import json
import os
import time

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import src.backend.api.audit as audit_ep
from src.backend.iso import steps as iso_steps
from src.backend.jobs import running
from dev_only.tests.test_vapt_retest_flow import (  # noqa: F401  (env is a fixture)
    V1_NESSUS, V1_TRACKER, _evidence, _scan, _session, env)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
JS = io.open(os.path.join(ROOT, "src", "frontend", "app.js"), encoding="utf-8").read()
RUNNER = io.open(os.path.join(ROOT, "src", "backend", "jobs", "runner.py"), encoding="utf-8").read()
STEPS = io.open(os.path.join(ROOT, "src", "backend", "iso", "steps.py"), encoding="utf-8").read()
FIXES = io.open(os.path.join(ROOT, "src", "backend", "vapt", "fixes.py"), encoding="utf-8").read()


@pytest.fixture(autouse=True)
def fresh_times(tmp_path, monkeypatch):
    """No step times learned yet, kept in a file of this test's own."""
    monkeypatch.setenv("AUDITBOX_PROGRESS_TIMES_FILE", str(tmp_path / "progress_step_times.json"))
    monkeypatch.setattr(running, "_step_times", {})
    monkeypatch.setattr(running, "_step_times_loaded", True)
    monkeypatch.setattr(running, "_step_times_saved_at", 0.0)
    yield tmp_path / "progress_step_times.json"


def _entry(key):
    return running._bg_store["progress"][key]


def test_within_a_step_the_bar_moves_at_an_even_pace_and_stops_short_of_the_next_milestone():
    running.set_progress("prog-a", 30, "Drafting", ceiling=70, tau=100)
    p = _entry("prog-a")
    seen = [running.progress_view(p, now=p["since"] + s)["percent"] for s in (0, 25, 50, 100, 200, 10 ** 6)]
    assert seen == [30, 39, 48, 66, 68, 69]                  # 90% of the band at the expected time, then slower
    assert all(b >= a for a, b in zip(seen, seen[1:]))
    view = running.progress_view(p, now=p["since"] + 42)
    assert view["elapsed"] == 42
    assert not {"ceiling", "since", "tau", "expect", "step"} & set(view)


def test_a_heartbeat_keeps_the_steps_start_and_the_next_step_records_how_long_it_took():
    running.set_progress("prog-b", 30, "Drafting", ceiling=70, tau=100, step="t.generate")
    since = _entry("prog-b")["since"]
    time.sleep(0.01)
    running.set_progress("prog-b", 30, "Drafting... still", ceiling=70, tau=100, step="t.generate")
    assert _entry("prog-b")["since"] == since
    with running._bg_lock:
        _entry("prog-b")["since"] -= 50                        # 50 seconds into the step
    running.set_progress("prog-b", 70, "Validating", ceiling=85, tau=10, step="t.validate")
    assert 49 <= running.step_estimate("t.generate", 999) <= 52
    assert _entry("prog-b")["since"] != since


def test_a_steps_measured_time_becomes_its_expected_time_and_is_kept_between_runs(fresh_times):
    assert running.step_estimate("t.model", 120) == 120        # nothing measured: the default
    running.note_step_time("t.model", 80)
    assert running.step_estimate("t.model", 120) == 80
    running.note_step_time("t.model", 40)
    assert running.step_estimate("t.model", 120) == 60         # half the last, half this one
    running.note_step_time("t.model", 0.05)                    # not a real step: ignored
    running.note_step_time("t.model", 7 * 3600)
    assert running.step_estimate("t.model", 120) == 60
    assert json.loads(fresh_times.read_text())["t.model"] == 80   # kept in data/ (written at most every 30 s)
    running._step_times.clear()
    running._step_times_loaded = False
    assert running.step_estimate("t.model", 120) == 80         # read back after a restart
    # A run's new step is expected to take what that kind took lately.
    running.set_progress("prog-c", 10, "Drafting", ceiling=90, tau=999, step="t.model")
    assert _entry("prog-c")["expect"] == 80


def test_a_runs_bar_is_shared_by_its_steps_expected_times():
    running.note_step_time("t.read", 2)
    running.note_step_time("t.model", 100)
    running.note_step_time("t.save", 1)
    pct, ceil, expect = running.plan_band("prog-d", [("t.read", 1, 10), ("t.model", 1, 10), ("t.save", 1, 10)])
    assert (pct, expect) == (0, 2) and 1.8 < ceil < 2.0       # two seconds of 103: under 2% of the bar
    running.set_progress("prog-d", 50, "Asking the model", ceiling=60)
    pct, ceil, expect = running.plan_band("prog-d", [("t.model", 3, 10), ("t.save", 1, 10)])
    assert pct == 50 and expect == 100 and abs(ceil - (50 + 49 * 100 / 301)) < 0.01   # one of three model calls
    pct, ceil, _e = running.plan_band("prog-d", [("t.save", 1, 10)], floor=70, top=99)
    assert (pct, ceil) == (70, 99)                              # never below the floor


def test_the_status_endpoint_shows_the_moving_value_and_how_long_the_step_has_run(monkeypatch):
    monkeypatch.setattr(audit_ep, "_require_auth", lambda _r: {"username": "a", "role": "admin"})
    monkeypatch.setattr(audit_ep, "get_resumable_checkpoint", lambda _s: None)
    # The endpoint's own store and set: test_dynamic_audit_capacity reloads
    # jobs.running, after which running._bg_store is a new dict the endpoint
    # never reads.
    with audit_ep._bg_lock:
        audit_ep._bg_store["progress"]["prog-e"] = {"text": "Drafting", "percent": 30, "ceiling": 70,
                                                    "since": time.time() - 120, "expect": 240.0}
        audit_ep._bg_running.add("prog-e")
    try:
        app = FastAPI()
        app.include_router(audit_ep.router, prefix="/api")
        body = TestClient(app).get("/api/audit/status/prog-e").json()
        assert body["status"] == "running" and 46 <= body["progress"]["percent"] <= 49
        assert 119 <= body["progress"]["elapsed"] <= 122
    finally:
        with audit_ep._bg_lock:
            audit_ep._bg_running.discard("prog-e")
            audit_ep._bg_store["progress"].pop("prog-e", None)


def test_an_iso_control_gives_its_model_step_nearly_all_of_its_share():
    for step, secs in (("iso.retrieve", 2), ("iso.generate", 120), ("iso.validate", 4)):
        running.note_step_time(step, secs)
    running.note_step_rate("iso.reflect", False)               # its correction pass seldom runs
    pct, ceil, expect = iso_steps.control_band("prog-f", 0, 1, "iso.retrieve")
    assert pct == 3 and ceil < 5 and expect == 2               # 3-100% is the controls' part
    pct, ceil, expect = iso_steps.control_band("prog-f", 0, 1, "iso.generate")
    assert pct == 3 and ceil > 95 and expect == 120
    # The fourth of ten controls: its own tenth of the bar, nothing more.
    pct, ceil, _e = iso_steps.control_band("prog-g", 3, 10, "iso.start")
    assert pct == int(iso_steps.iso_pct(0.3)) and ceil <= int(iso_steps.iso_pct(0.4))


def test_how_often_a_control_needs_its_correction_pass_is_counted_once_per_control():
    iso_steps.control_started("prog-h", 0)
    iso_steps._reflected["prog-h"] = (0, True)                 # control 1 needed its correction pass
    iso_steps.control_finished("prog-h", 0)
    assert running.rate_estimate("iso.reflect", 0.3) == 1.0
    iso_steps.control_started("prog-h", 1)
    iso_steps.control_finished("prog-h", 1)                    # control 2 did not
    assert abs(running.rate_estimate("iso.reflect", 0.3) - 0.7) < 1e-9
    iso_steps.control_started("prog-h", 0)                     # a new run of the session: nothing counted twice
    iso_steps.control_finished("prog-h", 0)
    assert abs(running.rate_estimate("iso.reflect", 0.3) - 0.49) < 1e-9


def test_the_iso_path_publishes_each_phase_with_its_band_and_time():
    assert "pct, ceiling, expect = control_band(bg_key, idx, total, step)" in STEPS
    assert "ceiling=ceiling, tau=expect, step=step)" in STEPS
    # The heartbeat repeats the phase it is in, so the bar keeps moving within it.
    assert "_update_progress(state, label, lo)" in STEPS


def test_a_control_ends_at_its_end_and_the_next_one_starts_with_its_share():
    # This runs after the control: it wrote the START of the control here, so
    # the server's bar went back at every control's end.
    assert ('set_progress(bg_key, iso_pct(idx / total), f"Scanning: {idx + 1}/{total} controls..."'
            not in RUNNER)
    assert 'control_band(bg_key, idx + 1, total, "iso.start")' in RUNNER
    assert "control_finished(bg_key, idx)" in RUNNER and "control_started(bg_key, idx)" in RUNNER
    assert 'step="iso.context"' in RUNNER


def test_the_vapt_and_pqc_steps_share_the_bar_by_their_time():
    for snippet in ('_vapt_step("vapt.parse"', '_vapt_step("vapt.map"', '_vapt_step("vapt.retest"',
                    '_vapt_step("vapt.ai_prep"', '_vapt_step("vapt.ai_batch"', '_vapt_step("vapt.summary"',
                    '"vapt.save", 1, f"Saving'):
        assert snippet in RUNNER, snippet
    assert "ceiling=88, tau=600" not in RUNNER                 # the fixed guess that crept, then jumped
    # The batch count is told before the first batch, so that batch has its share.
    assert "if batches:\n            _done(0)" in FIXES.replace("\r\n", "\n")


def test_a_scan_reports_progress_that_never_goes_back(env, monkeypatch):
    seen = []
    real = running.set_progress

    def spy(bg_key, percent, text, **kw):
        real(bg_key, percent, text, **kw)
        seen.append((running.progress_view(running._bg_store["progress"][bg_key])["percent"], kw.get("step")))

    monkeypatch.setattr(running, "set_progress", spy)
    rid = _session(env["S"], "prog-scan")
    _scan("prog-scan", [_evidence(env, rid, "v1.nessus", V1_NESSUS), _evidence(env, rid, "v1_tracker.csv", V1_TRACKER)])
    values = [v for v, _s in seen]
    assert values[-1] == 100 and all(b >= a for a, b in zip(values, values[1:])), seen
    assert [s for _v, s in seen if s][:2] == ["vapt.parse", "vapt.parse"]      # one step per file
    assert "vapt.save" in [s for _v, s in seen]


def test_the_page_climbs_to_a_new_value_shows_the_steps_time_and_never_goes_back():
    poll = JS[JS.index("async function pollAuditProgress("):]
    poll = poll[:poll.index("\n}\n")]
    assert "if (_floor && target < _floor.target) target = _floor.target;" in poll               # never back
    assert "pct = _floor.pct + Math.max(1, Math.min(6, Math.ceil((target - _floor.pct) / 3)));" in poll   # climbs
    assert "const _secs = typeof p.elapsed === \"number\" ? p.elapsed : null;" in poll           # the step's time
    assert "btn.innerText = `⏳ ${pct}% • ${_shortTxt}${_timer}`;" in poll
    assert JS.count("window._progressFloor = null;") == 2                    # each new run starts afresh
