# -*- coding: utf-8 -*-
"""GET /api/system/running-audits: how many audits are running, for update.sh.

The update script asks it from inside the app container before it restarts the
application, and refuses while the count is above zero -- a restart loses a
running audit. Anyone else is told 404.
"""
from fastapi.testclient import TestClient

from src.backend.main import app

URL = "/api/system/running-audits"
KEYS = {"pytest_run_a", "bg_pytest_run_a", "bg_pytest_run_b"}


def _store():
    # Looked up at call time, as the endpoint does: other tests reload
    # src.backend.jobs.running, which replaces the set a module-level import
    # would have kept.
    from src.backend.jobs import running
    return running._bg_lock, running._bg_running


def _get(host):
    return TestClient(app, client=(host, 50000)).get(URL)


def test_it_counts_each_running_audit_once():
    lock, runs = _store()
    with lock:
        saved = set(runs)
        runs.clear()
        runs.update(KEYS)          # one audit held under both names, and one more
    try:
        r = _get("127.0.0.1")
        assert r.status_code == 200
        assert r.json() == {"running": 2}
        with lock:
            runs.difference_update({"pytest_run_a", "bg_pytest_run_a"})
        assert _get("127.0.0.1").json() == {"running": 1}
    finally:
        with lock:
            runs.clear()
            runs.update(saved)


def test_nothing_running_is_zero():
    lock, runs = _store()
    with lock:
        saved = set(runs)
        runs.clear()
    try:
        assert _get("127.0.0.1").json() == {"running": 0}
    finally:
        with lock:
            runs.update(saved)


def test_another_machine_is_told_nothing():
    assert _get("172.18.0.1").status_code == 404
