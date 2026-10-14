# -*- coding: utf-8 -*-
"""A VAPT session keeps the scope the auditor set; its findings do not narrow it.

After loading a session's findings, syncControlsScopeFromFindings (app.js) ticks
only the controls the findings belong to. For ISO that is what was evaluated. A
VAPT finding exists only where a vulnerability was found: a reopened scan with
two findings in one category showed 1 of 15 categories ticked (found while
checking the user-manual fixes), and the next scan of that session -- which
filters its findings by the ticked categories -- would have dropped every
finding in the other 14. VAPT sessions now skip the sync; every other framework
is unchanged. Node is not required: app.js is checked.
"""
import os

import pytest

APP_JS = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                      "src", "frontend", "app.js")


def _js_func(name):
    js = open(APP_JS, encoding="utf-8").read()
    start = js.index(f"function {name}(")
    return js[start:js.index("\n}\n", start)]


@pytest.fixture(scope="module")
def sync():
    return _js_func("syncControlsScopeFromFindings").replace("\r\n", "\n")


def test_a_vapt_session_keeps_its_scope(sync):
    assert "if (isVaptOnlySession()) return;" in sync
    # before anything is ticked or unticked
    assert sync.index("if (isVaptOnlySession()) return;") < sync.index("cb.checked = isMatch;")


def test_the_run_lock_and_checklist_returns_still_come_first(sync):
    gate = sync.index("if (isVaptOnlySession()) return;")
    assert sync.index("if (window._scopeRunLocked) return;") < gate
    assert sync.index("if (window._sessionIsCustomizeRun) return;") < gate


def test_other_frameworks_still_sync_from_findings(sync):
    """ISO, NIST, SOC 2, DPDP, BCMS and PQC: the sync below the gate is unchanged."""
    body = sync[sync.index("if (isVaptOnlySession()) return;"):]
    for line in ("const evaluatedSls = new Set();", "cb.checked = isMatch;"):
        assert line in body


def test_only_a_vapt_session_counts():
    fn = _js_func("isVaptOnlySession")
    assert 'fw.includes("VAPT") && !fw.includes("PQC")' in fn
    assert "findingsSessionFramework" in fn
