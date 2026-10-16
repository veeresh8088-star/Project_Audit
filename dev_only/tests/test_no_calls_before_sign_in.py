# -*- coding: utf-8 -*-
"""The sign-in page asks the server for nothing; signing out stops the polling.

    pytest dev_only/tests/test_no_calls_before_sign_in.py -v

On page load, behind the sign-in screen, the page fetched the control catalogue
and the session list -- two 401s in the console of every visitor. After sign-out
the recent-sessions refresh (every 10 s) and the admin's live metrics (every
3 s) kept calling, every answer a 401. Checked in a browser: the sign-in page
now makes no API call, and nothing is called after sign-out.
"""
import io
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
JS = io.open(os.path.join(ROOT, "src", "frontend", "app.js"), encoding="utf-8").read()


def _fn(name):
    m = re.search(r"\n(?:async )?function " + re.escape(name) + r"\(.*?\n\}", JS, re.S)
    assert m, name
    return m.group(0)


def test_the_catalogue_is_fetched_only_when_signed_in():
    body = _fn("loadFrameworkControls")
    assert "const signedIn = !!(currentUser && currentUser.token);" in body
    assert "signedIn ? await authFetch(`${API_BASE}/controls/framework`) : null" in body
    assert "let controlsToRender = DEFAULT_FRAMEWORK_CONTROLS;" in body       # the stand-in list


def test_the_old_session_list_waits_for_sign_in():
    body = _fn("loadRecentSessionsList")
    guard = body.index("if (!(currentUser && currentUser.token)) return;")
    assert guard < body.index("authFetch(")


def test_sign_out_stops_the_polling():
    body = _fn("logout")
    assert "clearInterval(window._recentSessionsInterval); window._recentSessionsInterval = null;" in body
    assert "stopLiveMetricsPolling()" in body


def test_signing_in_still_loads_and_polls():
    body = _fn("initializeDashboard")
    assert "loadFrameworkControls();" in body and "loadRecentSessions();" in body
    assert "if (!window._recentSessionsInterval) {" in body          # restarts after a sign-out
