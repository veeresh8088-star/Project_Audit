# -*- coding: utf-8 -*-
"""Only the admin is shown "Wipe All Database Records".

The server refuses the wipe to anyone but the admin, but every auditor was shown
the button and told "Access Denied" after clicking it. It is now shown to the
admin only. Checked in a browser as auditor and as admin.
"""
import io
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
JS = io.open(os.path.join(ROOT, "src", "frontend", "app.js"), encoding="utf-8").read()
HTML = io.open(os.path.join(ROOT, "src", "frontend", "index.html"), encoding="utf-8").read()


def test_the_button_has_an_id_and_is_shown_to_the_admin_only():
    assert re.search(r'id="btn-wipe-all-records"[^>]*\s+onclick="triggerDeleteAllRecords\(\)"', HTML, re.S)
    body = JS[JS.index("async function initializeDashboard("):]
    body = body[:body.index("\n}\n")]
    assert 'setDisplay("btn-wipe-all-records", isAdmin ? "" : "none");' in body
