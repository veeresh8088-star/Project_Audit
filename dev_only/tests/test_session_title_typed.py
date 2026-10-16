# -*- coding: utf-8 -*-
"""A session title the auditor typed survives typing the client name.

    pytest dev_only/tests/test_session_title_typed.py -v

The new-session form fills the title from the framework and the client name on
every keystroke in the client box, so a title typed first was replaced by
"ISO 27001 — <client> — <date>". The typed title now stays; an empty title box
goes back to the automatic one, and every new form starts automatic. Checked in
a browser, typing title first and client second.
"""
import io
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
JS = io.open(os.path.join(ROOT, "src", "frontend", "app.js"), encoding="utf-8").read()
HTML = io.open(os.path.join(ROOT, "src", "frontend", "index.html"), encoding="utf-8").read()


def _fn(name):
    m = re.search(r"\nfunction " + re.escape(name) + r"\(.*?\n\}", JS, re.S)
    assert m, name
    return m.group(0)


def test_typing_in_the_title_marks_it_as_the_auditors():
    tag = re.search(r'<input type="text" id="new-session-title-input"[^>]*>', HTML, re.S).group(0)
    assert 'oninput="_noteSessionTitleEdited(this)"' in tag
    body = _fn("_noteSessionTitleEdited")
    assert 'el.dataset.userEdited = el.value.trim() ? "1" : "";' in body      # emptied: automatic again


def test_the_automatic_title_leaves_a_typed_one_alone():
    body = _fn("_autoFillSessionTitle")
    assert body.index('if (titleEl.dataset.userEdited === "1") return;') < body.index("titleEl.value =")


def test_each_new_form_starts_automatic():
    body = _fn("openNewSessionModal")
    assert body.index('input.dataset.userEdited = "";') < body.index("_autoFillSessionTitle();")


def test_the_client_box_and_the_framework_still_fill_the_title():
    assert re.search(r'<select id="new-session-framework" onchange="_autoFillSessionTitle\(\)"', HTML)
    assert re.search(r'id="new-session-company"[^>]*oninput="_autoFillSessionTitle\(\)"', HTML, re.S)
