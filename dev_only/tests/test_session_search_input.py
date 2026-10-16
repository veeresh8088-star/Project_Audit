# -*- coding: utf-8 -*-
"""The Recent Sessions search follows every change to the box.

It filtered on keyup, so text pasted with the mouse, or the box cleared with its
own x, left the list as it was until a key was pressed. It now filters on input.
"""
import io
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HTML = io.open(os.path.join(ROOT, "src", "frontend", "index.html"), encoding="utf-8").read()


def test_the_search_filters_on_input():
    tag = re.search(r'<input type="text" id="recent-sessions-search-input"[^>]*>', HTML, re.S).group(0)
    assert 'oninput="filterRecentSessionsList()"' in tag and "onkeyup" not in tag
