# -*- coding: utf-8 -*-
"""After a retest, the Report Exporter's "Report version" means the new latest.

The dropdown kept its value across re-renders as the version's number. Left on
its default -- the latest, v2 -- it still read 2 after a v3 retest, and the
export gave v2's report: 27 open / 12 closed where v3 had 37 open / 2 closed
(found running v1 -> v2 -> v3 through the page). An earlier version the
auditor picked stays picked; the latest moves on with the versions.
"""
import io
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
APP_JS = os.path.join(ROOT, "src", "frontend", "app.js")
INDEX = os.path.join(ROOT, "src", "frontend", "index.html")


def _fn(name):
    src = io.open(APP_JS, encoding="utf-8").read()
    m = re.search(r"\n(?:async )?function " + re.escape(name) + r"\(.*?\n\}", src, re.S)
    assert m, name
    return m.group(0)


def test_the_latest_is_not_kept_as_a_number():
    f = _fn("renderVaptExportVersion")
    assert "const keptLatest = Number(keep) === Number(sel.dataset.latest || 0);" in f
    assert "if (keep && !keptLatest && sel.querySelector(`option[value=\"${keep}\"]`)) sel.value = keep;" in f
    assert "sel.dataset.latest = String(latest);" in f
    # the latest is the first option, so it is what an untouched dropdown shows
    assert "vaptRounds.slice().reverse()" in f


def test_the_export_asks_for_an_earlier_version_only():
    assert "return (n && n < vaptLatestRound()) ? `&version=${encodeURIComponent(n)}` : \"\";" in _fn("vaptExportParams")


def test_the_page_loads_the_new_script():
    # This change's cache key, or any later one: pinning the exact key failed
    # the next unrelated change that bumped it.
    html = io.open(INDEX, encoding="utf-8").read()
    m = re.search(r"app\.js\?v=(\d{8})_v(\d+)", html)
    assert m and (int(m.group(1)), int(m.group(2))) >= (20261012, 410092), m and m.group(0)
