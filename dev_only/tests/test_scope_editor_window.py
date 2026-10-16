# -*- coding: utf-8 -*-
"""The scope Edit window shows the sidebar's controls, and Save applies them.

    pytest dev_only/tests/test_scope_editor_window.py -v

The "Edit Scope" window drew a list of its own: 108 made-up "A.x.y Security
Control" entries plus 15 VAPT names that are not the catalogue's, every box
ticked, no custom controls. Save only said "Scope saved" -- the scan never saw
the selection -- and opening the window rewrote the sidebar's "n/N" count with
its own numbers. It now mirrors the sidebar list (same controls, same ticks),
Save writes those ticks back to the sidebar list the scan reads, Cancel changes
nothing, and while a scan runs the window does not open. In Control mode with a
checklist it says the checklist decides. The scan's own reading of the scope
(per mode) is unchanged. Checked in a browser.
"""
import io
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
JS = io.open(os.path.join(ROOT, "src", "frontend", "app.js"), encoding="utf-8").read()
HTML = io.open(os.path.join(ROOT, "src", "frontend", "index.html"), encoding="utf-8").read()


def _fn(name):
    m = re.search(r"\n(?:async )?function " + re.escape(name) + r"\(.*?\n\}", JS, re.S)
    assert m, name
    return m.group(0)


def _modal_html():
    return HTML[HTML.index('id="scope-selector-modal"'):HTML.index("saveScopeFromModal()")]


def test_no_made_up_controls_remain():
    for gone in ("all108Controls", "Security Control`", "vaptChecks", "filterModalDomain"):
        assert gone not in JS, gone
    assert "108" not in _modal_html() and "filterModalDomain" not in HTML


def test_the_window_lists_the_sidebar_controls_ticked_as_there():
    body = _fn("populateModalControlsGrid")
    assert "_sidebarScopeBoxes()" in body
    assert "if (cb.checked) modalSelectedControls.add(cb.value);" in body
    assert "box.checked = cb.checked;" in body
    assert "text.textContent = name;" in body                     # names are text, never markup
    assert "#controls-checkbox-container input[type='checkbox']" in _fn("_sidebarScopeBoxes")


def test_save_writes_the_ticks_the_scan_reads():
    body = _fn("saveScopeFromModal")
    assert "cb.checked = modalSelectedControls.has(cb.value);" in body
    assert "updateSelectedScopeCount()" in body
    assert "alert(" not in body


def test_the_window_never_moves_the_sidebar_count_itself():
    body = _fn("updateModalSelectedCounter")
    assert "sidebar-scope-count-badge" not in body and "total-scope-badge" not in body


def test_a_running_scan_keeps_its_scope():
    assert "if (window._scopeRunLocked) {" in _fn("openScopeSelectorModal")
    assert "if (window._scopeRunLocked) {" in _fn("saveScopeFromModal")
    lock = _fn("_setRunLockedInputs")
    assert '"btn-edit-scope",' in lock


def test_control_mode_with_a_checklist_says_the_checklist_decides():
    """The server builds a Control-mode run from the checklist rows and does not
    read the ticks (_build_controls_for_audit); the window says exactly that."""
    body = _fn("_checklistScopeSize")
    assert 'mode.startsWith("EXCEL")' in body and "excel_items" in body and "items.length" in body
    populate = _fn("populateModalControlsGrid")
    assert "modal-scope-note" in populate and 'id="modal-scope-note"' in HTML
    assert "do not change what is audited" in populate


def test_the_cards_read_normally_and_fit():
    populate = _fn("populateModalControlsGrid")
    assert "text-transform: none; letter-spacing: normal;" in populate     # not the form-label capitals
    assert "min-width: 0;" in populate and "var(--bg-card)" in populate


def test_the_clause_filter_uses_the_sidebar_groups():
    assert "accordionCard.dataset.clause = clauseTitle;" in JS
    assert 'id="modal-clause-filter"' in _modal_html() and 'id="modal-show-filter"' in _modal_html()


def test_how_the_scan_reads_the_scope_is_unchanged():
    """Rule 3: the modes' own scoping is not touched by the window."""
    body = _fn("triggerAuditAnalysis")
    assert "let selectedSls = Array.from(checkboxes).filter(cb => cb.checked).map(cb => parseInt(cb.value));" in body
    assert "if (_isCustomizeRun) selectedSls = [];" in body
    assert "selectedSls = excelSLs;" in body
