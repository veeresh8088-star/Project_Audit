# -*- coding: utf-8 -*-
"""The Audit Records page: counters, search, selection and the Reject window.

Checked in the shipped app.js / index.html (Node is not required). Driven in a
browser by _manual_work/v6_bulk.py when it was written.
"""
import os
import re

from src.backend.shared.finding_status import REJECT_REASONS

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
JS = open(os.path.join(ROOT, "src", "frontend", "app.js"), encoding="utf-8").read().replace("\r\n", "\n")
HTML = open(os.path.join(ROOT, "src", "frontend", "index.html"), encoding="utf-8").read().replace("\r\n", "\n")


def _fn(name):
    start = JS.index(f"function {name}(")
    return JS[start:JS.index("\n}\n", start)]


def test_the_counters_count_the_whole_session_not_the_filtered_cards():
    """Clicking "High" used to set Critical, Medium and Low to 0."""
    render = _fn("renderFindingsList")
    assert "const _allCards = expandFindingCards(findingsList || []).expandedCards;" in render
    assert "calculateSeverityStats(_allCards)" in render
    assert "calculateSeverityStats(expandedCards)" not in render


def test_a_keyword_search_narrows_the_cards():
    render = _fn("renderFindingsList")
    assert 'getElementById("findings-search")' in render
    assert "findingSearchText(f).includes(_query)" in render
    assert 'id="findings-search"' in HTML and 'oninput="renderFindingsList()"' in HTML


def test_the_searched_keyword_is_marked_on_the_cards_and_the_rejected_list():
    render = _fn("renderFindingsList")
    assert "if (_query) highlightSearchHits(card, _query);" in render
    assert "if (_query) highlightSearchHits(undoDrawer, _query);" in render
    mark = _fn("highlightSearchHits")
    assert 'm.className = "search-hit"' in mark and "button, textarea, input, select" in mark


def test_every_card_can_be_ticked_and_acted_on_in_bulk():
    assert "if (!_readOnly && !_rejected) card.prepend(findingSelectStrip(f));" in _fn("renderFindingsList")
    for name in ("toggleFindingSelection", "selectAllShown", "clearFindingSelection",
                 "bulkAcceptSelected", "bulkRejectSelected", "rejectFindings"):
        assert f"function {name}(" in JS, name
    bar = HTML[HTML.index('id="bulk-action-bar"'):]
    bar = bar[:bar.index("</div>\n")]
    for action in ("bulkAcceptSelected()", "bulkRejectSelected()", "clearFindingSelection()"):
        assert action in bar, action


def test_select_all_shown_ticks_the_open_cards_not_the_rejected_list():
    render = _fn("renderFindingsList")
    # In an older VAPT version it ticks the rejected findings instead, to restore them.
    assert "window._shownFindingIds = new Set(expandedCards.filter(c => _readOnly" in render
    assert ": !isRejectedFinding(c.originalFinding)).map(c => c.originalFinding.id));" in render
    assert "window._shownFindingIds = new Set((list || []).map(f => f.id));" not in render


def test_a_card_offers_only_select_and_the_search_selects_all_it_matches():
    """'Select all like this' left the card (the owner asked for "only
    Select"); many at once is a search, then 'Select all N matching'."""
    strip = _fn("findingSelectStrip")
    assert "Select all like this" not in JS and "selectFindingsLike" not in JS
    assert '"finding-select"' in strip or "class=\"finding-select\"" in strip
    label = _fn("updateSelectAllLabel")
    assert "`Select all ${n} matching`" in label and "`Select all shown (${n})`" in label
    render = _fn("renderFindingsList")
    assert render.count("updateSelectAllLabel(_query);") == 2
    assert 'id="select-all-shown-label"' in HTML


def test_modify_adds_named_fields_that_the_card_shows():
    assert 'id="btn-add-custom-field"' in HTML and 'onclick="addCustomFieldRow()"' in HTML
    assert "fillCustomFieldRows(finding.custom_fields);" in _fn("openEditFindingModal")
    submit = JS[JS.index("async function handleEditFindingSubmit("):]
    submit = submit[:submit.index("\n}\n")]
    assert "body.custom_fields = _customFields;" in submit and "if (_customFields === null) return;" in submit
    assert "customFieldsHtml(f)" in _fn("renderFindingsList")
    assert "f.custom_fields" in _fn("findingSearchText")


def test_reject_asks_why_with_the_three_reasons_and_a_required_comment():
    modal = HTML[HTML.index('id="reject-reason-modal"'):]
    values = re.findall(r'name="reject-reason" value="([^"]+)"', modal)
    assert tuple(values) == REJECT_REASONS
    confirm = _fn("confirmRejectReasonModal")
    assert "Choose why" in confirm and "comment.length < 3" in confirm
    single = JS[JS.index("async function rejectSingleDocCard("):]
    single = single[:single.index("\n}\n")]
    assert "openRejectReasonModal(1)" in single and "rejectFindings([findingId], why)" in single
    assert "prompt(" not in single and "reject-doc" not in single


def test_the_reject_window_opens_over_the_page_not_below_it():
    """.modal-overlay has no stylesheet rule; without its own position the
    window rendered after everything else on the page, out of sight, and
    "Reject all" looked as if it did nothing."""
    tag = HTML[HTML.index('id="reject-reason-modal"'):]
    tag = tag[:tag.index(">")]
    assert "position: fixed" in tag and "inset: 0" in tag and "z-index" in tag


def test_the_rejected_list_says_why_who_and_when():
    assert "${rejectWhyHtml(item.finding)}${decidedByHtml(item.finding)}" in _fn("renderFindingsList")
    by = _fn("decidedByHtml")
    assert "f.verified_by" in by and "f.verified_date" in by
    why = _fn("rejectWhyHtml")
    assert "reject_reason" in why and "review_note" in why


def test_earlier_auditor_decisions_are_shown_on_the_card():
    """A false negative / out of scope is told to the auditor, not to the model."""
    assert "loopNotesHtml(f)" in _fn("renderFindingsList")
    notes = _fn("loopNotesHtml")
    assert "f.loop_notes" in notes and "check them against the evidence before accepting" in notes


def test_an_older_vapt_version_is_read_only():
    """No ticks, bulk actions, added vulnerabilities or screenshot changes
    while an older version is on screen (the retest's version picker)."""
    render = _fn("renderFindingsList")
    assert 'const _readOnly = typeof vaptViewingOlder === "function" && vaptViewingOlder();' in render
    assert "(isVaptOnlySession() && !_readOnly)" in render
    poc = _fn("vaptPocBlockHtml")
    assert "readOnly ? \"\" : `<button type=\"button\" class=\"btn-add-snapshot\"" in poc
    assert "(s.id !== \"source\" && !readOnly)" in poc
    assert '${_readOnly ? "" : `<button onclick="restoreFindingCard(' in render


def test_a_filter_per_reject_reason():
    import re as _re
    values = _re.findall(r'<option value="(Rejected[^"]*)"', HTML[HTML.index('id="status-filter"'):])
    assert values == ["Rejected", "Rejected:False positive", "Rejected:False negative", "Rejected:Out of scope"]
    render = _fn("renderFindingsList")
    assert 'String(f.reject_reason || "").trim().toLowerCase() === _why' in render


def test_rejected_findings_are_shown_in_full_in_an_older_version_and_the_rejected_filters():
    render = _fn("renderFindingsList")
    assert 'const _rejectedAsCards = _readOnly || valLower.startsWith("rejected");' in render
    assert "expandFindingCards(list, { rejectedAsCards: _rejectedAsCards })" in render
    assert 'card.insertAdjacentHTML("afterbegin", rejectedBannerHtml(f, _readOnly));' in render
    banner = _fn("rejectedBannerHtml")
    assert "restoreFindingCard" in banner and "if (readOnly) {" in banner and "restoreToLatestVersion" in banner


def test_the_vapt_open_filter_says_it_lists_findings_not_yet_reviewed():
    assert 'relabel("Open", "Not Yet Reviewed (no Accept / Reject yet)");' in _fn("syncStatusFilterForSession")
