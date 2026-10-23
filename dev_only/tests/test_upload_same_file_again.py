# -*- coding: utf-8 -*-
"""Choosing the same file again uploads it again.

    pytest dev_only/tests/test_upload_same_file_again.py -v

The evidence box kept the files it had been given, so choosing the same file
again -- in the next session, or after a failed upload -- was no change to the
browser: nothing uploaded, nothing said so, and Run then asked for evidence the
auditor had just chosen. Found by the browser check (e2e v20): a Nessus file
uploaded in one VAPT session, then chosen in a new one. The feedback-backup
import had the same flaw.
"""
import io
import os

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
JS = io.open(os.path.join(ROOT, "src", "frontend", "app.js"), encoding="utf-8").read()


def _body(name):
    start = JS.index(f"function {name}(")
    return JS[start:JS.index("\n}\n", start)]


def test_the_evidence_boxes_are_emptied_after_each_choice():
    for name in ("handleEvidenceUpload", "handleEvidenceFolderUpload"):
        body = _body(name)
        # The files are copied first: emptying the box empties its live list.
        assert body.index("Array.from(") < body.index('e.target.value = "";') < body.index("uploadFiles(files)"), name


def test_the_other_choosers_are_emptied_too():
    assert 'event.target.value = "";' in _body("importFeedbackBackup")
    assert 'fileInput.value = "";' in _body("handleScopingExcelUpload")
    assert 'if (input) input.value = "";' in _body("importManualVulns")
