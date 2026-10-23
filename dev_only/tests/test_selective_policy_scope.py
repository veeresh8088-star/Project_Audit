# -*- coding: utf-8 -*-
"""Selective scope gives a control the policy that covers it inside a broader
policy document; the other scope modes are unchanged.

A Selective (MANUAL) ISO audit of 8.17 Clock Synchronization saw only
NTP_Configuration_Record.txt -- the one file whose name matched an 8.17
keyword -- and was judged NON_COMPLIANT because "no formal policy was found to
mandate this requirement". The policy was clause 3.4 of
Logging_and_Monitoring_Policy.docx, uploaded in the same session.

Same harness as test_customize_row_scoping.py: the graph is mocked, so what is
under test is the file list the worker hands it. Stack-gated for the same
reason (dev_only/tests/conftest.py): it walks the real retrieval warm-up.
"""
import unittest.mock as mock

import pytest

from src.backend.jobs.runner import generate_ollama_findings

FILES = ["Backup_and_Restore_Policy.docx", "Restore_Test_Report_Mar2025.docx",
         "NTP_Configuration_Record.txt", "Logging_and_Monitoring_Policy.docx"]
REGISTRY = {
    "Backup_and_Restore_Policy.docx": "3.1 Backups SHALL run nightly with 30-day retention.",
    "Restore_Test_Report_Mar2025.docx": "Restore test completed on 18 March 2025.",
    "NTP_Configuration_Record.txt": "System clock synchronized: yes. NTP service: active.",
    "Logging_and_Monitoring_Policy.docx": "3.4 Clock synchronisation SHALL be maintained across all logging sources.",
}
CLOCK_SYNC = 76      # 8.17 Clock Synchronization
BACKUP = 72          # 8.13 Information Backup


def _files_given(scoping_mode, sls):
    """{control: the file list the graph was given} for a run with the graph mocked."""
    captured = {}
    with mock.patch("src.backend.jobs.runner._resolve_llm_model", return_value="gemma:2b"), \
         mock.patch("src.backend.jobs.runner.save_document_chunks"), \
         mock.patch("src.backend.jobs.ram_check.check_memory_pressure", return_value={"status": "OK"}), \
         mock.patch("src.backend.jobs.runner.audit_graph") as mock_graph:

        def capture_invoke(state_input, config=None):
            captured[state_input["control_id"]] = list(state_input["file_names_list"])
            return {"final_finding": {"control_id": state_input["control_id"],
                                      "control_label": state_input["control_label"],
                                      "status": "NON_COMPLIANT", "justification": "mocked",
                                      "recommendation": "mocked"},
                    "retrieved_context": ""}

        mock_graph.invoke.side_effect = capture_invoke
        generate_ollama_findings(context="ctx", file_names_list=list(FILES), selected_sls=sls,
                                 model_choice="gemma:2b", file_registry=REGISTRY, scoping_mode=scoping_mode)
    return captured


@pytest.mark.needs_stack
def test_selective_gives_8_17_the_policy_that_names_clock_synchronisation():
    got = _files_given("MANUAL", [CLOCK_SYNC])
    files = next(v for k, v in got.items() if k.startswith("8.17"))
    assert files == ["NTP_Configuration_Record.txt", "Logging_and_Monitoring_Policy.docx"]
    # Not the Backup policy: given every policy, 8.17 was failed on its review date.


@pytest.mark.needs_stack
def test_selective_leaves_a_control_that_matched_a_policy_by_name_as_it_was():
    got = _files_given("MANUAL", [BACKUP])
    files = next(v for k, v in got.items() if k.startswith("8.13"))
    assert sorted(files) == ["Backup_and_Restore_Policy.docx", "Restore_Test_Report_Mar2025.docx"]


@pytest.mark.needs_stack
@pytest.mark.parametrize("mode", [None, "EXCEL"])
def test_the_other_modes_keep_the_name_match_alone(mode):
    """Pinned: only Selective changed (CLAUDE.md, one scope mode at a time)."""
    got = _files_given(mode, [CLOCK_SYNC])
    files = next(v for k, v in got.items() if k.startswith("8.17"))
    assert files == ["NTP_Configuration_Record.txt"]
