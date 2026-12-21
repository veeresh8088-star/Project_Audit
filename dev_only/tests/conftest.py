"""Keep pytest away from the files in here that are not pytest tests.

dev_only/tests/ holds two kinds of file. Fifteen are runnable scripts that call
sys.exit() at import -- run_evals.py and the verify_* suites are meant to be
executed directly and print their own summary. pytest imports them during
collection, the sys.exit fires, and the whole run dies with

    INTERNALERROR> SystemExit: 1

before a single genuine test executes. That is why the pipeline has only ever
run ruff: nobody could make `pytest dev_only/tests/` work, so 29 test files sat unused
while CI linted.

collect_ignore has to live here rather than in pytest.ini -- it is a conftest
hook, and pytest accepts it in an ini file without honouring it, which looks
like it worked right up until collection dies anyway.

The list is generated, not hand-written: an earlier hand-written one missed
test_audit_reasoning_10_cases.py and collection still died. Regenerate by
looking for a module-level sys.exit rather than adding names as they surface.
"""
import os

# Model-call retries pause between attempts in production (20-30 s) and the
# fair-share calculation asks the live model server for its slot count. Tests
# fake the model, so neither should cost wall-clock time or a network probe.
os.environ.setdefault("REMEDIATION_RETRY_DELAY_SEC", "0")
os.environ.setdefault("LLM_RETRY_DELAY_SEC", "0")
os.environ.setdefault("LLM_SLOTS", "4")
# The progress bar learns how long each step of a run takes (jobs/running.py)
# and keeps it in data/. Tests run steps in milliseconds: kept apart, so they
# never teach the app here that a model step takes no time.
import tempfile as _tempfile
os.environ.setdefault("AUDITBOX_PROGRESS_TIMES_FILE",
                      os.path.join(_tempfile.mkdtemp(prefix="auditbox_progress_"), "progress_step_times.json"))

# Scripts, not tests: each calls sys.exit() at module level.
collect_ignore = [
    "run_evals.py",
    "run_real_pipeline_full.py",
    "test_10_users_audit_evidence.py",
    "test_515_id_badge.py",
    "test_audit_reasoning_10_cases.py",
    "test_direct_515_eval.py",
    "test_e2e_live_audit.py",
    "test_pqc_parser.py",
    "test_rag_pipeline_id_badge.py",
    "test_vapt_llm_eval.py",
    "test_vapt_parsers.py",
    "verify_real_findings.py",
    "verify_v38.py",
]

# Real pytest files, but they need llama-server, the GGUF models and Postgres,
# and take minutes rather than seconds. Skipped unless AUDITBOX_STACK_TESTS is
# set, so a stock CI runner stays fast while a self-hosted one can include them.
_NEEDS_STACK = (
    "test_excel_row_level_scoping.py",
    # Its Customize counterpart, same harness and same warm-up cost.
    "test_customize_row_scoping.py",
    # Selective's file scope, on the same harness.
    "test_selective_policy_scope.py",
    "test_pqc_real_docs.py",
    "test_vapt_real_docs.py",
)

if not os.environ.get("AUDITBOX_STACK_TESTS"):
    collect_ignore.extend(_NEEDS_STACK)

import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def _vapt_report_template(request, monkeypatch):
    """The VAPT Word / PDF report is built on the owner's report template
    (src/backend/reports/vapt_template.py) when "VAPT report Sample.docx" is
    beside the app -- on the owner's machines and in the image, not in git.
    The programmatic report it falls back to keeps its own tests: they get no
    template. A test of the template report asks for it with
    @pytest.mark.vapt_template."""
    if request.node.get_closest_marker("vapt_template"):
        return
    try:
        from src.backend.reports import vapt_template
    except Exception:
        return
    monkeypatch.setattr(vapt_template, "template_path", lambda: None)


@pytest.fixture(autouse=True)
def _no_libreoffice(request, monkeypatch):
    """No test starts LibreOffice: the reports' PDF is the built-in layout, as
    on a machine without it. Since export._soffice_path also looks where the
    Windows installer puts LibreOffice, a development machine that has it would
    otherwise render every ISO / VAPT PDF in a test through it -- slower, and a
    different PDF from the one the tests were written against. Tests that render
    their PDF from the Word report fake the converter; a test of the lookup
    itself asks for it with @pytest.mark.soffice_lookup."""
    if request.node.get_closest_marker("soffice_lookup"):
        return
    try:
        from src.backend.reports import export
    except Exception:
        return
    monkeypatch.setattr(export, "_soffice_path", lambda: None)


@pytest.fixture(autouse=True)
def _assets_stay_off_the_network(request, monkeypatch):
    """No test reaches a real address through discovery: every asset type with an
    address is read from the network (inventory/collectors/network.py), and a test
    saving a firewall at 10.0.0.1 would otherwise send it TLS, SSH and IKE
    handshakes. A test that reads a server it started itself (127.0.0.1) asks for
    the network with @pytest.mark.asset_network."""
    if request.node.get_closest_marker("asset_network"):
        return
    try:
        from src.backend.inventory.collectors import network
    except Exception:
        return

    def blocked(*_a, **_k):
        raise network.CollectorError("Tests do not reach the network (mark the test asset_network).", "network")

    monkeypatch.setattr(network, "test", blocked)
    monkeypatch.setattr(network, "collect", blocked)
