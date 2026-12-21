"""Import many assets from Excel / CSV (Real-time Inventory, 2026-12-16).

The owner's design: download a template, fill many assets, upload, see every row
as Ready / Error / Already exists, fix a row or type a missing password, test the
connections, save the ticked rows. Passwords and tokens encrypted at once and
never sent back; the file not stored; formulas not read; 200 rows / 2 MB.
"""
import io
import time
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.testclient import TestClient
from openpyxl import load_workbook
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import src.backend.api.audit as audit_ep
import src.backend.api.inventory as inv_api
import src.database.db as dbmod
from src.backend.inventory import importer, secrets
from src.backend.inventory.collectors import CollectorError
from src.backend.jobs.running import _bg_lock, _bg_running

SID = "inv-import-1"
PQC = "PQC — Post-Quantum Cryptography Readiness"
PW = "Pg$ecret-123"
TOKEN = "ghp_abcdefSECRET"
ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("INVENTORY_SECRET_KEY", Fernet.generate_key().decode())
    monkeypatch.setattr(secrets, "_fernet", None)
    eng = create_engine("sqlite:///" + str(tmp_path / "inv.db"), connect_args={"check_same_thread": False})
    dbmod.Base.metadata.create_all(eng)
    S = sessionmaker(bind=eng)
    for mod in (dbmod, inv_api, audit_ep):
        monkeypatch.setattr(mod, "SessionLocal", S)
    user = {"username": "lead.auditor", "role": "auditor"}
    monkeypatch.setattr(inv_api, "_require_auth", lambda _r: dict(user))
    monkeypatch.setattr(audit_ep, "_require_auth", lambda _r: dict(user))
    app = FastAPI()
    app.include_router(inv_api.router, prefix="/api")
    s = S()
    s.add(dbmod.AuditReport(session_id=SID, session_title=SID, framework=PQC, created_by="lead.auditor",
                            status="Draft"))
    s.commit()
    s.close()
    inv_api._imports.clear()
    yield {"S": S, "client": TestClient(app), "user": user}
    inv_api._imports.clear()
    with _bg_lock:
        _bg_running.discard(SID)


CODE_KEYS = ["name", "source", "url", "branch", "secret"]
DB_KEYS = ["name", "source", "host", "port", "database", "username", "secret"]


def _xlsx(code_rows=(), db_rows=(), more=()) -> bytes:
    """A filled template: the real one, each value written under its column's header.

    code_rows / db_rows are lists in CODE_KEYS / DB_KEYS order; more is
    (sheet name, [dict of key -> value]) for any other sheet."""
    wb = load_workbook(io.BytesIO(importer.template()))
    plan = [(importer.CODE_SHEET, [dict(zip(CODE_KEYS, r)) for r in code_rows]),
            (importer.DB_SHEET, [dict(zip(DB_KEYS, r)) for r in db_rows])] + list(more)
    for name, rows in plan:
        ws = wb[name]
        col = {c.value: c.column for c in ws[1]}
        for i, r in enumerate(rows, start=3):              # row 2 is the example, kept
            for k, v in r.items():
                ws.cell(row=i, column=col[importer._HEAD[k]], value=v)
    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()


GOOD_CODE = ["payments-api", "GitHub", "https://github.com/bank/payments-api", "main", ""]
GOOD_PG = ["core-db", "PostgreSQL", "10.0.0.5", 5432, "corebank", "svc_pqc", PW]


def _preview(env, data: bytes, name="assets.xlsx", scope="session"):
    form = {"scope": scope}
    if scope == "session":
        form["session_id"] = SID
    return env["client"].post("/api/inventory/import/preview", files={"file": (name, data)}, data=form)


def _by_name(view):
    return {r["name"]: r for r in view["rows"]}


# ── The template ─────────────────────────────────────────────────────────────

def test_template_has_a_sheet_per_category_with_dropdowns(env):
    r = env["client"].get("/api/inventory/import/template")
    assert r.status_code == 200 and "asset_import_template.xlsx" in r.headers["content-disposition"]
    wb = load_workbook(io.BytesIO(r.content))
    # 2026-12-21: the owner's 14 categories, in the owner's order.
    assert wb.sheetnames == ["Source Code", "Application - API", "Database", "Web - TLS Server",
                             "Network & Security Device", "Key & Certificate Store", "HSM - KMS - PKI Infrastructure",
                             "Server - Operating System", "Endpoint - Client Device", "Container - Orchestration",
                             "Storage - Backup", "Cloud Account", "IoT - OT - Embedded Devices",
                             "Other", "Asset types", "Instructions", "Lists"]
    assert wb["Lists"].sheet_state == "hidden"
    assert [c.value for c in wb["Source Code"][1]] == ["Asset name", "Asset type", "What it is (Other types)",
                                                      "URL / address", "Branch", "Path / folder",
                                                      "PQC migration status (Not started / In progress / Migrated)", "User ID",
                                                      "Password / token / key"]
    net = [c.value for c in wb["Network & Security Device"][1]]
    for col in ("Host", "Port", "Access", "Vendor / product", "Model", "Version", "Path / folder", "User ID"):
        assert col in net, col
    # The type is a drop-down of the category's types, read from the hidden sheet.
    lists = [dv.formula1 for dv in wb["Database"].data_validations.dataValidation]
    assert "'Lists'!$C$1:$C$11" in lists
    db_types = [c.value for c in wb["Lists"]["C"] if c.value]
    assert db_types[:2] == ["PostgreSQL", "Microsoft SQL Server"] and "Oracle Database" in db_types
    fw_types = [c.value for c in wb["Lists"]["E"] if c.value]
    assert "Firewall" in fw_types and "Other network device" in fw_types
    # Every type is listed with what it needs and whether it is discovered.
    ref = {row[1]: row for row in wb["Asset types"].iter_rows(min_row=2, values_only=True)}
    from src.backend.inventory import asset_types
    assert len(ref) == len(asset_types.TYPES)
    assert ref["GitHub"][2].startswith("Yes, by its API") and ref["Firewall"][2] == "Yes, from the network, no login needed; a login reads more"
    assert ref["PostgreSQL"][2].endswith("a login reads more") and ref["Amazon Web Services (AWS)"][2].startswith("Yes, by its API")
    assert ref["Other cloud"][2].startswith("No")
    assert "Management IP / hostname *" in ref["Firewall"][3] and "read-only administrator" in ref["Firewall"][4]


def test_the_unfilled_template_has_no_assets(env):
    """The example rows are skipped: uploading the template as downloaded adds nothing."""
    r = _preview(env, importer.template())
    assert r.status_code == 400 and "No assets" in r.json()["detail"]


# ── Preview: every row's state ───────────────────────────────────────────────

def test_preview_says_what_each_row_is_and_never_returns_a_secret(env):
    data = _xlsx(
        code_rows=[GOOD_CODE,
                   ["old-repo", "Bitbucket", "https://bitbucket.org/x/y", "", ""],
                   ["private-repo", "GitHub", "https://github.com/bank/private", "", TOKEN],
                   ["dup-of-payments", "GitHub", "https://github.com/bank/payments-api/", "main", ""]],
        db_rows=[GOOD_PG,
                 ["no-pw-db", "SQL Server", "sql.local", None, "master", "svc", ""],
                 ["bad-port", "PostgreSQL", "h", "abc", "d", "u", "x"],
                 ["formula-db", "PostgreSQL", "=A1", 5432, "d", "u", "x"],
                 ["odd", "Oracle", "h", 1521, "d", "u", "x"]])
    r = _preview(env, data)
    assert r.status_code == 200, r.text
    assert PW not in r.text and TOKEN not in r.text
    rows = _by_name(r.json())
    assert rows["payments-api"]["state"] == "ready" and rows["payments-api"]["has_secret"] is False
    assert rows["private-repo"]["state"] == "ready" and rows["private-repo"]["has_secret"] is True
    assert rows["core-db"]["state"] == "ready" and rows["core-db"]["where"] == "Database row 3"
    assert rows["old-repo"]["state"] == "ready" and rows["old-repo"]["reader"] is True
    assert rows["dup-of-payments"]["state"] == "error" and "Source Code row 3" in rows["dup-of-payments"]["message"]
    assert rows["no-pw-db"]["state"] == "error" and "password" in rows["no-pw-db"]["message"]
    assert rows["no-pw-db"]["port"] == "" and "1433" in rows["no-pw-db"]["location"]     # default port
    assert "port" in rows["bad-port"]["message"]
    assert "formula" in rows["formula-db"]["message"]
    assert rows["odd"]["state"] == "ready" and rows["odd"]["source"] == "oracle"
    assert r.json()["counts"] == {"ready": 5, "error": 4, "exists": 0}


def test_the_secret_is_encrypted_in_memory(env):
    _preview(env, _xlsx(db_rows=[GOOD_PG]))
    job = next(iter(inv_api._imports.values()))
    enc = job["rows"][0]["secret_enc"]
    assert PW not in enc and secrets.decrypt(enc) == PW
    assert "secret" not in job["rows"][0]


def test_csv_is_read_too(env):
    csv = ("Category,Asset name,Source,Repository URL,Branch,Host,Port,Database,Username,Password / Token\n"
           "Source Code,web,GitHub,https://github.com/bank/web,,,,,,\n"
           "Database,ledger,postgres,,,pg.local,,ledger,svc,pw1\n")
    rows = _by_name(_preview(env, csv.encode(), "assets.csv").json())
    assert rows["web"]["state"] == "ready" and rows["web"]["category"] == "source_code"
    assert rows["ledger"]["state"] == "ready" and "5432" in rows["ledger"]["location"]


@pytest.mark.parametrize("name,data,needle", [
    ("assets.txt", b"x", ".xlsx"),
    ("assets.xlsx", b"not a workbook", "could not be read"),
    ("assets.csv", b"a" * (importer.MAX_BYTES + 5), "2 MB"),
], ids=["not-excel-or-csv", "broken-xlsx", "over-2mb"])
def test_files_that_are_refused(env, name, data, needle):
    r = _preview(env, data, name)
    assert r.status_code == 400 and needle in r.json()["detail"]


def test_more_than_200_rows_is_refused(env):
    rows = [[f"repo-{i}", "GitHub", f"https://github.com/bank/r{i}", "", ""] for i in range(importer.MAX_ROWS + 1)]
    r = _preview(env, _xlsx(code_rows=rows))
    assert r.status_code == 400 and "200" in r.json()["detail"]


# ── Fix a row, test, save ────────────────────────────────────────────────────

def test_a_missing_password_typed_in_the_preview_makes_the_row_ready(env):
    v = _preview(env, _xlsx(db_rows=[["no-pw-db", "PostgreSQL", "pg.local", 5432, "d", "svc", ""]])).json()
    row = v["rows"][0]
    assert row["state"] == "error"
    r = env["client"].post("/api/inventory/import/row", json={"token": v["token"], "id": row["id"], "secret": PW})
    assert r.status_code == 200 and PW not in r.text
    assert r.json()["rows"][0]["state"] == "ready" and r.json()["rows"][0]["has_secret"] is True


def test_save_needs_the_mfa_tick_for_databases_then_stores_encrypted(env):
    v = _preview(env, _xlsx(code_rows=[GOOD_CODE], db_rows=[GOOD_PG])).json()
    ids = [r["id"] for r in v["rows"]]
    c = env["client"]
    r = c.post("/api/inventory/import/save", json={"token": v["token"], "ids": ids})
    assert r.status_code == 400 and "MFA" in r.json()["detail"]
    r = c.post("/api/inventory/import/save", json={"token": v["token"], "ids": ids, "mfa_disabled": True})
    assert r.status_code == 200, r.text
    assert r.json()["added"] == 2 and r.json()["skipped"] == []
    s = env["S"]()
    assets = {a.name: a for a in s.query(dbmod.InventoryAsset).all()}
    assert assets["core-db"].session_id == SID and assets["core-db"].mfa_disabled
    assert secrets.decrypt(assets["core-db"].secret_enc) == PW and PW not in assets["core-db"].secret_enc
    assert assets["payments-api"].secret_enc is None
    # The token is used once: the rows are gone.
    assert c.post("/api/inventory/import/save", json={"token": v["token"], "ids": ids}).status_code == 404
    listed = c.get(f"/api/inventory/assets?session_id={SID}")
    assert PW not in listed.text and len(listed.json()["assets"]) == 2


def test_uploading_again_adds_only_new_rows_and_can_update(env):
    c = env["client"]
    v = _preview(env, _xlsx(db_rows=[GOOD_PG])).json()
    c.post("/api/inventory/import/save", json={"token": v["token"], "ids": [1], "mfa_disabled": True})
    new_pw = "Changed-456"
    again = _xlsx(code_rows=[GOOD_CODE], db_rows=[["core-db renamed", "PostgreSQL", "10.0.0.5", 5432, "corebank", "svc_pqc", new_pw]])
    v = _preview(env, again).json()
    rows = _by_name(v)
    assert rows["core-db renamed"]["state"] == "exists" and rows["core-db renamed"]["can_update"] is True
    assert "Already saved as 'core-db'" in rows["core-db renamed"]["message"]
    ids = [r["id"] for r in v["rows"]]
    # Not chosen for update: skipped, only the new repository is added.
    r = c.post("/api/inventory/import/save", json={"token": v["token"], "ids": ids, "mfa_disabled": True}).json()
    assert r["added"] == 1 and r["updated"] == 0 and len(r["skipped"]) == 1
    s = env["S"]()
    a = s.query(dbmod.InventoryAsset).filter(dbmod.InventoryAsset.name == "core-db").first()
    assert secrets.decrypt(a.secret_enc) == PW
    s.close()
    # Chosen for update: its name and password change, nothing is added.
    v = _preview(env, again).json()
    upd = _by_name(v)["core-db renamed"]["id"]
    r = c.post("/api/inventory/import/save", json={"token": v["token"], "ids": [upd], "update_ids": [upd],
                                                   "mfa_disabled": True}).json()
    assert r["added"] == 0 and r["updated"] == 1
    s = env["S"]()
    assert s.query(dbmod.InventoryAsset).count() == 2
    a = s.query(dbmod.InventoryAsset).filter(dbmod.InventoryAsset.name == "core-db renamed").first()
    assert a is not None and secrets.decrypt(a.secret_enc) == new_pw


def test_a_saved_asset_with_its_password_left_blank_is_already_exists(env):
    """Re-uploading a file whose password cells were emptied after the first import."""
    c = env["client"]
    v = _preview(env, _xlsx(db_rows=[GOOD_PG])).json()
    c.post("/api/inventory/import/save", json={"token": v["token"], "ids": [1], "mfa_disabled": True})
    row = _preview(env, _xlsx(db_rows=[GOOD_PG[:6] + [""]])).json()["rows"][0]
    assert row["state"] == "exists", row["message"]


def test_a_client_wide_asset_is_not_updated_from_a_session(env):
    c = env["client"]
    env["user"]["role"] = "admin"
    v = _preview(env, _xlsx(db_rows=[GOOD_PG]), scope="org").json()
    assert c.post("/api/inventory/import/save", json={"token": v["token"], "ids": [1], "mfa_disabled": True}).json()["added"] == 1
    env["user"]["role"] = "auditor"
    row = _preview(env, _xlsx(db_rows=[GOOD_PG])).json()["rows"][0]
    assert row["state"] == "exists" and row["can_update"] is False and "Admin portal" in row["message"]


class _Stub:
    @staticmethod
    def test_connection(asset, secret):
        if asset["host"] == "down.local":
            raise CollectorError("The server did not answer.")
        if asset["host"] == "slow.local":
            time.sleep(3)
        return f"Connected as {asset['username']}" + (" with a password" if secret == PW else "")


def test_test_connections_reports_each_row(env, monkeypatch):
    monkeypatch.setattr(inv_api, "for_source", lambda code: _Stub)
    monkeypatch.setattr(inv_api, "IMPORT_TEST_WAIT", 1)
    v = _preview(env, _xlsx(db_rows=[GOOD_PG, ["b", "PostgreSQL", "down.local", 5432, "d", "u", "x"],
                                     ["c", "PostgreSQL", "slow.local", 5432, "d", "u", "x"]])).json()
    r = env["client"].post("/api/inventory/import/test", json={"token": v["token"], "ids": [1, 2, 3]})
    assert r.status_code == 200, r.text
    rows = _by_name(r.json())
    assert rows["core-db"]["test"] == {"ok": True, "message": "Connected as svc_pqc with a password"}
    assert rows["b"]["test"]["ok"] is False and "did not answer" in rows["b"]["test"]["message"]
    assert rows["c"]["test"]["ok"] is False and "No answer within 1 seconds" in rows["c"]["test"]["message"]
    assert r.json()["tested"] == {"ok": 1, "failed": 2, "no_reader": 0}
    assert PW not in r.text


# ── Who may ──────────────────────────────────────────────────────────────────

def test_who_may_import(env):
    data = _xlsx(code_rows=[GOOD_CODE])
    env["user"]["role"] = "auditee"
    assert _preview(env, data).status_code == 403
    env["user"]["role"] = "auditor"
    assert _preview(env, data, scope="org").status_code == 403          # client-wide: admin only
    v = _preview(env, data).json()
    env["user"]["username"] = "someone.else"                            # another user's rows
    r = env["client"].post("/api/inventory/import/save", json={"token": v["token"], "ids": [1]})
    assert r.status_code == 404
    env["user"]["username"] = "lead.auditor"
    with _bg_lock:
        _bg_running.add(SID)                                            # the audit is running
    assert _preview(env, data).status_code == 409
    r = env["client"].post("/api/inventory/import/save", json={"token": v["token"], "ids": [1]})
    assert r.status_code == 409


def test_the_page_offers_the_import():
    js = (ROOT / "src/frontend/inventory.js").read_text(encoding="utf-8")
    for needle in ("invOpenImport('session')", "invOpenImport('org')", "/import/preview", "/import/test",
                   "/import/save", "/import/template", "Save selected"):
        assert needle in js, needle
    html = (ROOT / "src/frontend/index.html").read_text(encoding="utf-8")
    assert "inventory.js?v=20261221_v450003" in html
