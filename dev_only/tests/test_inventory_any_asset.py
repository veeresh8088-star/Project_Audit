"""Any asset can be added (Real-time Inventory, 2026-12-16).

The owner: "i must be able to add any asset no matter, like firewall, any", with
its path, and the form saying what credentials each type needs; by hand and in
the Excel template. Types without a reader are kept as inventory (no discovery,
no connection test); a type not listed is "Other ..." with its name typed.
"""
import io
import json
import zipfile

import pytest
from openpyxl import load_workbook
from sqlalchemy import create_engine, inspect, text

import src.backend.api.inventory as inv_api
import src.database.db as dbmod
from src.backend.inventory import asset_types, catalog, importer, jobs, secrets
from src.backend.inventory.collectors import CollectorError, github

from test_inventory_import import SID, PW, _preview, _xlsx, _by_name, env  # noqa: F401  (fixture)


def _post(env, body):
    return env["client"].post("/api/inventory/assets", json=dict({"session_id": SID}, **body))


FIREWALL = {"name": "dc-perimeter-fw", "source": "firewall", "host": "10.0.0.1", "port": 22,
            "path": "/config/running", "details": {"vendor": "Fortinet", "model": "FortiGate 600E",
                                                    "version": "7.2.8", "protocol": "SSH"}}


# ── The catalog says what each type needs ────────────────────────────────────

def test_the_catalog_offers_every_category_and_what_each_type_needs(env):
    cats = env["client"].get("/api/inventory/catalog").json()["categories"]
    assert [c["code"] for c in cats] == [c[0] for c in asset_types.CATEGORIES]
    by = {s["code"]: s for c in cats for s in c["sources"]}
    assert len(by) == len(asset_types.TYPES)
    assert by["github"]["reader"] and by["postgresql"]["reader"] and by["mssql"]["reader"]
    fw = by["firewall"]
    assert fw["reader"] is True and fw["network"] is True and fw["enabled"] is True     # read from the network
    assert by["other_cloud"]["reader"] is False and by["github"]["network"] is False
    assert by["aws"]["reader"] is True and by["aws"]["network"] is False             # read by its API
    assert [f["key"] for f in fw["fields"]][:2] == ["host", "port"] and fw["fields"][0]["required"]
    assert fw["user_label"] and "SSH private key" in fw["secret_label"] and "read-only" in fw["need"]
    assert "pg_monitor" in by["postgresql"]["need"]
    assert by["aws"]["fields"][0] == {"key": "account", "label": "Account ID", "required": True,
                                      "placeholder": "123456789012"}
    assert by["other"]["fields"][0]["key"] == "type_label" and by["other"]["fields"][0]["required"]


def test_an_install_that_had_later_types_turns_them_on(env):
    s = env["S"]()
    catalog.ensure_catalog(s)
    s.query(dbmod.InventorySource).filter(dbmod.InventorySource.code.in_(["bitbucket", "git", "svn"])).update(
        {"enabled": False}, synchronize_session=False)
    s.commit()
    catalog.ensure_catalog(s)
    assert all(r.enabled for r in s.query(dbmod.InventorySource).all())
    s.close()


# ── Add any asset by hand ────────────────────────────────────────────────────

def test_a_firewall_is_saved_with_its_path_and_details(env):
    r = _post(env, FIREWALL)
    assert r.status_code == 200, r.text
    a = r.json()["asset"]
    assert a["category"] == "network" and a["source"] == "firewall" and a["reader"] is True
    assert a["path"] == "/config/running" and a["details"]["vendor"] == "Fortinet"
    assert a["location"] == "10.0.0.1:22 · /config/running"
    row = env["S"]().query(dbmod.InventoryAsset).first()
    assert json.loads(row.details_json) == FIREWALL["details"] and row.path == "/config/running"


# A type with no reader yet: an "Other cloud" (AWS, Azure and GCP are read by their APIs).
AWS = {"name": "oci-prod", "source": "other_cloud", "type_label": "Oracle Cloud", "details": {"account": "tenancy-1"}}


def test_a_type_without_a_reader_has_nothing_to_test_and_is_not_discovered(env):
    aid = _post(env, AWS).json()["asset"]["id"]
    t = env["client"].post("/api/inventory/test-connection", json=dict({"session_id": SID}, **AWS)).json()
    assert t["ok"] is None and "no automatic reader" in t["message"]
    r = env["client"].post("/api/inventory/discover", json={"session_id": SID, "asset_ids": [aid]})
    assert r.status_code == 400 and "no automatic reader" in r.json()["detail"]
    r = env["client"].post("/api/inventory/discover", json={"session_id": SID})          # "Discover all"
    assert r.status_code == 400
    s = env["S"]()
    assert jobs.session_asset_ids(s, SID) == []                                          # schedules skip it
    s.close()


def test_discover_all_runs_only_the_assets_with_a_reader(env, monkeypatch):
    started = {}
    monkeypatch.setattr(jobs, "start", lambda sid, rid, ids, fw, actor: started.setdefault("ids", ids) and
                        {"started": ids, "skipped": []})
    aws = _post(env, AWS).json()["asset"]["id"]
    gh = _post(env, {"name": "web", "source": "github", "url": "https://github.com/bank/web"}).json()["asset"]["id"]
    fw = _post(env, FIREWALL).json()["asset"]["id"]
    r = env["client"].post("/api/inventory/discover", json={"session_id": SID})
    assert r.status_code == 200 and started["ids"] == [gh, fw] and aws not in started["ids"]


@pytest.mark.parametrize("body,needle", [
    (dict(FIREWALL, host=""), "Enter the management IP / hostname."),
    ({"name": "x", "source": "other"}, "Say what the asset is"),
    ({"name": "x", "source": "aws"}, "Enter the account ID."),
    ({"name": "x", "source": "gitlab", "url": "ftp://git/x"}, "https://"),
    (dict(FIREWALL, path="../../etc/shadow"), "'..'"),
    (dict(FIREWALL, details={"vendor": "<b>x</b>"}), "HTML"),
    (dict(FIREWALL, username="ro", secret="pw"), "MFA"),          # a stored login: service account, no MFA
])
def test_each_type_asks_for_what_it_needs(env, body, needle):
    r = _post(env, body)
    assert r.status_code == 400 and needle in r.json()["detail"], r.text


def test_a_login_given_to_a_type_without_a_reader_is_stored_encrypted(env):
    r = _post(env, dict(FIREWALL, username="ro_audit", secret=PW, mfa_disabled=True))
    assert r.status_code == 200 and PW not in r.text and r.json()["asset"]["has_secret"]
    row = env["S"]().query(dbmod.InventoryAsset).first()
    assert secrets.decrypt(row.secret_enc) == PW and row.username == "ro_audit"


def test_an_other_asset_is_named_by_what_it_is(env):
    r = _post(env, {"name": "plant-gw", "source": "other", "type_label": "SCADA gateway", "host": "10.20.0.7"})
    assert r.status_code == 200, r.text
    a = r.json()["asset"]
    assert a["source_label"] == "Any other asset · SCADA gateway" and a["category"] == "other"


def test_cloud_and_key_store_assets(env):
    a = _post(env, {"name": "prod-aws", "source": "aws", "details": {"account": "123456789012",
                                                                       "region": "ap-south-1"}}).json()["asset"]
    assert a["location"] == "account 123456789012 · ap-south-1"
    k = _post(env, {"name": "vault", "source": "secrets_vault", "url": "https://vault.bank.local:8200"})
    assert k.status_code == 200 and k.json()["asset"]["location"] == "vault.bank.local:8200"


def test_a_repository_folder_is_kept(env):
    r = _post(env, {"name": "payments", "source": "github", "url": "https://github.com/bank/mono",
                    "path": "services/payments"})
    assert r.status_code == 200 and r.json()["asset"]["location"] == "github.com/bank/mono · default branch · services/payments"


# ── The GitHub reader reads only the folder ─────────────────────────────────

def _fake_github(monkeypatch, tmp_path, files):
    zpath = tmp_path / "repo.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        for name, body in files.items():
            zf.writestr(f"bank-mono-abc123/{name}", body)

    class _R:
        def json(self):
            return {"sha": "abc123def456"}
    monkeypatch.setattr(github, "_session", lambda secret, api: None)
    monkeypatch.setattr(github, "_repo", lambda s, api, o, r: {"default_branch": "main", "full_name": "bank/mono"})
    monkeypatch.setattr(github, "_get", lambda s, url, what, **kw: _R())
    monkeypatch.setattr(github, "_download", lambda s, url, progress: str(zpath))


NGINX = "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1 TLSv1.2;\n  ssl_ciphers RC4-SHA;\n}\n"


def test_the_github_reader_reads_only_the_chosen_folder(monkeypatch, tmp_path):
    _fake_github(monkeypatch, tmp_path, {"services/payments/nginx.conf": NGINX, "legacy/nginx.conf": NGINX})
    asset = {"id": 7, "name": "payments", "url": "https://github.com/bank/mono", "branch": None,
             "path": "services/payments"}
    out = github.collect(asset, "", "PQC", lambda p, s: None)
    wheres = [d.raw_where for d in out.docs if getattr(d, "raw_where", None)]
    assert wheres == ["services/payments/nginx.conf"] and out.meta["folder"] == "services/payments"
    _fake_github(monkeypatch, tmp_path, {"services/payments/nginx.conf": NGINX, "legacy/nginx.conf": NGINX})
    whole = github.collect(dict(asset, path=None), "", "PQC", lambda p, s: None)
    assert sorted(d.raw_where for d in whole.docs if getattr(d, "raw_where", None)) == [
        "legacy/nginx.conf", "services/payments/nginx.conf"]


def test_a_folder_not_in_the_repository_says_so(monkeypatch, tmp_path):
    _fake_github(monkeypatch, tmp_path, {"app/nginx.conf": NGINX})
    with pytest.raises(CollectorError, match="folder 'nope' is not in branch main"):
        github.collect({"id": 1, "name": "x", "url": "https://github.com/bank/mono", "path": "nope"}, "", "PQC",
                       lambda p, s: None)


# ── Excel: any type ──────────────────────────────────────────────────────────

class _Net:
    """Stands in for the network reader: tests never reach a real address."""
    @staticmethod
    def test_connection(asset, secret):
        return {"message": f"Answers: TLS 1.3 on {asset['port'] or 443}.", "steps": [], "warn": False}


def test_excel_takes_every_category_and_an_unlisted_type(env, monkeypatch):
    data = _xlsx(
        db_rows=[["hana", "SAP HANA", "hana.local", 30015, "", "", ""]],               # not a listed type
        more=[("Network & Security Device", [
                  {"name": "fw-1", "source": "Firewall", "host": "10.0.0.1", "vendor": "Palo Alto",
                   "path": "/config/running"},
                  {"name": "fw-2", "source": "FortiGate", "host": "10.0.0.2"},                 # a common name
                  {"name": "fw-nohost", "source": "Firewall"},
                  {"name": "wrong-sheet", "source": "PostgreSQL", "host": "pg"}]),
              ("Cloud Account", [{"name": "prod-aws", "source": "Amazon Web Services (AWS)",
                                  "account": "123456789012", "region": "ap-south-1"}]),
              ("Other", [{"name": "plant-gw", "source": "Any other asset", "type_label": "SCADA gateway",
                          "host": "10.20.0.7"}])])
    v = _preview(env, data)
    assert v.status_code == 200, v.text
    rows = _by_name(v.json())
    assert rows["hana"]["state"] == "ready" and rows["hana"]["source"] == "other_db"
    assert rows["hana"]["type_label"] == "SAP HANA" and "No type named 'SAP HANA'" in rows["hana"]["message"]
    assert rows["fw-1"]["state"] == "ready" and rows["fw-1"]["location"] == "10.0.0.1:22 · /config/running"
    assert rows["fw-1"]["vendor"] == "Palo Alto" and rows["fw-1"]["reader"] is True
    assert rows["fw-2"]["source"] == "firewall"
    assert rows["fw-nohost"]["state"] == "error" and "management IP" in rows["fw-nohost"]["message"]
    assert rows["wrong-sheet"]["state"] == "error" and "own sheet" in rows["wrong-sheet"]["message"]
    assert rows["prod-aws"]["state"] == "ready" and rows["prod-aws"]["location"] == "account 123456789012 · ap-south-1"
    assert rows["plant-gw"]["state"] == "ready"
    ids = [r["id"] for r in v.json()["rows"] if r["state"] == "ready"]
    monkeypatch.setattr(inv_api, "for_source", lambda code: None if code == "aws" else _Net)    # as if it had none
    t = env["client"].post("/api/inventory/import/test", json={"token": v.json()["token"], "ids": ids}).json()
    assert t["tested"] == {"ok": len(ids) - 1, "failed": 0, "no_reader": 1}           # AWS: no reader yet
    # No login given: no MFA tick needed.
    r = env["client"].post("/api/inventory/import/save", json={"token": v.json()["token"], "ids": ids})
    assert r.status_code == 200 and r.json()["added"] == len(ids), r.text
    s = env["S"]()
    saved = {a.name: a for a in s.query(dbmod.InventoryAsset).all()}
    assert saved["fw-1"].path == "/config/running" and json.loads(saved["fw-1"].details_json)["vendor"] == "Palo Alto"
    assert saved["hana"].type_label == "SAP HANA"
    s.close()
    # The same file again: all already exist.
    again = _by_name(_preview(env, data).json())
    assert all(again[n]["state"] == "exists" for n in ("hana", "fw-1", "fw-2", "prod-aws", "plant-gw"))


def test_excel_login_for_a_device_needs_the_mfa_tick(env):
    data = _xlsx(more=[("Network & Security Device", [
        {"name": "fw-1", "source": "Firewall", "host": "10.0.0.1", "username": "ro", "secret": PW}])])
    v = _preview(env, data).json()
    assert PW not in json.dumps(v)
    r = env["client"].post("/api/inventory/import/save", json={"token": v["token"], "ids": [1]})
    assert r.status_code == 400 and "MFA" in r.json()["detail"]
    r = env["client"].post("/api/inventory/import/save", json={"token": v["token"], "ids": [1], "mfa_disabled": True})
    assert r.status_code == 200 and r.json()["added"] == 1


def test_a_fixed_row_takes_the_new_fields(env):
    v = _preview(env, _xlsx(more=[("Network & Security Device", [{"name": "fw", "source": "Firewall"}])])).json()
    r = env["client"].post("/api/inventory/import/row", json={"token": v["token"], "id": 1, "host": "10.0.0.9",
                                                             "vendor": "Cisco", "path": "/running"}).json()
    row = r["rows"][0]
    assert row["state"] == "ready" and row["vendor"] == "Cisco" and row["location"] == "10.0.0.9:22 · /running"


def test_a_file_from_the_first_template_still_reads(env):
    """Its headers were 'Source', 'Repository URL', 'Username', 'Password', ..."""
    from openpyxl import Workbook
    wb = Workbook()
    ws = wb.active
    ws.title = "Database"
    ws.append(["Asset name", "Source", "Host", "Port", "Database", "Username", "Password"])
    ws.append(["core-db", "PostgreSQL", "10.0.0.5", 5432, "bank", "svc", PW])
    out = io.BytesIO()
    wb.save(out)
    rows = _by_name(_preview(env, out.getvalue()).json())
    assert rows["core-db"]["state"] == "ready" and rows["core-db"]["has_secret"]


# ── An existing database gets the new columns ───────────────────────────────

def test_an_existing_inventory_table_gets_the_new_columns(tmp_path):
    eng = create_engine("sqlite:///" + str(tmp_path / "old.db"))
    with eng.begin() as c:
        c.execute(text("CREATE TABLE inventory_assets (id INTEGER PRIMARY KEY, scope VARCHAR(20), "
                       "session_id VARCHAR(100), name VARCHAR(200), category_id INTEGER, source_id INTEGER, "
                       "url TEXT, branch VARCHAR(200), host VARCHAR(300), port INTEGER, database_name VARCHAR(200), "
                       "username VARCHAR(200), secret_enc TEXT, mfa_disabled BOOLEAN, created_by VARCHAR(100), "
                       "created_at TIMESTAMP, updated_at TIMESTAMP, is_deleted BOOLEAN)"))
        c.execute(text("INSERT INTO inventory_assets (id, name) VALUES (1, 'kept')"))
    dbmod.reconcile_schemas(eng)
    cols = {c["name"] for c in inspect(eng).get_columns("inventory_assets")}
    assert {"path", "type_label", "details_json"} <= cols
    with eng.begin() as c:
        assert c.execute(text("SELECT name FROM inventory_assets")).scalar() == "kept"     # the row is still there


# ── The page ─────────────────────────────────────────────────────────────────

def test_the_page_draws_the_form_from_the_catalog():
    from pathlib import Path
    js = (Path(__file__).resolve().parents[2] / "src/frontend/inventory.js").read_text(encoding="utf-8")
    for needle in ("sourceSpec(", 'id="inv-f-need"', "What this needs:", "Kept as inventory",
                   "data-key=", "DETAIL_KEYS", "r.test.ok === false"):
        assert needle in js, needle
