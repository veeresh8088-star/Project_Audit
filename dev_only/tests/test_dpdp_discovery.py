# -*- coding: utf-8 -*-
"""DPDP data discovery: the checks on values, files, the filter, the DPDP controls, and the API with a folder source.

The databases (PostgreSQL, MySQL, SQL Server, MongoDB) and SSH folders are exercised against live servers by
_manual_work/dpdp_discovery (setup.py, e2e.py); here everything runs offline on made-up data.
"""
import base64
import io
import json
import os
import random
import time

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from src.backend.privacy.discovery import controls as ctl
from src.backend.privacy.discovery import detectors as det
from src.backend.privacy.discovery import files as fl
from src.backend.privacy.discovery import sources as srcs

T = det.catalogue()
ALL = det.BUILTIN_KEYS
rnd = random.Random(7)


def aadhaar():
    b = str(rnd.randint(2, 9)) + "".join(str(rnd.randint(0, 9)) for _ in range(10))
    return b + det.verhoeff_digit(b)


def card():
    while True:
        base = "4" + "".join(str(rnd.randint(0, 9)) for _ in range(14))
        for d in "0123456789":
            if det.luhn_ok(base + d):
                return base + d


def pan():
    L = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    return "".join(rnd.choice(L) for _ in range(3)) + "P" + rnd.choice(L) + "%04d" % rnd.randint(0, 9999) + rnd.choice(L)


AAD = [aadhaar() for _ in range(40)]


# ── values ───────────────────────────────────────────────────────────────────
def test_aadhaar_needs_its_check_digit():
    a = AAD[0]
    assert det._aadhaar(a) and det._aadhaar(f"{a[:4]} {a[4:8]} {a[8:]}")
    wrong = a[:-1] + str((int(a[-1]) + 1) % 10)
    assert not det._aadhaar(wrong)
    assert not det._aadhaar("123456789012")          # starts with 1: never an Aadhaar
    assert not det._aadhaar("222222222222")


def test_card_needs_luhn():
    c = card()
    assert det._card(c)
    assert not det._card(c[:-1] + str((int(c[-1]) + 1) % 10))


def test_a_column_is_judged_by_its_values_not_its_name():
    got = det.classify_column("col7", AAD, T, ALL)
    assert [g["type"] for g in got] == ["aadhaar"]
    assert got[0]["method"] == "values" and got[0]["confidence"] == "High" and got[0]["matched"] == 40
    got = det.classify_column("ref_code", [pan() for _ in range(10)], T, ALL)
    assert got[0]["type"] == "pan"
    got = det.classify_column("ref2", [card() for _ in range(10)], T, ALL)
    assert got[0]["type"] == "card"


def test_the_name_raises_confidence_and_is_all_there_is_for_names():
    assert det.classify_column("aadhaar_no", AAD[:5], T, ALL)[0]["method"] == "values + column name"
    got = det.classify_column("customer_name", ["Ravi Kumar", "Anita Sharma", "John D'Souza"], T, ALL)
    assert got[0]["type"] == "name" and got[0]["confidence"] == "Likely"


def test_numbers_that_are_not_personal_data_are_left_alone():
    assert det.classify_column("amount", ["123456789012", "100", "250", "99"], T, ALL) == []
    assert det.classify_column("theme", ["dark", "light"], T, ALL) == []


def test_protected_columns_say_how():
    enc = [base64.b64encode(os.urandom(33)).decode() for _ in range(10)]
    assert det.classify_column("aadhaar_enc", enc, T, ALL)[0]["protection"] == "Encrypted or hashed"
    masked = ["XXXX-XXXX-" + a[-4:] for a in AAD[:10]]
    assert det.classify_column("aadhaar_masked", masked, T, ALL)[0]["protection"] == "Masked"
    assert det.classify_column("aadhaar_blob", [os.urandom(40) for _ in range(5)], T, ALL)[0]["protection"] == \
        "Encrypted or binary"


def test_children_are_counted_from_dates_of_birth():
    got = det.classify_column("dob", ["2015-05-01", "1980-01-01", "1975-03-04", "2019-12-12"], T, ALL)
    assert got[0]["type"] == "dob" and got[0]["minors"] == 2


def test_personal_data_inside_free_text():
    vals = [f"KYC verified, aadhaar {AAD[1]} seen", "called, no issue at all today", f"pan {pan()} updated by branch"]
    got = {g["type"]: g for g in det.classify_column("remarks", vals, T, ALL)}
    assert got["aadhaar"]["method"] == "inside text" and got["aadhaar"]["matched"] == 1
    assert "pan" in got


def test_only_the_types_asked_for_are_reported():
    assert det.classify_column("col7", AAD, T, ["pan", "mobile"]) == []


def test_text_needs_nearby_words_where_the_shape_is_shared():
    assert "passport" not in det.scan_text("Ref K1234567 closed", T, ALL)
    assert det.scan_text("passport no. K1234567", T, ALL)["passport"]["count"] == 1
    assert "mobile" not in det.scan_text("ticket 9876543210 closed", T, ALL)
    assert "mobile" in det.scan_text("call +91 98765 43210", T, ALL)
    g = det.scan_text("GSTIN 29ABCPK1234F1Z5 registered", T, ALL)
    assert "gstin" in g and "pan" not in g                      # the PAN inside a GSTIN is not counted twice


def test_samples_never_show_more_than_four_characters():
    for a in AAD:
        m = det.mask(a, "aadhaar")
        assert a not in m and sum(ch.isdigit() for ch in m) <= 4
    assert det.mask("ravi.kumar@example.in", "email") == "r***@example.in"
    assert det.mask("Ravi Kumar", "name") == "R*** K***"


def test_own_types():
    t = det.custom_type({"label": "Employee ID", "pattern": r"EMP\d{6}", "hints": ["emp_code"]})
    types = det.catalogue([t])
    got = det.classify_column("c1", ["EMP%06d" % i for i in range(100000, 100020)], types, [t["key"]])
    assert got[0]["label"] == "Employee ID"
    with pytest.raises(det.BadType):
        det.custom_type({"label": "Broken", "pattern": "EMP[0-9"})
    with pytest.raises(det.BadType):
        det.custom_type({"label": "Nothing"})


# ── files ────────────────────────────────────────────────────────────────────
def _xlsx():
    import openpyxl
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Register"
    ws.append(["S.No", "Customer", "Ref"])
    for i, a in enumerate(AAD[:12]):
        ws.append([i + 1, "Ravi Kumar", a])
    ws2 = wb.create_sheet("Codes")
    ws2.append(["Code"])
    for _ in range(5):
        ws2.append([pan()])
    b = io.BytesIO()
    wb.save(b)
    return b.getvalue()


def _docx(text):
    import docx
    d = docx.Document()
    d.add_paragraph(text)
    b = io.BytesIO()
    d.save(b)
    return b.getvalue()


def _pdf(lines):
    from reportlab.pdfgen import canvas
    b = io.BytesIO()
    c = canvas.Canvas(b)
    for i, line in enumerate(lines):
        c.drawString(72, 780 - 20 * i, line)
    c.save()
    return b.getvalue()


def test_files_by_kind():
    x = fl.read("kyc.xlsx", _xlsx())
    assert [p["label"] for p in x["parts"]] == ["sheet Register", "sheet Codes"] and [p["rows"] for p in x["parts"]] == [12, 5]
    c = fl.read("a.csv", ("name,ref\n" + "".join(f"Ravi,{a}\n" for a in AAD[:5])).encode())
    assert c["rows"] == 5 and c["parts"][0]["fields"]["ref"][0] == AAD[0]
    j = fl.read("a.json", json.dumps({"leads": [{"kyc": {"aadhaar": a}} for a in AAD[:3]]}).encode())
    assert j["parts"][0]["fields"]["kyc.aadhaar"] == AAD[:3]
    d = fl.read("a.docx", _docx("passport no. K1234567"))
    assert "K1234567" in d["parts"][0]["text"]
    p = fl.read("a.pdf", _pdf([f"Aadhaar No: {AAD[2]}"]))
    assert p["parts"][0]["label"] == "page 1" and AAD[2] in p["parts"][0]["text"]
    assert fl.read("x.xlsx", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"0" * 100)["protection"] == "Password protected"
    assert "OCR" in fl.read("a.png", b"\x89PNG....")["note"]
    with pytest.raises(fl.Unreadable):
        fl.read("a.json", b"{not json")


def test_a_folder_scan(tmp_path):
    (tmp_path / "kyc.xlsx").write_bytes(_xlsx())
    (tmp_path / "letter.docx").write_bytes(_docx(f"Customer Aadhaar {AAD[3]} and passport no. K1234567"))
    (tmp_path / "archive").mkdir()
    (tmp_path / "archive" / "old.csv").write_text("name,pan\nRavi," + pan() + "\n")
    (tmp_path / "readme.md").write_text("nothing personal here")
    r = srcs.scan({"kind": "folder", "path": str(tmp_path)}, "", srcs.Filter(exclude=["archive/*"]), T)
    got = {(f["container"], f["field"], f["type"]) for f in r.findings}
    assert ("kyc.xlsx (sheet Register)", "Ref", "aadhaar") in got and ("kyc.xlsx (sheet Codes)", "Code", "pan") in got
    assert any(c == "letter.docx" and t == "passport" for c, _, t in got)
    assert not any(c.startswith("archive") for c, _, _ in got)          # left out by the filter
    reg = next(f for f in r.findings if f["field"] == "Ref")
    assert reg["rows"] == 12 and reg["estimated"] == 12
    assert r.stats["files"] == 3


def test_the_filter():
    f = srcs.Filter.of({"include": ["public.cust*"], "exclude": ["*_log"], "sample_rows": 999999})
    assert f.wanted("public.customers") and not f.wanted("public.loans") and not f.wanted("public.cust_log")
    assert f.sample_rows == 10000
    assert srcs.Filter.of({}).wanted("anything")


# ── the DPDP controls ────────────────────────────────────────────────────────
def _f(**kw):
    base = {"source_name": "Core", "container": "public.customers", "field": "col7", "type": "aadhaar",
            "label": "Aadhaar number", "high": True, "protection": "Plain text", "matched": 10, "sampled": 10,
            "estimated": 300, "oldest": "", "minors": 0}
    base.update(kw)
    return base


def test_controls():
    from datetime import date
    out = {c["control"]: c for c in ctl.evaluate([_f(oldest="2012-04-01")], [], 5, date(2026, 12, 22))}
    assert out["DPDP-10"]["state"] == "Not met" and "clear text" in out["DPDP-10"]["gaps"][0]
    assert out["DPDP-12"]["state"] == "Needs review"
    assert out["DPDP-15"]["state"] == "Not checked"
    out = {c["control"]: c for c in ctl.evaluate([_f(protection="Masked"), _f(type="dob", label="Date of birth",
                                                                              high=False, minors=3)],
                                                 [{"key": "tls", "label": "TLS", "value": "TLSv1.3", "state": "good",
                                                   "source_name": "Core", "detail": ""}], 5)}
    assert out["DPDP-10"]["state"] in ("Met", "Needs review") and out["DPDP-15"]["state"] == "Needs review"
    assert ctl.evaluate([], [], 5)[0]["state"] == "Not checked"


# ── the API, with a folder source ────────────────────────────────────────────
USERS = {"aud1": "auditor", "ali": "auditee"}


@pytest.fixture
def api(tmp_path, monkeypatch):
    from src.backend.api import privacy as pv
    from src.backend.api import privacy_discovery as pd
    from src.backend.inventory import secrets as sec
    from src.backend.shared import paths
    from src.database import db as dbmod
    eng = create_engine("sqlite:///" + str(tmp_path / "pv.db"), connect_args={"check_same_thread": False})
    dbmod.Base.metadata.create_all(eng)
    S = sessionmaker(bind=eng)
    monkeypatch.setattr(pv, "SessionLocal", S)
    monkeypatch.setattr(paths, "PRIVACY_DIR", str(tmp_path / "privacy"))
    monkeypatch.setattr(sec, "_KEY_PATH", str(tmp_path / ".key"))
    monkeypatch.setattr(sec, "_fernet", None)
    share = tmp_path / "shares"
    (share / "kyc").mkdir(parents=True)
    (share / "kyc" / "kyc.xlsx").write_bytes(_xlsx())
    (share / "kyc" / "letter.pdf").write_bytes(_pdf([f"Aadhaar No: {AAD[4]}", "PAN: " + pan()]))
    monkeypatch.setenv("DPDP_DISCOVERY_ROOTS", str(share))
    who = {"u": "aud1"}

    def auth(_r):
        return {"username": who["u"], "role": USERS[who["u"]]}
    monkeypatch.setattr(pv, "_require_auth", auth)
    app = FastAPI()
    app.include_router(pd.router, prefix="/api")
    c = TestClient(app)
    c.who, c.share = who, share
    return c


B = "/api/privacy/discovery"


def _wait(c, scan_id):
    for _ in range(200):
        s = c.get(f"{B}/scans/{scan_id}").json()["scan"]
        if s["status"] != "running":
            return s
        time.sleep(0.05)
    raise AssertionError("scan did not finish")


def test_api_end_to_end(api):
    c = api
    kinds = c.get(f"{B}/kinds").json()
    assert {k["key"] for k in kinds["kinds"]} == {"postgres", "mysql", "mssql", "mongodb", "sftp", "folder"}
    assert len(kinds["types"]) == len(det.BUILTIN)
    assert c.put(f"{B}/types", json={"custom": [{"label": "Employee ID", "pattern": "EMP[0-9]{6}"}]}).status_code == 200
    assert c.put(f"{B}/types", json={"custom": [{"label": "Bad", "pattern": "EMP[0-9"}]}).status_code == 400

    body = {"kind": "folder", "name": "KYC share", "path": str(c.share), "filter": {"types": ["aadhaar", "pan"]}}
    t = c.post(f"{B}/test", json=body).json()
    assert t["ok"] and "2 files" in t["message"]
    assert [x["name"] for x in c.post(f"{B}/containers", json=body).json()["items"]] == ["kyc"]
    outside = dict(body, path=str(c.share.parent))
    assert c.post(f"{B}/sources", json=outside).status_code == 400     # not under DPDP_DISCOVERY_ROOTS
    s = c.post(f"{B}/sources", json=body).json()
    scan = c.post(f"{B}/sources/{s['id']}/scan").json()["scan"]
    assert _wait(c, scan["id"])["status"] == "done"
    r = c.get(f"{B}/sources/{s['id']}/findings").json()
    got = {(f["container"], f["type"]) for f in r["findings"]}
    assert ("kyc/kyc.xlsx (sheet Register)", "aadhaar") in got and ("kyc/letter.pdf", "aadhaar") in got
    assert not any(f["type"] == "name" for f in r["findings"])          # not asked for

    ov = c.get(f"{B}/overview").json()
    assert {c_["control"]: c_["state"] for c_ in ov["controls"]}["DPDP-10"] == "Not met"
    csv_text = c.get(f"{B}/export?format=csv").text
    everything = json.dumps(r) + json.dumps(ov) + csv_text
    assert not any(a in everything for a in AAD), "a whole Aadhaar number left the appliance"
    assert csv_text.lstrip("\ufeff").startswith("Source,Table / file")

    c.who["u"] = "ali"
    assert c.get(f"{B}/sources").status_code == 403
    c.who["u"] = "aud1"
    assert c.delete(f"{B}/sources/{s['id']}").status_code == 200
    assert c.get(f"{B}/sources").json()["sources"] == []


def test_api_a_new_address_needs_the_password_again(api):
    c = api
    body = {"kind": "sftp", "name": "File server", "host": "10.0.0.5", "port": 22, "path": "/data", "username": "ro",
            "password": "Secret-1"}
    s = c.post(f"{B}/sources", json=body).json()
    assert s["has_password"] and "password" not in json.dumps(s).replace("has_password", "")
    moved = dict(body, host="10.0.0.6", password="")
    r = c.put(f"{B}/sources/{s['id']}", json=moved)
    assert r.status_code == 400 and "password again" in r.json()["detail"]
    same = dict(body, name="File server 2", password="")
    assert c.put(f"{B}/sources/{s['id']}", json=same).status_code == 200
    assert c.post(f"{B}/sources", json=dict(body, password="")).status_code == 400
