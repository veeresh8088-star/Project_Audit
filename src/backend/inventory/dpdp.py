# -*- coding: utf-8 -*-
"""Real-time inventory for a DPDP session: personal data instead of cryptography.

The owner (2026-12-29): DPDP works from the evidence card as PQC does -- the same switch,
Add asset, On-Demand / Schedule, locks and Run Audit Scan. What differs is here:
  - which asset types are offered (those privacy/discovery/sources.py can read)
  - what is read: the scan of privacy/discovery, through the filter kept on the asset
  - what is written: one evidence file per asset, and its records for the screen
Nothing here judges by AI. The file states places, counts, protection, masked samples and
the rule-based control states of privacy/discovery/controls.py; the audit reads it like
any uploaded evidence. No personal data value leaves the source unmasked.
"""
import json
from typing import Dict, List, Optional, Tuple

from src.backend.inventory.asset_types import F
from src.backend.inventory.collectors.base import CollectorError, header
from src.backend.inventory.records import slug

PROFILE = "DPDP"
FILTER_KEY = "pd_filter"                    # where an asset's filter sits in details_json
MAX_LINES = 400                             # places listed in the evidence file

# asset type -> kind of source (privacy/discovery/sources.KINDS)
KIND_OF = {"postgresql": "postgres", "mysql": "mysql", "mariadb": "mysql", "mssql": "mssql",
           "mongodb": "mongodb", "linux_server": "sftp"}


def _db(port: str, required: bool = False, ph: str = "blank: every database the account sees") -> list:
    return [F("host", "Host", True, "db.example.local"), F("port", "Port", False, port),
            F("database", "Database", required, ph)]


# The same types as PQC's, asked for what this reader needs.
SPECS = {
    "postgresql": (_db("5432"), "A login that can only SELECT from the tables to be checked, MFA disabled."),
    "mysql": (_db("3306"), "A login that can only SELECT from the tables to be checked, MFA disabled."),
    "mariadb": (_db("3306"), "A login that can only SELECT from the tables to be checked, MFA disabled."),
    "mssql": (_db("1433", True, "e.g. CoreBank"), "A login with db_datareader on the database to be checked, MFA disabled."),
    "mongodb": (_db("27017"), "A user with the read role on the databases to be checked, MFA disabled."),
    "linux_server": ([F("host", "Host", True, "files01.example.local"), F("port", "SSH port", False, "22"),
                      F("path", "Folder to read", True, "/data/kyc")],
                     "An SSH user that can read the folder, MFA disabled. Files: Excel, CSV, PDF, Word, text and more."),
}


def supports(code: str) -> bool:
    return (code or "").strip().lower() in KIND_OF


def catalog(categories: List[dict]) -> List[dict]:
    """The inventory's catalog cut to what personal data is read from."""
    out = []
    for c in categories:
        srcs = []
        for s in c["sources"]:
            if not supports(s["code"]) or not s["enabled"]:
                continue
            fields, need = SPECS[s["code"]]
            srcs.append(dict(s, fields=fields, need=need, reader=True, network=False, login_reads=True))
        if srcs:
            out.append(dict(c, sources=srcs, cbom_field="Personal data in its tables" if c["code"] == "database"
                            else "Personal data in its files"))
    return out


# ── The filter kept on an asset ───────────────────────────────────────────────

def filter_of(details_json: Optional[str]) -> Optional[dict]:
    try:
        got = (json.loads(details_json or "{}") or {}).get(FILTER_KEY)
    except ValueError:
        return None
    return got if isinstance(got, dict) else None


def clean_filter(raw: Optional[dict]) -> dict:
    """What the form sent, as the scan takes it. ValueError with the reason."""
    from src.backend.privacy.discovery import sources as srcs
    raw = raw or {}
    if "types" in raw and not raw["types"]:
        raise ValueError("Tick at least one kind of personal data to look for.")
    try:
        return dict(srcs.Filter.of(raw).__dict__)
    except (TypeError, ValueError):
        raise ValueError("The filter has a value that is not a number.")


def with_filter(details_json: Optional[str], flt: Optional[dict]) -> Optional[str]:
    try:
        d = json.loads(details_json or "{}") or {}
    except ValueError:
        d = {}
    d.pop(FILTER_KEY, None)
    if flt:
        d[FILTER_KEY] = flt
    return json.dumps(d) if d else None


def missing(code: str, fields: dict, has_secret: bool) -> str:
    """What a DPDP asset still needs, or "". Personal data is never read without a login."""
    if not supports(code):
        return ("Personal data is read from PostgreSQL, MySQL / MariaDB, SQL Server, MongoDB or a folder on a "
                "Linux server. For anything else, upload an export as evidence.")
    if not fields.get("username") or not has_secret:
        return "Enter the user ID and password of a read-only account: personal data cannot be read without a login."
    if code == "mssql" and not fields.get("database_name"):
        return "Enter the database (SQL Server is read one database at a time)."
    if code == "linux_server" and not fields.get("path"):
        return "Enter the folder to read, e.g. /data/kyc."
    return ""


# ── Reading an asset ──────────────────────────────────────────────────────────

def source_dict(asset: dict) -> dict:
    kind = KIND_OF.get(asset.get("type") or "")
    if not kind:
        raise CollectorError("Personal data cannot be read from this type of asset.")
    database = asset.get("database") or ""
    if kind == "mongodb" and database == "admin":
        database = ""                       # a PQC asset's "Auth database": where the user is, not the data
    if kind == "mssql" and not database:
        raise CollectorError("No database is set on this asset.", "target",
                             "Edit the asset and give the database: SQL Server is read one database at a time.")
    if kind == "sftp" and not asset.get("path"):
        raise CollectorError("No folder is set on this asset.", "target", "Edit the asset and give the folder to read.")
    from src.backend.privacy.discovery import sources as srcs
    return {"kind": kind, "host": asset.get("host") or "", "port": asset.get("port") or srcs.KINDS[kind]["port"],
            "database": database, "path": asset.get("path") or "", "username": asset.get("username") or "",
            "name": asset.get("name") or ""}


def _login(asset: dict, secret: str) -> None:
    if not asset.get("username") or not secret:
        raise CollectorError("This asset has no login, and personal data cannot be read without one.", "login",
                             "Edit the asset and give a read-only user ID and its password.")


def test_connection(asset: dict, secret: str) -> str:
    from src.backend.privacy.discovery import sources as srcs
    _login(asset, secret)
    return srcs.test(source_dict(asset), secret)


def containers(asset: dict, secret: str) -> List[dict]:
    from src.backend.privacy.discovery import sources as srcs
    _login(asset, secret)
    return srcs.containers(source_dict(asset), secret)


def settings() -> Tuple[dict, int]:
    """(the personal data types, the organisation's own included; the retention period in years)."""
    from src.backend.api import privacy_discovery as pd
    from src.database.db import SessionLocal, force_master
    db = SessionLocal()
    try:
        with force_master():
            return pd._types(db), pd._retention(db)
    finally:
        db.close()


def collect(asset: dict, secret: str, progress) -> dict:
    """{"filename", "text", "records", "summary"} for one asset."""
    from src.backend.privacy.discovery import controls as ctl
    from src.backend.privacy.discovery import sources as srcs
    _login(asset, secret)
    src = source_dict(asset)
    flt = srcs.Filter.of((asset.get("details") or {}).get(FILTER_KEY))
    types, years = settings()
    res = srcs.scan(src, secret, flt, types, progress)
    findings = [dict(f, source_name=asset.get("name") or "") for f in res.findings]
    facts = [dict(f, source_name=asset.get("name") or "") for f in res.facts]
    controls = ctl.evaluate(findings, facts, years)
    if "dob" not in flt.types:              # "none found" would read as a check that was made
        for c in controls:
            if c["control"] == "DPDP-15" and c["state"] == "Not checked":
                c["summary"] = "Dates of birth were not among the personal data looked for, so children's data was not checked."
    clear = [f for f in findings if f.get("protection") == "Plain text"]
    summary = {
        "profile": PROFILE, "records": len(findings), "vulnerable": sum(1 for f in clear if f.get("high")),
        "weak": sum(1 for f in clear if not f.get("high")), "safe": len(findings) - len(clear), "info": 0,
        "controls": [{k: c[k] for k in ("control", "title", "state", "summary")} for c in controls],
        "notes": res.notes[:20], "meta": dict(res.stats),
    }
    return {"filename": f"realtime_a{asset['id']}_{slug(asset.get('name'))}_personal-data.txt",
            "text": evidence_text(asset, src, flt, types, res, findings, facts, controls, years),
            "records": records(findings, facts), "summary": summary}


# ── What the screen lists ─────────────────────────────────────────────────────

def _count(f: dict) -> str:
    n = f.get("estimated") if f.get("estimated") is not None else f.get("matched")
    out = f"about {n:,} records" if f.get("estimated") is not None else f"found {n or 0:,} times"
    if f.get("sampled"):
        out += f" ({f.get('matched')} of {f['sampled']} sampled)"
    return out


def _place(f: dict) -> str:
    return f["container"] + (f" / {f['field']}" if f.get("field") else "")


def records(findings: List[dict], facts: List[dict]) -> List[dict]:
    """The records table's rows: personal data first (sensitive in clear text on top), then the settings."""
    out = []
    for f in findings:
        clear = f.get("protection") == "Plain text"
        status = "VULNERABLE" if clear and f.get("high") else ("WEAK" if clear else "SAFE")
        what = f"{f['label']}: {_count(f)}" + (f", e.g. {f['sample']}" if f.get("sample") else "")
        if f.get("minors"):
            what += f"; {f['minors']} sampled dates of birth are of people under 18"
        out.append({"type": f.get("category") or "Personal data", "what": what, "where": _place(f), "status": status,
                    "severity": "", "word": "IN CLEAR TEXT" if clear else str(f.get("protection") or "PROTECTED").upper(),
                    "algorithms": []})
    rank = {"VULNERABLE": 0, "WEAK": 1, "SAFE": 2}
    out.sort(key=lambda r: rank[r["status"]])
    for x in facts:
        status, word = {"good": ("SAFE", "OK"), "bad": ("WEAK", "GAP")}.get(x["state"], ("INFO", "NOT KNOWN"))
        out.append({"type": "Setting", "what": f"{x['label']}: {x['value']}" + (f". {x['detail']}" if x.get("detail") else ""),
                    "where": x.get("where") or "", "status": status, "severity": "", "word": word, "algorithms": []})
    return out


# ── The evidence file ─────────────────────────────────────────────────────────

def evidence_text(asset: dict, src: dict, flt, types: Dict[str, dict], res, findings: List[dict], facts: List[dict],
                  controls: List[dict], years: int) -> str:
    where = f"{src['host']}:{src['port']}" + (f"/{src['database']}" if src["database"] else "") + \
        (f" folder {src['path']}" if src["path"] else "")
    looked = ", ".join(types[k]["label"] for k in flt.types if k in types)
    lines = ["PERSONAL DATA DISCOVERY REPORT (DPDP Act 2023)"]
    lines += header(asset, asset.get("source_label") or "", where, src["username"], PROFILE)
    lines += ["Personal data values are not in this file: samples are masked to their last four characters.", "",
              "SCOPE OF THE DISCOVERY",
              f"Looked for: {looked}. Any other kind of personal data was not looked for.",
              f"Read: {res.stats.get('containers', 0)} tables or collections, {res.stats.get('files', 0)} files, "
              f"{res.stats.get('fields', 0)} columns, up to {flt.sample_rows} rows of each (a sample, not every row)."]
    if flt.include:
        lines.append("Only these places were read: " + ", ".join(flt.include) + ".")
    if flt.exclude:
        lines.append("Left out: " + ", ".join(flt.exclude) + ".")
    lines += ["", f"PERSONAL DATA FOUND IN {asset.get('name')} ({len(findings)} places)"]
    if not findings:
        lines.append("No personal data of the kinds looked for was found in what was read.")
    order = sorted(findings, key=lambda f: (f.get("protection") != "Plain text", not f.get("high")))
    for f in order[:MAX_LINES]:
        prot = "stored in clear text (not encrypted, not masked)" if f.get("protection") == "Plain text" \
            else f"protected: {f.get('protection')}"
        line = f"- {f['label']} in {_place(f)}: {_count(f)}, {prot}."
        if f.get("sample"):
            line += f" Masked sample: {f['sample']}."
        if f.get("access"):
            line += f" Who can read it: {f['access']}."
        if f.get("oldest"):
            line += f" Oldest record: {f['oldest']}."
        lines.append(line)
    if len(order) > MAX_LINES:
        lines.append(f"- ... and {len(order) - MAX_LINES} more places (all are listed in Real-time Inventory).")
    lines += ["", "SECURITY SETTINGS READ FROM THE SOURCE"]
    lines += [f"- {x['label']}: {x['value']}" + (f". {x['detail']}" if x.get("detail") else "") +
              {"good": " [in place]", "bad": " [gap]"}.get(x["state"], " [could not be read]") for x in facts] \
        or ["- None could be read."]
    for c in controls:
        lines += ["", f"{c['control']} {c['title']} ({c['section']})",
                  f"Discovery check (rule-based): {c['state']}. {c['summary']}"]
        for title, key in (("Gap", "gaps"), ("In place", "in_place"), ("To check", "to_check")):
            lines += [f"- {title}: {x}" for x in c[key][:25]]
    lines += ["", f"Retention period used for the check: {years} years.",
              "This discovery shows what the source holds and how it is protected. It does not show policies, "
              "consent, notices or contracts."]
    if res.notes:
        lines += ["", "NOT READ OR NOTED"] + [f"- {n}" for n in res.notes[:50]]
    return "\n".join(" ".join(str(x).split()) if x else "" for x in lines) + "\n"
