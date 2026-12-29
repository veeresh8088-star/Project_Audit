# -*- coding: utf-8 -*-
"""The places personal data is read from, read-only, through the filter set before the scan.

Each kind offers three things:
    test(src, secret)                   signs in; a CollectorError says at which step it failed and what to fix
    containers(src, secret)             what it holds (tables, collections, folders) with their sizes, so the
                                        filter can be set before anything is read
    scan(src, secret, flt, types, say)  reads the filtered sample and the settings that protect it

A database is signed in to with the same code (and the same read-only session, TLS first) as the
PQC inventory's: inventory/collectors/{postgres,mysql,mssql,mongodb,ssh_host}.py. Only a sample of
each column is read (flt.sample_rows, first rows); a table's size comes from its row count.
"""
import fnmatch
import os
import posixpath
import stat
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Callable, Dict, List, Optional

from src.backend.inventory.collectors.base import CollectorError
from . import detectors as det
from . import files as fl

KINDS = {
    "postgres": {"label": "PostgreSQL", "port": 5432, "group": "Database", "fields": ["host", "port", "database", "username"]},
    "mysql": {"label": "MySQL / MariaDB", "port": 3306, "group": "Database", "fields": ["host", "port", "database", "username"]},
    "mssql": {"label": "Microsoft SQL Server", "port": 1433, "group": "Database", "fields": ["host", "port", "database", "username"]},
    "mongodb": {"label": "MongoDB", "port": 27017, "group": "Database", "fields": ["host", "port", "database", "username"]},
    "sftp": {"label": "Server folder (SSH / SFTP)", "port": 22, "group": "Files", "fields": ["host", "port", "path", "username"]},
    "folder": {"label": "Folder or mounted share on the appliance", "port": None, "group": "Files", "fields": ["path"]},
}
LOGIN = ("postgres", "mysql", "mssql", "mongodb", "sftp")

_TS_HINTS = ("created", "createdat", "createdon", "creationdate", "inserted", "insertedat", "opened", "openedon",
             "registered", "registeredon", "accountopened", "txndate", "transactiondate", "date")


TOP_FOLDER = "(top folder)"


@dataclass
class Filter:
    types: List[str] = field(default_factory=lambda: list(det.BUILTIN_KEYS))
    include: List[str] = field(default_factory=list)     # tables / collections / sub-folders, * allowed
    exclude: List[str] = field(default_factory=list)
    sample_rows: int = 1000
    max_tables: int = 500
    max_files: int = 2000
    max_file_mb: int = 50
    extensions: List[str] = field(default_factory=list)  # empty: every kind read
    ocr: bool = False

    @classmethod
    def of(cls, d: Optional[dict]) -> "Filter":
        d = d or {}
        f = cls()
        if isinstance(d.get("types"), list) and d["types"]:
            f.types = [str(x) for x in d["types"]]
        f.include = [str(x).strip() for x in (d.get("include") or []) if str(x).strip()]
        f.exclude = [str(x).strip() for x in (d.get("exclude") or []) if str(x).strip()]
        f.sample_rows = max(10, min(10000, int(d.get("sample_rows") or 1000)))
        f.max_tables = max(1, min(5000, int(d.get("max_tables") or 500)))
        f.max_files = max(1, min(50000, int(d.get("max_files") or 2000)))
        f.max_file_mb = max(1, min(500, int(d.get("max_file_mb") or 50)))
        f.extensions = [("." + str(x).strip().lower().lstrip(".")) for x in (d.get("extensions") or []) if str(x).strip()]
        f.ocr = bool(d.get("ocr"))
        return f

    def wanted(self, name: str) -> bool:
        low = name.lower()
        short = low.split(".")[-1]
        def hit(p):
            p = p.lower()
            if p == TOP_FOLDER:                 # the files that lie in no sub-folder, as the list calls them
                return "/" not in low
            if low == p:
                return True
            p = p.replace("[", "[[]")           # a name's own bracket: only * and ? are wildcards here
            return fnmatch.fnmatch(low, p) or fnmatch.fnmatch(short, p) or low.startswith(p.rstrip("/*") + "/")
        if self.include and not any(hit(p) for p in self.include):
            return False
        return not any(hit(p) for p in self.exclude)


@dataclass
class Result:
    findings: List[dict] = field(default_factory=list)
    facts: List[dict] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    stats: Dict[str, int] = field(default_factory=lambda: {"containers": 0, "fields": 0, "files": 0, "skipped": 0})


def fact(key: str, label: str, value: str, state: str, where: str = "", detail: str = "") -> dict:
    """A setting that protects (or fails to protect) the data. state: good | bad | unknown."""
    return {"key": key, "label": label, "value": value, "state": state, "where": where, "detail": detail}


def _finding(r: Result, container: str, fld: str, kind: str, hit: dict, rows: Optional[int], **extra) -> dict:
    est = None
    if rows is not None and hit.get("sampled"):
        est = int(round(rows * min(1.0, hit["matched"] / hit["sampled"])))
    f = dict(hit, container=container, field=fld, kind=kind, rows=rows, estimated=est,
             access="", oldest="", note="")
    f.update(extra)
    r.findings.append(f)
    return f


def _say(say: Optional[Callable], pct: int, msg: str):
    if say:
        say(pct, msg)


# ── shared: a table's sampled columns judged ─────────────────────────────────
def _judge_table(r: Result, container: str, cols: List[str], rows_sampled: List[tuple], total: Optional[int],
                 types: Dict[str, dict], flt: Filter, col_meta: Optional[Dict[str, dict]] = None) -> List[dict]:
    got = []
    meta = col_meta or {}
    for i, c in enumerate(cols):
        values = [row[i] for row in rows_sampled]
        r.stats["fields"] += 1
        m = meta.get(c) or {}
        for hit in det.classify_column(c, values, types, flt.types):
            if m.get("protection"):             # the database's own setting says how it is protected
                hit["protection"] = m["protection"]
            got.append(_finding(r, container, c, "Structured", hit, total))
        if m.get("protection") and not any(g["field"] == c for g in got):
            named = [k for k in flt.types if k in types and det.hint_matches(types[k], c)]
            if named:
                t = types[named[0]]
                got.append(_finding(r, container, c, "Structured",
                                    {"type": named[0], "label": t["label"], "category": t.get("category", ""),
                                     "high": bool(t.get("high")), "method": "column name", "matched": len(values),
                                     "sampled": len(values), "confidence": "Medium", "protection": m["protection"],
                                     "sample": "", "minors": 0}, total))
    return got


def _ts_column(cols: List[str], col_types: Dict[str, str]) -> Optional[str]:
    best = None
    for c in cols:
        t = (col_types.get(c) or "").lower()
        if not any(x in t for x in ("date", "time")):
            continue
        n = det._norm(c)
        if n in ("dob", "dateofbirth", "birthdate") or "birth" in n:
            continue
        if n in _TS_HINTS or any(n.startswith(h) for h in _TS_HINTS[:-1]):
            return c
        best = best or c
    return best


def _day(v) -> str:
    d = det.as_date(v) if v is not None else None
    return d.isoformat() if d else ""


# ── PostgreSQL ───────────────────────────────────────────────────────────────
_PG_SKIP = ("boolean", "uuid", "interval", "point", "line", "polygon", "box", "circle", "tsvector", "oid", "xml")


def _pg(src, secret):
    from src.backend.inventory.collectors import postgres
    return postgres._connect(src, secret)


def _pg_tables(cur) -> List[dict]:
    cur.execute("""SELECT n.nspname, c.relname, c.reltuples::bigint, has_table_privilege(c.oid, 'SELECT'), c.oid
                   FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                   WHERE c.relkind IN ('r', 'p', 'm') AND n.nspname NOT IN ('pg_catalog', 'information_schema')
                     AND n.nspname NOT LIKE 'pg_toast%%' ORDER BY 1, 2""")
    return [{"name": f"{s}.{t}", "schema": s, "table": t, "rows": int(n) if n and n > 0 else None,
             "readable": bool(ok), "oid": oid} for s, t, n, ok, oid in cur.fetchall()]


def _pg_test(src, secret) -> str:
    conn = _pg(src, secret)
    try:
        cur = conn.cursor()
        tables = _pg_tables(cur)
        readable = sum(t["readable"] for t in tables)
        return f"Signed in to {src.get('database') or 'postgres'}: {len(tables)} tables, {readable} readable by this account."
    finally:
        conn.close()


def _pg_containers(src, secret) -> List[dict]:
    conn = _pg(src, secret)
    try:
        return [{k: t[k] for k in ("name", "rows", "readable")} for t in _pg_tables(conn.cursor())]
    finally:
        conn.close()


def _pg_scan(src, secret, flt: Filter, types, say) -> Result:
    from psycopg2 import sql
    r = Result()
    conn = _pg(src, secret)
    try:
        cur = conn.cursor()
        cur.execute("SET statement_timeout = '30s'")
        # Protection of the server and the connection.
        try:
            cur.execute("SELECT ssl, version, cipher FROM pg_stat_ssl WHERE pid = pg_backend_pid()")
            ssl_on, ver, cipher = cur.fetchone() or (False, None, None)
            r.facts.append(fact("tls", "Connection encrypted (TLS)", f"{ver} {cipher}" if ssl_on else "No",
                                "good" if ssl_on and ver in ("TLSv1.2", "TLSv1.3") else "bad"))
        except Exception:
            conn.rollback() if not conn.autocommit else None
            r.facts.append(fact("tls", "Connection encrypted (TLS)", "Not readable", "unknown"))
        cur.execute("SELECT extname FROM pg_extension")
        ext = {x for (x,) in cur.fetchall()}
        r.facts.append(fact("at_rest", "Encryption at rest", "Not visible from the database", "unknown",
                            detail="PostgreSQL has no built-in encryption of its files: check the disk or volume "
                                   "encryption of the server" + ("; pgcrypto is installed for column encryption"
                                                                 if "pgcrypto" in ext else "")))
        cur.execute("SELECT current_setting('log_statement'), current_setting('log_connections')")
        log_stmt, log_conn = cur.fetchone()
        audited = "pgaudit" in ext or log_stmt in ("all", "mod")
        r.facts.append(fact("audit_log", "Access logging", "pgaudit" if "pgaudit" in ext else
                            f"log_statement = {log_stmt}, log_connections = {log_conn}", "good" if audited else "bad",
                            detail="" if audited else "Reads of personal data are not logged (no pgaudit, log_statement "
                                                      "is not 'all')."))

        tables = [t for t in _pg_tables(cur) if flt.wanted(t["name"])]
        if len(tables) > flt.max_tables:
            r.notes.append(f"{len(tables)} tables match the filter; the first {flt.max_tables} were read.")
            tables = tables[:flt.max_tables]
        cur.execute("""SELECT table_schema, table_name, column_name, data_type FROM information_schema.columns
                       WHERE table_schema NOT IN ('pg_catalog', 'information_schema') ORDER BY ordinal_position""")
        cols: Dict[str, List[tuple]] = {}
        for s, t, c, dt in cur.fetchall():
            cols.setdefault(f"{s}.{t}", []).append((c, dt))
        for i, t in enumerate(tables):
            _say(say, 10 + int(80 * i / max(1, len(tables))), f"Reading {t['name']}")
            if not t["readable"]:
                r.notes.append(f"{t['name']}: this account may not read it (GRANT SELECT to read it).")
                r.stats["skipped"] += 1
                continue
            cs = [(c, dt) for c, dt in cols.get(t["name"], []) if not any(x in dt for x in _PG_SKIP)]
            if not cs:
                continue
            r.stats["containers"] += 1
            names = [c for c, _ in cs]
            q = sql.SQL("SELECT {} FROM {}.{} LIMIT %s").format(
                sql.SQL(", ").join(sql.SQL("{}::text").format(sql.Identifier(c)) if "json" in dt or "[]" in dt
                                   or dt == "ARRAY" else sql.Identifier(c) for c, dt in cs),
                sql.Identifier(t["schema"]), sql.Identifier(t["table"]))
            try:
                cur.execute(q, (flt.sample_rows,))
                rows = cur.fetchall()
            except Exception as exc:
                r.notes.append(f"{t['name']}: not read ({str(exc).splitlines()[0][:120]}).")
                continue
            rows = [tuple(bytes(v) if isinstance(v, memoryview) else v for v in row) for row in rows]
            total = t["rows"]
            if total is None or total < 200000:
                try:
                    cur.execute(sql.SQL("SELECT count(*) FROM {}.{}").format(sql.Identifier(t["schema"]),
                                                                              sql.Identifier(t["table"])))
                    total = cur.fetchone()[0]
                except Exception:
                    pass
            got = _judge_table(r, t["name"], names, rows, total, types, flt)
            if not got:
                continue
            # Who may read it, and how old its oldest record is.
            try:
                cur.execute("""SELECT pg_get_userbyid(c.relowner),
                                      COALESCE((SELECT string_agg(DISTINCT CASE WHEN a.grantee = 0 THEN 'PUBLIC'
                                                ELSE pg_get_userbyid(a.grantee) END, ', ')
                                                FROM aclexplode(c.relacl) a WHERE a.privilege_type = 'SELECT'), '')
                               FROM pg_class c WHERE c.oid = %s""", (t["oid"],))
                owner, readers = cur.fetchone()
                who = ", ".join(x for x in dict.fromkeys([owner] + [x.strip() for x in readers.split(",") if x.strip()]))
                for g in got:
                    g["access"] = who + " (and superusers)"
                    g["public"] = "PUBLIC" in readers
            except Exception:
                pass
            ts = _ts_column(names, dict(cs))
            if ts:
                try:
                    cur.execute(sql.SQL("SELECT min({}) FROM {}.{}").format(sql.Identifier(ts), sql.Identifier(t["schema"]),
                                                                            sql.Identifier(t["table"])))
                    oldest = _day(cur.fetchone()[0])
                    for g in got:
                        g["oldest"], g["oldest_from"] = oldest, ts
                except Exception:
                    pass
    finally:
        conn.close()
    return r


# ── MySQL / MariaDB ──────────────────────────────────────────────────────────
_MY_SYS = ("mysql", "information_schema", "performance_schema", "sys")
_MY_SKIP = ("geometry", "point", "linestring", "polygon", "bit", "enum", "set", "year")


def _my(src, secret):
    from src.backend.inventory.collectors import mysql
    return mysql._connect(src, secret)


def _myq(name: str) -> str:
    return "`" + str(name).replace("`", "``") + "`"


def _my_tables(cur, src) -> List[dict]:
    args = ()
    where = "TABLE_SCHEMA NOT IN ('mysql', 'information_schema', 'performance_schema', 'sys')"
    if src.get("database"):
        where, args = "TABLE_SCHEMA = %s", (src["database"],)
    cur.execute(f"SELECT TABLE_SCHEMA, TABLE_NAME, TABLE_ROWS, CREATE_OPTIONS FROM information_schema.TABLES "
                f"WHERE TABLE_TYPE = 'BASE TABLE' AND {where} ORDER BY 1, 2", args)
    return [{"name": f"{s}.{t}", "schema": s, "table": t, "rows": int(n) if n is not None else None,
             "readable": True, "encrypted": "encryption=\"y\"" in (o or "").lower().replace("'", "\"")}
            for s, t, n, o in cur.fetchall()]


def _my_test(src, secret) -> str:
    conn = _my(src, secret)
    try:
        cur = conn.cursor()
        tables = _my_tables(cur, src)
        return f"Signed in: {len(tables)} tables visible to this account."
    finally:
        conn.close()


def _my_containers(src, secret) -> List[dict]:
    conn = _my(src, secret)
    try:
        return [{k: t[k] for k in ("name", "rows", "readable")} for t in _my_tables(conn.cursor(), src)]
    finally:
        conn.close()


def _my_scan(src, secret, flt: Filter, types, say) -> Result:
    r = Result()
    conn = _my(src, secret)
    try:
        cur = conn.cursor()
        for q in ("SET SESSION MAX_EXECUTION_TIME = 30000", "SET SESSION max_statement_time = 30"):
            try:
                cur.execute(q)
            except Exception:
                pass
        cur.execute("SHOW SESSION STATUS LIKE 'Ssl_version'")
        ver = (cur.fetchone() or ("", ""))[1]
        cur.execute("SHOW SESSION STATUS LIKE 'Ssl_cipher'")
        cipher = (cur.fetchone() or ("", ""))[1]
        r.facts.append(fact("tls", "Connection encrypted (TLS)", f"{ver} {cipher}".strip() or "No",
                            "good" if ver in ("TLSv1.2", "TLSv1.3") else "bad"))
        cur.execute("SHOW VARIABLES WHERE Variable_name IN ('innodb_encrypt_tables', 'default_table_encryption', "
                    "'general_log', 'version', 'version_comment')")
        var = {k: v for k, v in cur.fetchall()}
        cur.execute("SHOW PLUGINS")
        plugins = {row[0].lower() for row in cur.fetchall() if str(row[1]).upper() == "ACTIVE"}
        audit = any("audit" in p for p in plugins)
        r.facts.append(fact("audit_log", "Access logging", "audit plugin" if audit else
                            f"no audit plugin (general_log = {var.get('general_log', '?')})",
                            "good" if audit or var.get("general_log") == "ON" else "bad"))
        tables = [t for t in _my_tables(cur, src) if flt.wanted(t["name"])]
        if len(tables) > flt.max_tables:
            r.notes.append(f"{len(tables)} tables match the filter; the first {flt.max_tables} were read.")
            tables = tables[:flt.max_tables]
        enc_default = str(var.get("innodb_encrypt_tables", var.get("default_table_encryption", ""))).upper() in ("ON", "FORCE")
        enc_tables = sum(1 for t in tables if t["encrypted"] or enc_default)
        r.facts.append(fact("at_rest", "Encryption at rest (InnoDB)",
                            f"{enc_tables} of {len(tables)} tables encrypted", "good" if tables and enc_tables == len(tables)
                            else ("bad" if tables else "unknown"),
                            detail="" if enc_tables == len(tables) else "Tables without ENCRYPTION='Y' are stored in clear "
                                                                        "on disk (unless the disk itself is encrypted)."))
        # Who holds SELECT: readable only with SELECT on the mysql schema.
        grants: Dict[str, List[str]] = {}
        try:
            cur.execute("SELECT CONCAT(User, '@', Host) FROM mysql.user WHERE Select_priv = 'Y'")
            everyone = [x for (x,) in cur.fetchall()]
            cur.execute("SELECT Db, CONCAT(User, '@', Host) FROM mysql.db WHERE Select_priv = 'Y'")
            for d, u in cur.fetchall():
                grants.setdefault(("db", d), []).append(u)
            cur.execute("SELECT Db, Table_name, CONCAT(User, '@', Host) FROM mysql.tables_priv "
                        "WHERE FIND_IN_SET('Select', Table_priv)")
            for d, tn, u in cur.fetchall():
                grants.setdefault(("t", d, tn), []).append(u)
        except Exception:
            everyone = None
            r.notes.append("Who may read each table was not checked: the account needs SELECT on mysql.user, "
                           "mysql.db and mysql.tables_priv.")
        cur.execute("SELECT TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME, DATA_TYPE FROM information_schema.COLUMNS "
                    "WHERE TABLE_SCHEMA NOT IN ('mysql', 'information_schema', 'performance_schema', 'sys') "
                    "ORDER BY TABLE_SCHEMA, TABLE_NAME, ORDINAL_POSITION")
        cols: Dict[str, List[tuple]] = {}
        for s, t, c, dt in cur.fetchall():
            cols.setdefault(f"{s}.{t}", []).append((c, str(dt)))
        for i, t in enumerate(tables):
            _say(say, 10 + int(80 * i / max(1, len(tables))), f"Reading {t['name']}")
            cs = [(c, dt) for c, dt in cols.get(t["name"], []) if dt.lower() not in _MY_SKIP]
            if not cs:
                continue
            names = [c for c, _ in cs]
            try:
                cur.execute(f"SELECT {', '.join(_myq(c) for c in names)} FROM {_myq(t['schema'])}.{_myq(t['table'])} "
                            f"LIMIT %s", (flt.sample_rows,))
                rows = cur.fetchall()
            except Exception as exc:
                r.notes.append(f"{t['name']}: not read ({str(exc)[:120]}).")
                r.stats["skipped"] += 1
                continue
            r.stats["containers"] += 1
            total = t["rows"]
            if total is None or total < 200000:
                try:
                    cur.execute(f"SELECT COUNT(*) FROM {_myq(t['schema'])}.{_myq(t['table'])}")
                    total = cur.fetchone()[0]
                except Exception:
                    pass
            got = _judge_table(r, t["name"], names, list(rows), total, types, flt)
            if not got:
                continue
            for g in got:
                g["encrypted_at_rest"] = bool(t["encrypted"] or enc_default)
                if everyone is not None:
                    who = list(dict.fromkeys(everyone + grants.get(("db", t["schema"]), [])
                                             + grants.get(("t", t["schema"], t["table"]), [])))
                    g["access"] = ", ".join(who)
            ts = _ts_column(names, dict(cs))
            if ts:
                try:
                    cur.execute(f"SELECT MIN({_myq(ts)}) FROM {_myq(t['schema'])}.{_myq(t['table'])}")
                    oldest = _day(cur.fetchone()[0])
                    for g in got:
                        g["oldest"], g["oldest_from"] = oldest, ts
                except Exception:
                    pass
    finally:
        conn.close()
    return r


# ── Microsoft SQL Server ─────────────────────────────────────────────────────
_MS_SKIP = ("bit", "uniqueidentifier", "timestamp", "rowversion", "geography", "geometry", "hierarchyid", "sql_variant",
            "image", "xml")


def _ms(src, secret):
    from src.backend.inventory.collectors import mssql
    return mssql._connect(src, secret)


def _msq(name: str) -> str:
    return "[" + str(name).replace("]", "]]") + "]"


def _ms_tables(cur) -> List[dict]:
    cur.execute("""SELECT s.name, t.name, SUM(p.rows), t.object_id FROM sys.tables t
                   JOIN sys.schemas s ON s.schema_id = t.schema_id
                   JOIN sys.partitions p ON p.object_id = t.object_id AND p.index_id IN (0, 1)
                   WHERE t.is_ms_shipped = 0 GROUP BY s.name, t.name, t.object_id ORDER BY 1, 2""")
    return [{"name": f"{s}.{t}", "schema": s, "table": t, "rows": int(n or 0), "readable": True, "oid": oid}
            for s, t, n, oid in cur.fetchall()]


def _ms_test(src, secret) -> str:
    conn = _ms(src, secret)
    try:
        cur = conn.cursor()
        cur.execute("SELECT DB_NAME()")
        db = cur.fetchone()[0]
        tables = _ms_tables(cur)
        return f"Signed in to {db}: {len(tables)} tables visible to this account."
    finally:
        conn.close()


def _ms_containers(src, secret) -> List[dict]:
    conn = _ms(src, secret)
    try:
        return [{k: t[k] for k in ("name", "rows", "readable")} for t in _ms_tables(conn.cursor())]
    finally:
        conn.close()


def _ms_scan(src, secret, flt: Filter, types, say) -> Result:
    r = Result()
    conn = _ms(src, secret)
    try:
        cur = conn.cursor()
        cur.execute("SELECT DB_NAME(), is_encrypted FROM sys.databases WHERE name = DB_NAME()")
        db, tde = cur.fetchone()
        r.facts.append(fact("at_rest", "Encryption at rest (TDE)", "On" if tde else "Off", "good" if tde else "bad",
                            where=db, detail="" if tde else "Transparent Data Encryption is off: the database files "
                                                            "and backups hold the data in clear."))
        try:
            cur.execute("SELECT encrypt_option, protocol_version FROM sys.dm_exec_connections WHERE session_id = @@SPID")
            enc = (cur.fetchone() or ("",))[0]
            r.facts.append(fact("tls", "Connection encrypted (TLS)", "Yes" if str(enc).upper() == "TRUE" else "No",
                                "good" if str(enc).upper() == "TRUE" else "bad"))
        except Exception:
            r.facts.append(fact("tls", "Connection encrypted (TLS)", "Yes (the appliance requires it)", "good",
                                detail="Read from the connection settings: the account may not read "
                                       "sys.dm_exec_connections (VIEW SERVER STATE)."))
        try:
            # Without VIEW SERVER STATE the audits are hidden (no rows, no error): "none" would be a guess.
            cur.execute("SELECT HAS_PERMS_BY_NAME(NULL, NULL, 'VIEW SERVER STATE')")
            if not (cur.fetchone() or (0,))[0]:
                raise PermissionError
            cur.execute("SELECT name, is_state_enabled FROM sys.server_audits")
            audits = cur.fetchall()
            on = [a for a, en in audits if en]
            r.facts.append(fact("audit_log", "Access logging (SQL Server Audit)", ", ".join(on) if on else "No audit running",
                                "good" if on else "bad"))
        except Exception:
            r.facts.append(fact("audit_log", "Access logging (SQL Server Audit)", "Not readable", "unknown",
                                detail="The account may not read sys.server_audits (needs VIEW SERVER STATE or "
                                       "CONTROL SERVER)."))
        meta: Dict[str, Dict[str, dict]] = {}
        coltypes: Dict[str, List[tuple]] = {}
        cur.execute("""SELECT s.name, t.name, c.name, ty.name, c.encryption_type_desc, c.is_masked
                       FROM sys.columns c JOIN sys.tables t ON t.object_id = c.object_id
                       JOIN sys.schemas s ON s.schema_id = t.schema_id
                       JOIN sys.types ty ON ty.user_type_id = c.user_type_id
                       WHERE t.is_ms_shipped = 0 ORDER BY s.name, t.name, c.column_id""")
        for s, t, c, ty, enc, masked in cur.fetchall():
            name = f"{s}.{t}"
            coltypes.setdefault(name, []).append((c, ty))
            if enc:
                meta.setdefault(name, {})[c] = {"protection": f"Encrypted (Always Encrypted, {enc.lower()})"}
            elif masked:
                meta.setdefault(name, {})[c] = {"protection": "Masked (Dynamic Data Masking)"}
        try:
            cur.execute("""SELECT COUNT(*) FROM sys.database_role_members rm
                           JOIN sys.database_principals r ON r.principal_id = rm.role_principal_id
                           WHERE r.name = 'db_datareader'""")
            readers_all = cur.fetchone()[0]
        except Exception:
            readers_all = None
        tables = [t for t in _ms_tables(cur) if flt.wanted(t["name"])]
        if len(tables) > flt.max_tables:
            r.notes.append(f"{len(tables)} tables match the filter; the first {flt.max_tables} were read.")
            tables = tables[:flt.max_tables]
        for i, t in enumerate(tables):
            _say(say, 10 + int(80 * i / max(1, len(tables))), f"Reading {t['name']}")
            cs = [(c, ty) for c, ty in coltypes.get(t["name"], []) if ty.lower() not in _MS_SKIP]
            if not cs:
                continue
            names = [c for c, _ in cs]
            try:
                cur.execute(f"SELECT TOP {int(flt.sample_rows)} {', '.join(_msq(c) for c in names)} "
                            f"FROM {_msq(t['schema'])}.{_msq(t['table'])}")
                rows = cur.fetchall()
            except Exception as exc:
                r.notes.append(f"{t['name']}: not read ({str(exc)[:120]}).")
                r.stats["skipped"] += 1
                continue
            r.stats["containers"] += 1
            got = _judge_table(r, t["name"], names, list(rows), t["rows"], types, flt, meta.get(t["name"]))
            if not got:
                continue
            try:
                cur.execute("""SELECT DISTINCT pr.name FROM sys.database_permissions pe
                               JOIN sys.database_principals pr ON pr.principal_id = pe.grantee_principal_id
                               WHERE pe.permission_name = 'SELECT' AND pe.state IN ('G', 'W')
                                 AND ((pe.class = 1 AND pe.major_id = %s) OR (pe.class = 3 AND pe.major_id = SCHEMA_ID(%s))
                                      OR pe.class = 0)""", (t["oid"], t["schema"]))
                who = [x for (x,) in cur.fetchall()]
                text = ", ".join(who + (["db_datareader members (%d)" % readers_all] if readers_all else []))
                for g in got:
                    g["access"] = (text + ", " if text else "") + "db_owner and sysadmin"
                    g["public"] = "public" in [w.lower() for w in who]
                    g["encrypted_at_rest"] = bool(tde)
            except Exception:
                pass
            ts = _ts_column(names, dict(cs))
            if ts:
                try:
                    cur.execute(f"SELECT MIN({_msq(ts)}) FROM {_msq(t['schema'])}.{_msq(t['table'])}")
                    oldest = _day(cur.fetchone()[0])
                    for g in got:
                        g["oldest"], g["oldest_from"] = oldest, ts
                except Exception:
                    pass
    finally:
        conn.close()
    return r


# ── MongoDB ──────────────────────────────────────────────────────────────────
_MG_SYS = ("admin", "local", "config")


def _mg(src, secret):
    from src.backend.inventory.collectors import mongodb
    return mongodb._connect(dict(src, database=src.get("auth_db") or "admin"), secret)


def _mg_dbs(client, src) -> List[str]:
    if src.get("database"):
        return [src["database"]]
    try:
        return [d for d in client.list_database_names() if d not in _MG_SYS]
    except Exception as exc:
        raise CollectorError(f"Signed in, but this account may not list the databases: {str(exc)[:120]}", "access",
                             "Give the database name, or grant the account listDatabases.") from exc


def _mg_colls(client, src) -> List[dict]:
    out = []
    for d in _mg_dbs(client, src):
        for c in client[d].list_collection_names():
            if c.startswith("system."):
                continue
            try:
                n = client[d][c].estimated_document_count()
            except Exception:
                n = None
            out.append({"name": f"{d}.{c}", "db": d, "coll": c, "rows": n, "readable": True})
    return sorted(out, key=lambda x: x["name"])


def _mg_test(src, secret) -> str:
    client, tls = _mg(src, secret)
    try:
        colls = _mg_colls(client, src)
        return f"Signed in{' over TLS' if tls else ''}: {len(colls)} collections visible to this account."
    finally:
        client.close()


def _mg_containers(src, secret) -> List[dict]:
    client, _ = _mg(src, secret)
    try:
        return [{k: c[k] for k in ("name", "rows", "readable")} for c in _mg_colls(client, src)]
    finally:
        client.close()


def _mg_scan(src, secret, flt: Filter, types, say) -> Result:
    r = Result()
    client, tls = _mg(src, secret)
    try:
        r.facts.append(fact("tls", "Connection encrypted (TLS)", "Yes" if tls else "No", "good" if tls else "bad"))
        try:
            parsed = client.admin.command("getCmdLineOpts").get("parsed", {})
            sec = parsed.get("security", {}) or {}
            enc = bool(sec.get("enableEncryption"))
            r.facts.append(fact("at_rest", "Encryption at rest", "On" if enc else "Off", "good" if enc else "bad",
                                detail="" if enc else "security.enableEncryption is off (MongoDB Enterprise feature); "
                                                      "check disk encryption otherwise."))
            audit = bool(parsed.get("auditLog"))
            r.facts.append(fact("audit_log", "Access logging", "auditLog on" if audit else "No audit log",
                                "good" if audit else "bad"))
        except Exception:
            r.facts.append(fact("at_rest", "Encryption at rest", "Not readable", "unknown",
                                detail="The account may not run getCmdLineOpts (clusterMonitor role)."))
        colls = [c for c in _mg_colls(client, src) if flt.wanted(c["name"])]
        if len(colls) > flt.max_tables:
            r.notes.append(f"{len(colls)} collections match the filter; the first {flt.max_tables} were read.")
            colls = colls[:flt.max_tables]
        users: Dict[str, str] = {}
        for i, c in enumerate(colls):
            _say(say, 10 + int(80 * i / max(1, len(colls))), f"Reading {c['name']}")
            fields: Dict[str, list] = {}
            try:
                for doc in client[c["db"]][c["coll"]].find({}, limit=flt.sample_rows):
                    doc.pop("_id", None)
                    fl._flatten(doc, "", fields, flt.sample_rows)
            except Exception as exc:
                r.notes.append(f"{c['name']}: not read ({str(exc)[:120]}).")
                r.stats["skipped"] += 1
                continue
            r.stats["containers"] += 1
            names = list(fields)
            n = max((len(v) for v in fields.values()), default=0)
            rows = [tuple(fields[k][j] if j < len(fields[k]) else None for k in names) for j in range(n)]
            got = _judge_table(r, c["name"], names, rows, c["rows"], types, flt)
            for g in got:
                g["kind"] = "Semi-structured"
            if got and c["db"] not in users:
                try:
                    info = client[c["db"]].command("usersInfo")
                    users[c["db"]] = ", ".join(u["user"] for u in info.get("users", []))
                except Exception:
                    users[c["db"]] = ""
                    r.notes.append(f"Who may read {c['db']} was not checked: the account needs the viewUser action "
                                   f"(e.g. the userAdmin role) on it.")
            for g in got:
                g["access"] = users.get(c["db"], "")
    finally:
        client.close()
    return r


# ── files: a server folder over SSH, or a folder / mounted share on the appliance ──
class _Local:
    def __init__(self, root: str):
        self.root = root

    def walk(self):
        for d, subdirs, names in os.walk(self.root):
            subdirs.sort()
            for n in sorted(names):
                p = os.path.join(d, n)
                try:
                    st = os.stat(p)
                except OSError:
                    continue
                yield os.path.relpath(p, self.root).replace("\\", "/"), st.st_size, st.st_mtime, st.st_mode

    def read(self, rel: str) -> bytes:
        with open(os.path.join(self.root, rel), "rb") as f:
            return f.read()

    def close(self):
        pass


class _Sftp:
    def __init__(self, src, secret):
        from src.backend.inventory.collectors import ssh_host
        self.ssh = ssh_host.connect(src, secret, int(src.get("port") or 22))
        try:
            self.sftp = self.ssh.open_sftp()
        except Exception as exc:
            self.ssh.close()
            raise CollectorError(f"Signed in, but the server does not offer SFTP: {exc}", "access",
                                 "Ask the administrator to enable the SFTP subsystem in sshd_config.") from exc
        self.root = src.get("path") or "."
        try:
            self.sftp.stat(self.root)
        except IOError as exc:
            self.close()
            raise CollectorError(f"Signed in, but the folder '{self.root}' does not exist or this account cannot open "
                                 f"it.", "target", "Check the path, or give the account read access to it.") from exc

    def walk(self):
        stack = [self.root]
        while stack:
            d = stack.pop(0)
            try:
                entries = sorted(self.sftp.listdir_attr(d), key=lambda e: e.filename)
            except IOError:
                continue
            for e in entries:
                p = posixpath.join(d, e.filename)
                if stat.S_ISDIR(e.st_mode or 0):
                    stack.append(p)
                elif stat.S_ISREG(e.st_mode or 0):
                    yield posixpath.relpath(p, self.root), e.st_size or 0, e.st_mtime or 0, e.st_mode or 0

    def read(self, rel: str) -> bytes:
        with self.sftp.open(posixpath.join(self.root, rel), "rb") as f:
            return f.read()

    def close(self):
        try:
            self.sftp.close()
        finally:
            self.ssh.close()


def _fs(src, secret):
    if src.get("kind") == "sftp":
        return _Sftp(src, secret)
    root = (src.get("path") or "").strip()
    if not root:
        raise CollectorError("Give the folder's path.", "target")
    if not os.path.isdir(root):
        raise CollectorError(f"The folder '{root}' does not exist on the appliance or cannot be opened.", "target",
                             "Check the path. A network share must be mounted on the appliance first "
                             "(or use 'Server folder (SSH / SFTP)' with a login).")
    return _Local(root)


def _fs_test(src, secret) -> str:
    fs = _fs(src, secret)
    try:
        n = 0
        for _ in fs.walk():
            n += 1
            if n >= 5000:
                break
        return f"Opened {src.get('path')}: {n if n < 5000 else '5000+'} files."
    finally:
        fs.close()


def _fs_containers(src, secret) -> List[dict]:
    fs = _fs(src, secret)
    try:
        folders: Dict[str, int] = {}
        for i, (rel, _size, _m, _mode) in enumerate(fs.walk()):
            top = rel.split("/")[0] if "/" in rel else TOP_FOLDER
            folders[top] = folders.get(top, 0) + 1
            if i >= 20000:
                break
        return [{"name": k, "rows": v, "readable": True} for k, v in sorted(folders.items())]
    finally:
        fs.close()


def _fs_scan(src, secret, flt: Filter, types, say) -> Result:
    r = Result()
    fs = _fs(src, secret)
    try:
        listing = []
        for rel, size, mtime, mode in fs.walk():
            ext = os.path.splitext(rel.lower())[1]
            if ext not in fl.SUPPORTED or (flt.extensions and ext not in flt.extensions):
                continue
            if not flt.wanted(rel):
                continue
            listing.append((rel, size, mtime, mode))
        if len(listing) > flt.max_files:
            r.notes.append(f"{len(listing)} files match the filter; the first {flt.max_files} were read.")
            listing = listing[:flt.max_files]
        protected, world, plain_pii_files = 0, 0, 0
        for i, (rel, size, mtime, mode) in enumerate(listing):
            _say(say, 5 + int(90 * i / max(1, len(listing))), f"Reading {rel}")
            if size > flt.max_file_mb * 1024 * 1024:
                r.notes.append(f"{rel}: larger than {flt.max_file_mb} MB, not read.")
                r.stats["skipped"] += 1
                continue
            try:
                got = fl.read(rel, fs.read(rel), flt.sample_rows, flt.ocr)
            except (fl.Unreadable, OSError, IOError) as exc:
                r.notes.append(f"{rel}: not read ({exc}).")
                r.stats["skipped"] += 1
                continue
            r.stats["files"] += 1
            if got["note"]:
                r.notes.append(f"{rel}: {got['note']}.")
            if got["protection"]:
                protected += 1
                continue
            found = []
            for part in got["parts"]:
                container = rel + (f" ({part['label']})" if part["label"] and "fields" in part else "")
                if "fields" in part:
                    names = list(part["fields"])
                    n = max((len(v) for v in part["fields"].values()), default=0)
                    rows = [tuple(part["fields"][k][j] if j < len(part["fields"][k]) else None for k in names)
                            for j in range(n)]
                    hits = _judge_table(r, container, names, rows, part.get("rows") or got["rows"] or n, types, flt)
                    for h in hits:
                        h["kind"] = got["kind"]
                    found += hits
                else:
                    for k, hit in det.scan_text(part["text"], types, flt.types).items():
                        t = types[k]
                        where = part["label"] or (("line " + ", ".join(str(x) for x in hit["lines"][:3]))
                                                  if hit["lines"] else "")
                        found.append(_finding(r, rel, where, got["kind"],
                                              {"type": k, "label": t["label"], "category": t.get("category", ""),
                                               "high": bool(t.get("high")), "method": "in text",
                                               "matched": hit["count"], "sampled": None,
                                               "confidence": "Likely" if k == "health" else
                                               ("High" if t.get("strong") else "Medium"),
                                               "protection": "Plain text", "sample": hit["sample"], "minors": 0},
                                              None))
            if found:
                plain_pii_files += 1
                day = datetime.fromtimestamp(mtime).date().isoformat() if mtime else ""
                open_to_all = bool(mode & stat.S_IROTH) if os.name != "nt" or src.get("kind") == "sftp" else None
                if open_to_all:
                    world += 1
                for h in found:
                    h["oldest"], h["oldest_from"] = day, "file modified"
                    if open_to_all is not None:
                        h["access"] = "everyone on the server (file readable by all)" if open_to_all else "owner / group"
                        h["public"] = open_to_all
        r.facts.append(fact("at_rest", "Files protected at rest",
                            f"{protected} password-protected; {plain_pii_files} with personal data in clear",
                            "good" if plain_pii_files == 0 else "bad",
                            detail="" if plain_pii_files == 0 else "Files holding personal data are stored unencrypted "
                                                                    "(unless the disk itself is encrypted)."))
        if os.name != "nt" or src.get("kind") == "sftp":
            r.facts.append(fact("access", "File permissions",
                                f"{world} files with personal data readable by every user" if world else
                                "Files with personal data are not readable by every user",
                                "bad" if world else "good"))
    finally:
        fs.close()
    return r


_IMPL = {
    "postgres": (_pg_test, _pg_containers, _pg_scan),
    "mysql": (_my_test, _my_containers, _my_scan),
    "mssql": (_ms_test, _ms_containers, _ms_scan),
    "mongodb": (_mg_test, _mg_containers, _mg_scan),
    "sftp": (_fs_test, _fs_containers, _fs_scan),
    "folder": (_fs_test, _fs_containers, _fs_scan),
}


def test(src: dict, secret: str) -> str:
    return _IMPL[src["kind"]][0](src, secret)


def containers(src: dict, secret: str) -> List[dict]:
    return _IMPL[src["kind"]][1](src, secret)


def scan(src: dict, secret: str, flt: Filter, types: Dict[str, dict], say=None) -> Result:
    return _IMPL[src["kind"]][2](src, secret, flt, types, say)
