"""Many assets at once: the Excel template, reading a filled one, and what each row is.

The owner's design (2026-12-16): download a template, fill many assets, upload,
see every row as Ready / Error / Already exists, fix a row or type a missing
password in the preview, test the connections, then save the ticked rows.

Here only the file side, with no database and no network:
  - template()      the .xlsx: one sheet per category, so each has only its
                    columns, and an Instructions sheet;
  - read_rows()     an .xlsx (that layout) or a .csv (one table with a
                    Category column) -> rows of plain values, each with where
                    it came from ("Database row 4");
  - place_key()     what makes two assets the same place, so a re-upload of the
                    same sheet finds what is already saved.

Rules that keep the file harmless: a cell holding a formula is not read (the
row says to type the value); at most MAX_ROWS rows and MAX_BYTES bytes; the
file itself is never written to disk -- api/inventory.py reads it in memory.
A token or password cell is returned once to the caller, which encrypts it at
once and never sends it back to the page.
"""
import csv
import io
import re
from typing import Dict, List, Optional, Tuple

from src.backend.inventory import asset_types

MAX_ROWS = 200
MAX_BYTES = 2 * 1024 * 1024

# One sheet per category (inventory/asset_types.py), named by its label, then the
# reference sheet of every type and the instructions. Headers are matched by
# name, case and spacing ignored, so a column moved by hand still reads.
TYPES_SHEET = "Asset types"
HELP_SHEET = "Instructions"
LISTS_SHEET = "Lists"                     # hidden: the drop-downs' choices
CODE_SHEET = "Source Code"                # kept: files filled from the first template still read
DB_SHEET = "Database"

# A column's header, whatever type the row is.
_HEAD = {"name": "Asset name", "source": "Asset type", "type_label": "What it is (Other types)",
         "url": "URL / address", "branch": "Branch", "path": "Path / folder", "host": "Host",
         "port": "Port", "database": "Database / service name", "protocol": "Access",
         "vendor": "Vendor / product", "model": "Model", "version": "Version",
         "account": "Account / subscription / project ID", "tenant": "Tenant ID", "region": "Region",
         "exposure": "Who can reach it (Internet-facing / Internal only)",
         "migration": "PQC migration status (Not started / In progress / Migrated)",
         "username": "User ID", "secret": "Password / token / key"}
_HEADER_ALIASES = {
    "source": "source", "type": "source", "asset type": "source",
    "repository url": "url", "repository": "url", "url": "url", "address": "url", "endpoint url": "url",
    "folder": "path", "path": "path", "config path": "path",
    "service name": "database", "database": "database", "sid": "database", "keyspace": "database",
    "type name": "type_label", "what it is": "type_label", "other type": "type_label",
    "account id": "account", "subscription id": "account", "project id": "account", "account": "account",
    "tenant": "tenant", "region": "region", "regions": "region",
    "vendor": "vendor", "product": "vendor", "model": "model", "version": "version",
    "firmware": "version", "os version": "version", "access": "protocol", "protocol": "protocol",
    "username": "username", "user": "username", "user id": "username", "login": "username",
    "password": "secret", "token": "secret", "access token": "secret", "password token": "secret",
    "secret": "secret", "api key": "secret", "key": "secret",
    "name": "name", "category": "category",
    "who can reach it": "exposure", "exposure": "exposure", "internet facing": "exposure", "reachable from": "exposure",
    "pqc migration status": "migration", "migration status": "migration", "migration": "migration",
}


_ORDER = ("type_label", "url", "branch", "host", "port", "database", "path", "account", "tenant", "region",
          "protocol", "vendor", "model", "version", "exposure", "migration")


def _category_columns(cat_code: str) -> List[str]:
    """The keys of one category's sheet: name, type, every field its types use, then the login."""
    keys: List[str] = []
    user = False
    for c, _code, _l, _p, login, fields, _n in asset_types.TYPES:
        if c != cat_code:
            continue
        for f in fields:
            if f["key"] not in keys:
                keys.append(f["key"])
        user = user or bool(asset_types.LOGINS[login]["user"])
    order = [k for k in _ORDER if k in keys]
    return ["name", "source"] + order + (["username"] if user else []) + ["secret"]


def _csv_columns() -> List[str]:
    return ["category", "name", "source"] + list(_ORDER) + ["username", "secret"]


def _words() -> Dict[str, str]:
    """Words a person may type for a type -> its code: every label and code, and common names."""
    out = {}
    for _c, code, label, *_ in asset_types.TYPES:
        out[_key(label)] = code
        out[_key(code)] = code
        short = _key(re.sub(r"\(.*?\)", "", label))
        out.setdefault(short, code)
    out.update({
        "git hub": "github", "github enterprise": "github", "postgres": "postgresql", "pg": "postgresql",
        "sql server": "mssql", "mssql": "mssql", "ms sql": "mssql", "sqlserver": "mssql",
        "subversion": "svn", "azure devops": "azure_devops", "azure repos": "azure_devops",
        "maria db": "mariadb", "oracle": "oracle", "mongo": "mongodb", "db2": "db2", "cassandra": "cassandra",
        "elasticsearch": "elasticsearch", "opensearch": "elasticsearch",
        "nginx": "web_server", "apache": "web_server", "iis": "web_server", "web server": "web_server",
        "tomcat": "app_server", "weblogic": "app_server", "jboss": "app_server",
        "fw": "firewall", "fortigate": "firewall", "palo alto": "firewall", "checkpoint": "firewall",
        "check point": "firewall", "f5": "load_balancer", "lb": "load_balancer", "vpn": "vpn_gateway",
        "hsm": "hsm", "kms": "kms", "ca": "pki_ca", "pki": "pki_ca", "vault": "secrets_vault",
        "linux": "linux_server", "unix": "linux_server", "windows": "windows_server",
        "esxi": "hypervisor", "hyper v": "hypervisor", "vmware": "hypervisor",
        "aws": "aws", "amazon": "aws", "azure": "azure", "gcp": "gcp", "google cloud": "gcp",
        "mysql": "mysql", "web app": "web_app", "web application": "web_app", "portal": "web_app",
        "net banking": "web_app", "netbanking": "web_app", "internet banking": "web_app", "website": "web_app",
        "api": "api", "rest api": "api", "web service": "api", "mobile": "mobile_backend", "mobile app": "mobile_backend",
        "upi": "payment_system", "swift": "payment_system", "atm switch": "payment_system", "card switch": "payment_system",
        "payment gateway": "payment_system", "neft": "payment_system", "rtgs": "payment_system", "imps": "payment_system",
        "kafka": "middleware", "mq": "middleware", "ibm mq": "middleware", "rabbitmq": "middleware", "esb": "middleware",
        "message broker": "middleware", "active directory": "directory", "ad": "directory", "ldap": "directory",
        "sso": "directory", "idp": "directory", "jenkins": "cicd", "ci cd": "cicd", "gitlab ci": "cicd",
        "azure pipelines": "cicd", "saas": "saas", "third party": "external_link", "partner": "external_link",
        "k8s": "kubernetes", "kubernetes": "kubernetes", "openshift": "kubernetes", "aks": "managed_kubernetes",
        "eks": "managed_kubernetes", "gke": "managed_kubernetes", "istio": "service_mesh", "linkerd": "service_mesh",
        "service mesh": "service_mesh", "docker image": "container_image", "image": "container_image",
        "cloudhsm": "aws_kms", "aws cloudhsm": "aws_kms", "aws kms": "aws_kms", "key vault": "azure_key_vault",
        "azure key vault": "azure_key_vault", "managed hsm": "azure_key_vault", "cloud kms": "gcp_kms",
        "google kms": "gcp_kms", "gcp kms": "gcp_kms", "thales": "hsm", "luna": "hsm", "entrust": "hsm",
        "nshield": "hsm", "utimaco": "hsm", "payment hsm": "hsm", "ciphertrust": "other_hsm_pki",
        "microservice": "microservice", "sdk": "crypto_library", "crypto library": "crypto_library",
        "library": "crypto_library", "openssl": "crypto_library", "bouncy castle": "crypto_library",
        "openstack": "private_cloud", "private cloud": "private_cloud", "vcenter": "private_cloud",
        "hybrid": "hybrid_cloud", "hybrid cloud": "hybrid_cloud", "on prem": "on_premises", "on premises": "on_premises",
        "data centre": "on_premises", "data center": "on_premises", "dc": "on_premises",
        "mobile device": "mobile_device", "android": "mobile_device", "ios": "mobile_device", "iphone": "mobile_device",
        "vpn client": "vpn_client", "anyconnect": "vpn_client", "globalprotect": "vpn_client", "harbor": "container_registry", "registry": "container_registry",
        "docker registry": "container_registry", "nas": "nas", "file server": "nas", "san": "san", "storage array": "san",
        "s3": "object_storage", "minio": "object_storage", "backup": "backup", "veeam": "backup",
        "laptop": "laptop", "desktop": "laptop", "workstation": "laptop", "atm": "other_endpoint",
        "pos": "other_endpoint", "kiosk": "other_endpoint", "other endpoint atm pos kiosk iot": "other_endpoint",
        "iot": "iot_device", "iot device": "iot_device", "camera": "iot_device", "ip camera": "iot_device",
        "sensor": "iot_device", "ot": "ot_scada", "scada": "ot_scada", "plc": "ot_scada", "ics": "ot_scada",
        "hmi": "ot_scada", "firmware": "embedded_firmware", "embedded": "embedded_firmware",
        "other": "other",
    })
    return out


class ImportFileError(ValueError):
    """The file as a whole cannot be read (wrong type, too big, no rows)."""


def _key(text) -> str:
    return re.sub(r"[^a-z0-9]+", " ", str(text or "").lower()).strip()


def source_code(word) -> str:
    """'PostgreSQL', 'postgres', 'Firewall', 'FortiGate' -> the type's code; '' when unknown."""
    return _words().get(_key(word), "")


def category_code(word) -> str:
    k = _key(word)
    for code, label, _f, _o in asset_types.CATEGORIES:
        if k in (_key(code), _key(label)):
            return code
    return {"code": "source_code", "repository": "source_code", "db": "database", "device": "network",
            "network": "network", "server": "server", "cloud": "cloud", "web": "web", "application": "application",
            "app": "application", "digital channel": "application", "application digital channel": "application",
            "api": "application", "container": "container", "kubernetes": "container", "container kubernetes": "container",
            "orchestration": "container", "storage": "storage", "backup": "storage", "endpoint": "endpoint",
            "client device": "endpoint", "hsm": "hsm_pki", "kms": "hsm_pki", "pki": "hsm_pki", "hsm kms pki": "hsm_pki",
            "iot": "iot", "ot": "iot", "embedded": "iot", "iot ot": "iot"}.get(k, "")


def sheet_name(label: str) -> str:
    """A category's sheet: its label, with '/' (not allowed in a sheet name) as '-'."""
    return label.replace("/", "-")[:31]


def _other_of(category: str) -> str:
    return {"source_code": "other_code", "database": "other_db", "web": "other_web", "network": "other_network",
            "crypto": "other_crypto", "server": "other_server", "cloud": "other_cloud", "application": "other_app",
            "container": "other_container", "storage": "other_storage", "endpoint": "other_endpoint",
            "hsm_pki": "other_hsm_pki", "iot": "other_iot"}.get(category, "other")


# ── The template ─────────────────────────────────────────────────────────────

_HELP = [
    ("How to fill this file", ""),
    ("1", "One asset per row, on the sheet of its category (Source Code, Database, Firewall and other "
          "devices on 'Network & Security Device', ...). Leave rows you do not need empty."),
    ("2", "Asset type: pick from the list. A type that is not listed: pick the 'Other ...' type of the sheet "
          "and write what it is in 'What it is', or simply type its name (it is saved as 'Other ...')."),
    ("3", "The 'Asset types' sheet says, for every type, what to fill in (* = needed), how the appliance "
          "reads it and what a login adds."),
    ("4", "Path / folder: optional. For a repository, a folder to read instead of the whole repository "
          "(e.g. services/payments); for a server or device, the path of its configuration."),
    ("5", "No login is needed to start: anything with an address (host or URL) is read from the network "
          "(the TLS, SSH and IPSec it offers). A login, where the type takes one, reads more: a database's "
          "settings, a server's files. Who can reach it (Internet-facing / Internal only) decides how urgent "
          "its findings are. A type the appliance does not read is kept as inventory: upload its "
          "configuration or an export as evidence for the audit."),
    ("6", "Passwords, tokens and keys may be left empty here and typed in the preview instead: a file "
          "holding passwords should not be emailed or kept. Whatever is typed is stored encrypted on the "
          "appliance and never shown again. Logins should be read-only service accounts with MFA disabled."),
    ("7", "Formulas are not read: type each value. At most 200 rows and 2 MB per file."),
    ("8", "Uploading the same file again adds only the new rows: assets already saved are shown as "
          "'Already exists' and skipped unless you choose to update them."),
]

_EXAMPLES = {
    "source_code": {"name": "example: payments-api (delete this row)", "source": "GitHub",
                    "url": "https://github.com/team/payments-api", "branch": "main", "path": "services/payments"},
    "database": {"name": "example: core-banking-db (delete this row)", "source": "PostgreSQL",
                 "host": "10.0.0.5", "port": 5432, "database": "bankdb", "username": "svc_pqc_audit"},
    "web": {"name": "example: internet-banking-web (delete this row)", "source": "Web server (Nginx, Apache, IIS)",
            "host": "netbanking.example.com", "port": 443, "vendor": "Nginx", "path": "/etc/nginx/nginx.conf"},
    "network": {"name": "example: dc-perimeter-fw (delete this row)", "source": "Firewall", "host": "10.0.0.1",
                "port": 22, "protocol": "SSH", "vendor": "Fortinet", "model": "FortiGate 600E",
                "version": "7.2.8", "username": "ro_audit"},
    "crypto": {"name": "example: app-vault (delete this row)", "source": "Secrets vault",
               "url": "https://vault.example.local:8200", "vendor": "HashiCorp Vault"},
    "hsm_pki": {"name": "example: payments-hsm (delete this row)", "source": "Hardware security module (HSM)",
                "host": "hsm01.example.local", "vendor": "Thales", "model": "Luna 7", "migration": "Not started"},
    "iot": {"name": "example: plant-plc-07 (delete this row)", "source": "OT / SCADA / PLC", "host": "10.30.0.7",
            "vendor": "Siemens", "model": "S7-1500", "exposure": "Internal only"},
    "server": {"name": "example: app01 (delete this row)", "source": "Linux / Unix server",
               "host": "app01.example.local", "port": 22, "version": "RHEL 9.4", "username": "svc_audit"},
    "cloud": {"name": "example: prod-aws (delete this row)", "source": "Amazon Web Services (AWS)",
              "account": "123456789012", "region": "ap-south-1"},
    "application": {"name": "example: net-banking (delete this row)", "source": "Web application / portal",
                    "url": "https://netbanking.example.com", "exposure": "Internet-facing"},
    "container": {"name": "example: prod-cluster (delete this row)", "source": "Kubernetes / OpenShift cluster",
                  "url": "https://k8s.example.local:6443", "exposure": "Internal only"},
    "storage": {"name": "example: dc-nas (delete this row)", "source": "NAS / file storage", "host": "10.0.3.20",
                "port": 443, "vendor": "NetApp", "exposure": "Internal only"},
    "endpoint": {"name": "example: branch-atm-0421 (delete this row)", "source": "Other endpoint (ATM, POS, kiosk)",
                 "type_label": "ATM", "host": "10.8.4.21", "exposure": "Internal only"},
    "other": {"name": "example: scada-gateway (delete this row)", "source": "Any other asset",
              "type_label": "SCADA gateway", "host": "10.20.0.7", "vendor": "Siemens"},
}


def template() -> bytes:
    """The .xlsx a person fills in: a sheet per category, the type a drop-down, one example row each."""
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment
    from openpyxl.utils import get_column_letter
    from openpyxl.worksheet.datavalidation import DataValidation

    wb = Workbook()
    head_font = Font(bold=True, color="FFFFFF")
    head_fill = PatternFill("solid", fgColor="1F4E79")
    example_font = Font(italic=True, color="808080")
    lists = None
    first = True
    for n, (cat_code, cat_label, _f, _o) in enumerate(asset_types.CATEGORIES, start=1):
        ws = wb.active if first else wb.create_sheet(sheet_name(cat_label))
        ws.title = sheet_name(cat_label)
        first = False
        cols = _category_columns(cat_code)
        ws.append([_HEAD[k] for k in cols])
        for cell in ws[1]:
            cell.font, cell.fill = head_font, head_fill
            cell.alignment = Alignment(vertical="center", wrap_text=True)
        ex = _EXAMPLES.get(cat_code, {})
        ws.append([ex.get(k, "") for k in cols])
        for cell in ws[2]:
            cell.font = example_font
        for i, k in enumerate(cols, start=1):
            ws.column_dimensions[get_column_letter(i)].width = {"name": 36, "source": 30, "url": 40}.get(k, 18)
        ws.freeze_panes = "A2"
        # The type's choices sit on a hidden sheet: a label may hold a comma, which
        # an inline list cannot.
        if lists is None:
            lists = wb.create_sheet(LISTS_SHEET)
        labels = [t[2] for t in asset_types.TYPES if t[0] == cat_code]
        for r, label in enumerate(labels, start=1):
            lists.cell(row=r, column=n, value=label)
        col = get_column_letter(n)
        dv = DataValidation(type="list", formula1=f"'{LISTS_SHEET}'!${col}$1:${col}${len(labels)}",
                            allow_blank=True, showErrorMessage=False)
        ws.add_data_validation(dv)
        dv.add(f"B2:B{MAX_ROWS + 1}")
        if "port" in cols:
            pc = get_column_letter(cols.index("port") + 1)
            port_dv = DataValidation(type="whole", operator="between", formula1="1", formula2="65535",
                                     allow_blank=True, showErrorMessage=True, errorTitle="Port",
                                     error="A port is a number from 1 to 65535.")
            ws.add_data_validation(port_dv)
            port_dv.add(f"{pc}2:{pc}{MAX_ROWS + 1}")

    ref = wb.create_sheet(TYPES_SHEET)
    ref.append(["Category", "Asset type", "Discovered automatically", "Fill in (* = needed)", "Login it needs"])
    for cell in ref[1]:
        cell.font, cell.fill = head_font, head_fill
    cat_labels = {c[0]: c[1] for c in asset_types.CATEGORIES}
    for cat_code, code, label, port, login, fields, need in asset_types.TYPES:
        fill = ", ".join(f["label"] + (" *" if f["required"] else "") for f in fields)
        lg = asset_types.LOGINS[login]
        login_txt = " + ".join(x for x in (lg["user"], lg["secret"]) if x)
        if not asset_types.has_reader(code):
            how = "No: kept as inventory, upload its configuration or an export"
        elif not asset_types.reads_network(code):
            how = "Yes, by its API" + (" (a token for a private repository)" if login == "token" else "")
        else:
            how = "Yes, from the network, no login needed" + (
                "; a login reads more" if asset_types.login_reads(code) else "")
        ref.append([cat_labels[cat_code], label, how, fill, (f"{login_txt}. " if login_txt else "") + need])
    for col, w in zip("ABCDE", (26, 40, 26, 60, 90)):
        ref.column_dimensions[col].width = w
    for row in ref.iter_rows(min_row=2):
        for cell in row:
            cell.alignment = Alignment(wrap_text=True, vertical="top")

    hp = wb.create_sheet(HELP_SHEET)
    for a, b in _HELP:
        hp.append([a, b])
    hp["A1"].font = Font(bold=True, size=13)
    hp.column_dimensions["A"].width = 6
    hp.column_dimensions["B"].width = 110
    for row in hp.iter_rows(min_row=2):
        row[1].alignment = Alignment(wrap_text=True, vertical="top")
    wb.move_sheet(LISTS_SHEET, offset=len(wb.sheetnames))
    wb[LISTS_SHEET].sheet_state = "hidden"

    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()


# ── Reading a filled file ────────────────────────────────────────────────────

def _is_example(name: str) -> bool:
    return _key(name).startswith("example")


def _cell(value) -> Tuple[str, bool]:
    """(text, is_formula). Numbers keep no '.0' (a port of 5432.0 is 5432)."""
    if value is None:
        return "", False
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    text = str(value).strip()
    return text, text.startswith("=")


def _row_dict(fields: Dict[str, Tuple[str, bool]], where: str, category: str) -> Optional[dict]:
    if not any(v for v, _ in fields.values()):
        return None                                         # an empty row
    name = fields.get("name", ("", False))[0]
    if _is_example(name):
        return None                                         # the template's example row
    row = {k: v for k, (v, _) in fields.items()}
    row["where"] = where
    formulas = [k for k, (_, f) in fields.items() if f]
    row["problem"] = ("A formula was found in %s: formulas are not read, type the value."
                      % ", ".join(formulas)) if formulas else ""
    word = row.get("source", "")
    src = source_code(word)
    cat = category or category_code(row.get("category"))
    row["source_word"] = word
    row["note"] = ""
    if not src and word:
        # Not a type of the list: kept as the sheet's "Other ..." with the name typed.
        src = _other_of(cat)
        if not row.get("type_label"):
            row["type_label"] = word[:120]
        label = (asset_types.spec(src) or {}).get("label", "Other")
        row["note"] = f"No type named '{word}': saved as {label} ({row['type_label']})."
    row["source"] = src
    spec = asset_types.spec(src)
    own = spec["category"] if spec else ""
    if category and own and own != category and not row["problem"]:
        cat_label = next((c[1] for c in asset_types.CATEGORIES if c[0] == category), category)
        row["problem"] = f"{word} is not a {cat_label} type: put it on its own sheet."
    row["category"] = cat or own
    return row


def _headers(cells, keys) -> Dict[int, str]:
    want = {_key(_HEAD[k]): k for k in keys if k in _HEAD}
    want.update({_key(k): k for k in keys})
    for alias, k in _HEADER_ALIASES.items():
        want.setdefault(alias, k)
    for k in asset_types.ALL_KEYS:
        want.setdefault(_key(_HEAD.get(k, k)), k)
    out, taken = {}, set()
    for i, c in enumerate(cells):
        k = want.get(_key(c))
        if k and k not in taken:
            out[i] = k
            taken.add(k)
    return out


def _read_xlsx(data: bytes) -> List[dict]:
    from openpyxl import load_workbook
    try:
        wb = load_workbook(io.BytesIO(data), read_only=True, data_only=False)
    except Exception:
        raise ImportFileError("This file could not be read as an Excel workbook (.xlsx).")
    rows: List[dict] = []
    try:
        names = {_key(n): n for n in wb.sheetnames}
        plan = [(names.get(_key(label)), code, _category_columns(code))
                for code, label, _f, _o in asset_types.CATEGORIES]
        if not any(n for n, _, _ in plan):
            # Not our template: read the first sheet as the one-table layout.
            plan = [(wb.sheetnames[0], "", _csv_columns())]
        for sheet_name, category, keys in plan:
            if not sheet_name:
                continue
            ws = wb[sheet_name]
            it = ws.iter_rows(values_only=True)
            header = next(it, None)
            if not header:
                continue
            cols = _headers([_cell(c)[0] for c in header], keys + ["category"])
            for n, values in enumerate(it, start=2):
                fields = {}
                for i, key in cols.items():
                    fields[key] = _cell(values[i] if i < len(values) else None)
                r = _row_dict(fields, f"{sheet_name} row {n}", category)
                if r:
                    rows.append(r)
                if len(rows) > MAX_ROWS:
                    raise ImportFileError(f"The file has more than {MAX_ROWS} assets. Split it into smaller files.")
    finally:
        wb.close()
    return rows


def _read_csv(data: bytes) -> List[dict]:
    text = None
    for enc in ("utf-8-sig", "cp1252"):
        try:
            text = data.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    if text is None:
        raise ImportFileError("This CSV file's text could not be read. Save it as UTF-8 CSV.")
    reader = csv.reader(io.StringIO(text))
    header = next(reader, None)
    if not header:
        raise ImportFileError("The file is empty.")
    cols = _headers(header, _csv_columns())
    if "name" not in cols.values() or "source" not in cols.values():
        raise ImportFileError("The CSV needs at least the columns 'Asset name' and 'Source' (see the template).")
    rows = []
    for n, values in enumerate(reader, start=2):
        fields = {key: _cell(values[i] if i < len(values) else None) for i, key in cols.items()}
        r = _row_dict(fields, f"Row {n}", "")
        if r:
            rows.append(r)
        if len(rows) > MAX_ROWS:
            raise ImportFileError(f"The file has more than {MAX_ROWS} assets. Split it into smaller files.")
    return rows


def read_rows(filename: str, data: bytes) -> List[dict]:
    """Every filled row of the file, as plain values. Raises ImportFileError for the file as a whole."""
    if len(data) > MAX_BYTES:
        raise ImportFileError("The file is larger than 2 MB. Split it into smaller files.")
    low = (filename or "").lower()
    if low.endswith(".xlsx"):
        rows = _read_xlsx(data)
    elif low.endswith(".csv"):
        rows = _read_csv(data)
    else:
        raise ImportFileError("Upload the template as .xlsx, or a .csv with the same columns.")
    if not rows:
        raise ImportFileError("No assets were found in the file. Fill one row per asset (see the template).")
    return rows


# ── Same place ───────────────────────────────────────────────────────────────

def place_key(source: str, url=None, branch=None, host=None, port=None, database=None,
              path=None, ident=None) -> tuple:
    """Two assets with this key are the same place: a re-upload finds what is saved.

    By URL (http/https, .git, a trailing / and case ignored) with branch and path;
    else by host (case ignored), port, database and path; else by what identifies
    it otherwise (a cloud account, or an Other asset's kind and name).
    """
    p = str(path or "").strip().strip("/")
    if url:
        u = re.sub(r"^[a-z+]+://", "", str(url).strip().lower()).rstrip("/")
        u = re.sub(r"\.git$", "", u)
        return (source, "url", u, str(branch or "").strip(), p)
    if host:
        return (source, "host", str(host).strip().lower(), str(port or ""), str(database or "").strip().lower(), p)
    return (source, "id", _key(ident))
