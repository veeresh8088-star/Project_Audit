# -*- coding: utf-8 -*-
"""How many findings an uploaded VAPT file holds, counted from the file's own
structure -- apart from the reader that reads it.

A reader that knows a tool reads only the layout it was written for. When a
newer version of the tool lays its export out differently, the reader can
read part of the file and still name the tool: a real OpenVAS report of 44
results read as 1, a Qualys report of 301 as 1, an AppScan report of 60 as
0, with nothing said. Counting the file's own items (Nessus report items,
Burp issues, Qualys VULN_INFO entries, OpenVAS results, Nmap open ports ...)
and comparing that with what the reader read catches it at the upload
(vapt/readers.py): "Read 1 of about 44 findings".

expected(name, text) -> (count, what was counted), or (None, "") for a file
whose format gives no count. Counts follow the scan's own idea of one finding
(Finding.dedup_key): one per item and place, a place's letter case ignored.
"""
import csv
import io
import json
import re

_SEV_WORDS = r"(?:Critical|High|Medium|Moderate|Low|Info(?:rmational)?|None|Nil|Urgent|Serious|Minimal)"
# "Severity: High", "Risk Rating - Medium", "Risk Factor | Low": one per labelled finding.
_LABELLED = re.compile(
    r"(?im)^[ \t]*(?:Severity|Risk(?:[ \t]+(?:Rating|Level|Factor))?|Criticality|Threat[ \t]+Level)"
    r"[ \t]*[:\-–|][ \t]*" + _SEV_WORDS + r"\b")
_SUMMARY = re.compile(r"(?i)\b(?:overall|summary|total|aggregate)\b")


def _xml(text):
    from defusedxml import ElementTree as DET
    try:
        return DET.fromstring(text.strip().encode("utf-8"))
    except Exception:
        return None


def _local(tag):
    return str(tag).split("}")[-1]


def _low(s):
    return " ".join(str(s or "").split()).lower()


# ── XML exports ──────────────────────────────────────────────────────────────
def _nessus_xml(text, head):
    if "nessusclientdata_v2" not in head:
        return None
    root = _xml(text)
    if root is None:
        return None
    items = {(_low(h.get("name")), it.get("pluginID"), it.get("port"), _low(it.get("protocol")))
             for h in root.iter("ReportHost") for it in h.iter("ReportItem")}
    return len(items), "Nessus report items"


def _burp_xml(text, head):
    if not re.search(r"<issues\b[^>]*burpversion", head):
        return None
    root = _xml(text)
    if root is None:
        return None
    return sum(1 for _ in root.iter("issue")), "Burp issues"


def _zap_xml(text, head):
    if "<owaspzapreport" not in head:
        return None
    root = _xml(text)
    if root is None:
        return None
    keys = set()
    for site in root.iter("site"):
        for a in site.iter("alertitem"):
            if (a.findtext("confidence") or "").strip() == "0":     # ZAP's "False Positive"
                continue
            uris = {f"{(i.findtext('uri') or '').strip()} [{(i.findtext('param') or '').strip()}]"
                    for i in a.iter("instance")} or {(a.findtext("uri") or "").strip()}
            place = next(iter(uris)) if len(uris) == 1 else site.get("name")
            keys.add(((a.findtext("pluginid") or a.findtext("alert") or "").strip(), _low(place)))
    return len(keys), "ZAP alerts"


def _openvas_xml(text, head):
    if not (head.startswith("<") and "<report" in head) or "<result" not in text or "<nvt" not in text:
        return None
    root = _xml(text)
    if root is None:
        return None
    keys = set()
    for r in root.iter("result"):
        nvt = r.find("nvt")
        if nvt is None or (r.findtext("threat") or "").strip().lower() == "false positive":
            continue
        keys.add((r.get("id"), nvt.get("oid"), r.findtext("name"), _low(r.findtext("host")), r.findtext("port")))
    return (len(keys), "OpenVAS results") if keys else None


def _qualys_xml(text, head):
    if not head.startswith("<"):
        return None
    if "<asset_data_report" in head:
        root = _xml(text)
        if root is None:
            return None
        keys = {(_low(h.findtext("IP")), (v.findtext("QID") or "").strip(), (v.findtext("PORT") or "").strip())
                for h in root.iter("HOST") for v in h.iter("VULN_INFO")}
        return len(keys), "Qualys VULN_INFO entries"
    if "<host_list_vm_detection_output" in head or "<detection_list" in text[:200000].lower():
        root = _xml(text)
        if root is None:
            return None
        keys = {(_low(h.findtext("IP")), (d.findtext("QID") or "").strip(), (d.findtext("PORT") or "").strip())
                for h in root.iter("HOST") for d in h.iter("DETECTION")}
        return (len(keys), "Qualys detections") if keys else None
    if re.search(r"<(?:scan|asset_data_report|!doctype scan)\b", head) and re.search(r"<(?:vuln|info|practice)\b[^>]*number=", text[:400000].lower()):
        root = _xml(text)
        if root is None:
            return None
        keys = set()
        for ip in root.iter("IP"):
            for cat in ip.iter("CAT"):
                for v in cat:
                    if _local(v.tag) in ("VULN", "INFO", "PRACTICE") and v.get("number"):
                        keys.add((_low(ip.get("value")), v.get("number"), cat.get("port") or ""))
        return (len(keys), "Qualys scan results") if keys else None
    return None


def _nmap_xml(text, head):
    if "<nmaprun" not in head:
        return None
    root = _xml(text)
    if root is None:
        return None
    ports = set()
    for h in root.iter("host"):
        addr = h.find("address")
        ip = addr.get("addr") if addr is not None else ""
        for p in h.iter("port"):
            st = p.find("state")
            if st is not None and st.get("state") == "open":
                ports.add((ip, p.get("portid"), p.get("protocol")))
    return len(ports), "Nmap open ports"


def _appscan_xml(text, head):
    if "<xml-report" not in head or "appscan report" not in head:
        return None
    root = _xml(text)
    if root is None:
        return None
    groups = {}
    for g in root.iter():
        tag = _local(g.tag)
        if tag.endswith("-group"):
            ids = groups.setdefault(tag[:-6], {})
            for item in g:
                if item.get("id") is not None:
                    ids.setdefault(item.get("id"), item)

    def ref(item, name):
        el = item.find(name)
        r = el.findtext("ref") if el is not None else None
        target = groups.get(name, {}).get((r or "").strip()) if r else None
        return (target.findtext("name") if target is not None else None) or (r or "")

    keys = set()
    for ig in root.iter("issue-group"):
        for item in ig:
            kind = ref(item, "issue-type") or item.findtext("issue-type-name") or ""
            place = item.findtext("location") or ref(item, "url")
            entity = item.findtext("element") or ref(item, "entity")
            keys.add((_low(kind), _low(place), _low(entity)))
    return len(keys), "AppScan issues"


def _nikto_xml(text, head):
    if "<niktoscan" not in head:
        return None
    root = _xml(text)
    if root is None:
        return None
    keys = {(it.get("id"), _low(it.findtext("uri")), _low(it.findtext("description"))) for it in root.iter("item")}
    return len(keys), "Nikto items"


# ── JSON exports ─────────────────────────────────────────────────────────────
def _json_records(text):
    s = text.strip()
    try:
        return json.loads(s)
    except ValueError:
        pass
    try:
        return json.loads(re.sub(r",\s*\]\s*$", "]", s))        # masscan's trailing comma
    except ValueError:
        pass
    out = []
    for line in s.splitlines():                                 # JSON lines
        line = line.strip()
        if line.startswith("{"):
            try:
                out.append(json.loads(line))
            except ValueError:
                return None
    return out or None


def _from_json(text):
    data = _json_records(text)
    if data is None:
        return None
    hosts = data if isinstance(data, list) else [data]
    if isinstance(data, dict):
        if "interesting_findings" in data or "WPScan" in str((data.get("banner") or {}).get("description", "")):
            n = len((data.get("version") or {}).get("vulnerabilities") or [])
            n += len((data.get("main_theme") or {}).get("vulnerabilities") or [])
            for sect in ("plugins", "themes"):
                n += sum(len((v or {}).get("vulnerabilities") or []) for v in (data.get(sect) or {}).values()
                         if isinstance(v, dict))
            return n, "WPScan vulnerabilities"
        gen = data.get("generator") if isinstance(data.get("generator"), dict) else {}
        if str(gen.get("software", "")).lower() == "hydra":
            return len([r for r in data.get("results") or [] if isinstance(r, dict) and r.get("login")]), \
                "Hydra credentials"
        if "commandline" in data and isinstance(data.get("results"), list):
            return len(data["results"]), "ffuf results"
        if '"@programName"' in text[:4000] and isinstance(data.get("site"), (list, dict)):
            sites = data["site"] if isinstance(data["site"], list) else [data["site"]]
            n = sum(1 for s in sites if isinstance(s, dict) for a in s.get("alerts") or []
                    if str(a.get("confidence", "")).strip() != "0")
            return n, "ZAP alerts"
    if hosts and all(isinstance(h, dict) for h in hosts):
        if all("ip" in h and isinstance(h.get("ports"), list) for h in hosts):
            return len({h.get("ip") for h in hosts if any(str(p.get("status") or "open").lower() == "open"
                                                          for p in h["ports"] if isinstance(p, dict))}), \
                "masscan hosts with open ports"
        if any(isinstance(h.get("vulnerabilities"), list) and h["vulnerabilities"]
               and all(isinstance(v, dict) and "msg" in v for v in h["vulnerabilities"]) for h in hosts):
            keys = {(v.get("id"), _low(v.get("url")), v.get("method"), _low(v.get("msg")))
                    for h in hosts for v in h.get("vulnerabilities") or []}
            return len(keys), "Nikto items"
    return None


# ── CSV exports ──────────────────────────────────────────────────────────────
def _csv_rows(text, header_test):
    lines = text.lstrip("﻿ \t\r\n").splitlines(True)
    for i, ln in enumerate(lines[:60]):
        if header_test(ln.lower()):
            first = ln
            delim = ";" if first.count(";") > first.count(",") else ","
            return list(csv.DictReader(io.StringIO("".join(lines[i:])), delimiter=delim))
    return None


def _col(row, *names):
    norm = {str(k).strip().lower(): v for k, v in row.items() if k}
    for n in names:
        v = norm.get(n)
        if v not in (None, ""):
            return str(v).strip()
    return ""


def _from_csv(text):
    first = text.lstrip("﻿ \t\r\n").split("\n", 1)[0].lower()
    # Nessus / Tenable.sc / Tenable Vulnerability Management.
    if ("plugin id" in first and "host" in first) or ("plugin name" in first and "ip address" in first) or (
            "definition.id" in first and "asset." in first):
        rows = _csv_rows(text, lambda l: "plugin" in l or "definition.id" in l) or []
        keys = set()
        for r in rows:
            pid = _col(r, "plugin id", "plugin", "definition.id")
            if pid.isdigit():
                keys.add((pid, _low(_col(r, "host", "ip address", "asset.display_ipv4_address", "asset.display_fqdn",
                                         "asset.host_name", "asset.name", "dns name")),
                          _col(r, "port"), _low(_col(r, "protocol"))))
        return len(keys), "Nessus result rows"
    # OpenVAS / Greenbone.
    if "nvt oid" in first and "nvt name" in first:
        rows = _csv_rows(text, lambda l: "nvt oid" in l) or []
        keys = {(_col(r, "ip"), _col(r, "port"), _col(r, "port protocol"), _col(r, "nvt oid"))
                for r in rows if _col(r, "nvt oid")}
        return len(keys), "OpenVAS result rows"
    # Qualys: a header with QID and a title, perhaps below a metadata block.
    rows = _csv_rows(text, lambda l: bool(re.search(r'(^|[",])\s*"?qid"?\s*([",]|$)', l))
                     and ("title" in l or "vuln title" in l))
    if rows is not None:
        keys = set()
        for r in rows:
            qid = _col(r, "qid")
            if qid.isdigit():
                keys.add((_low(_col(r, "ip")), qid, _col(r, "port"), _low(_col(r, "protocol"))))
        return len(keys), "Qualys result rows"
    return None


# ── Text: written reports, AppScan's printed report, labelled findings ──────
_DOCUMENTS = (".pdf", ".docx", ".doc", ".pptx", ".ppt", ".html", ".htm", ".rtf", ".xlsx", ".xls")


def _from_text(text, name=""):
    issues = re.findall(r"(?im)^\s*Issue\s+(\d+)\s+of\s+(\d+)\b[^\n]*$", text)
    if issues:
        # AppScan's printed report: "Issue n of m" per issue of a type. A table
        # of contents lists them too; a block counts only with its fields.
        blocks = re.split(r"(?im)^\s*Issue\s+\d+\s+of\s+\d+\b[^\n]*$", text)[1:]
        n = sum(1 for b in blocks if re.search(r"(?im)^\s*(?:Severity|Risk|URL|Entity)\s*:", b[:3000]))
        if n:
            return n, "AppScan issues"
    # Labelled findings are counted in a tool's text output only. A written
    # report repeats a finding's rating -- per host, in a summary table, in an
    # appendix -- so its labels are no count of its findings: a real report
    # of 14 findings holds 48 "Risk:" lines.
    if str(name or "").lower().endswith(_DOCUMENTS):
        return None
    labelled = [m for m in _LABELLED.finditer(text)
                if not _SUMMARY.search(text[text.rfind("\n", 0, m.start()) + 1:m.end()])]
    if len(labelled) >= 2:
        return len(labelled), "findings labelled with a severity"
    return None


def expected(name, text):
    """(count, what was counted) of the findings the file holds, or (None, "")."""
    if not text or not str(text).strip():
        return None, ""
    text = str(text).lstrip("﻿")
    head = text.lstrip()[:3000].lower()
    try:
        for fn in (_nessus_xml, _burp_xml, _zap_xml, _appscan_xml, _nmap_xml, _nikto_xml, _qualys_xml, _openvas_xml):
            got = fn(text, head)
            if got:
                return got
        if head[:1] in "[{":
            got = _from_json(text)
            if got:
                return got
        got = _from_csv(text)
        if got:
            return got
        got = _from_text(text, name)
        if got:
            return got
    except Exception:
        return None, ""
    return None, ""
