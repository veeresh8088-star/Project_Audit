# -*- coding: utf-8 -*-
"""Which reader will read an uploaded VAPT file -- told on the Scan Workspace
right after the upload, before the scan is run.

The scan named a file it could read nothing from only when it finished, after
the auditor had waited for it. Now each attached file says what will read it:

  tool     -- that tool's own reader (Nessus, Burp Suite, HCL AppScan ...)
  report   -- a tester's written report or a findings table
  ocr      -- a screenshot, or a scanned PDF: read by OCR during the scan
  general  -- no reader of its own; the general reader reads it by its field
              names (generic_report_parser), so its findings want checking
  none     -- no reader for this file's tool yet: the scan may read nothing

It reads the file as the scan does (the same parsers, the same text), but
does not run the scan: no OCR, no findings saved.

With it, the findings it holds by severity ("counts", by the severity
pop-up's ticks: Critical ... Informational, Others), one of each as the scan
keeps them -- shown under the file and by each tick, before anything goes to
the LLM. A file OCR reads is counted only during the scan ("ocr").
"""
import io

# Each tool reader, by the name the page shows.
TOOL_NAMES = {
    "NessusParser": "Nessus", "NmapParser": "Nmap", "ZapParser": "OWASP ZAP", "BurpParser": "Burp Suite",
    "OpenVasParser": "OpenVAS / Greenbone", "QualysParser": "Qualys", "TrivyParser": "Trivy",
    "NucleiParser": "Nuclei", "TlsScanParser": "testssl.sh / sslscan", "AppScanParser": "HCL AppScan",
    "KaliParser": "Kali tool output", "CodeScanParser": "Code / dependency scanner",
}
IMAGE_EXTS = (".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".tif", ".tiff")
DOCUMENT_EXTS = (".pdf", ".docx", ".doc", ".pptx", ".ppt", ".html", ".htm")

NO_READER = ("No reader for this file's tool yet: the scan may read no findings from it. Upload the tool's "
             "XML, JSON or CSV export, or enter its findings in the Template (.xlsx) on Audit Records.")
GENERAL = ("No reader of its own for this tool: the general reader reads it by its field names. "
           "Check its findings after the scan.")
SHORT = ("Read {read} of about {expected} findings in this file ({basis}): it may be laid out in a way its reader "
         "does not fully know, so some findings could be missed. Check its findings after the scan, or send the "
         "file to Dhiware.")
SHORT_PARTS = ("Some files in it were read only in part, so some findings could be missed. Check their findings "
               "after the scan, or send them to Dhiware:")


def _text(name, data):
    """The file's text as the scan reads it; None for a scanned PDF (OCR)."""
    low = name.lower()
    if low.endswith(".pdf"):
        from pypdf import PdfReader
        try:
            reader = PdfReader(io.BytesIO(data))
            if reader.is_encrypted and not reader.decrypt(""):
                raise PermissionError("password-protected")
            text = "\n".join((p.extract_text() or "") for p in reader.pages).strip()
        except PermissionError:
            raise
        except Exception:
            text = ""
        return text if len(text) >= 50 else None
    if low.endswith(".docx"):
        from src.backend.shared.file_reader import docx_text_in_order
        return docx_text_in_order(data)
    if low.endswith(".rtf"):
        from src.backend.shared.file_reader import rtf_to_text
        from src.backend.jobs.runner import _decode_scan_bytes
        return rtf_to_text(_decode_scan_bytes(data))
    if low.endswith((".pptx", ".ppt", ".doc")):
        from src.backend.shared.file_reader import extract_text
        buf = io.BytesIO(data)
        buf.name = name
        return extract_text(buf, picture_ocr=False) or ""
    from src.backend.jobs.runner import _decode_scan_bytes
    return _decode_scan_bytes(data)


def _kept(found):
    """(key, severity, severity_source) of each finding the scan keeps of a
    file: one of each Finding.dedup_key, the most severe, as the scan keeps them."""
    rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    best = {}
    for f in found or []:
        try:
            key = f.dedup_key()
        except Exception:
            key = str(id(f))
        r = rank.get(str(getattr(f, "severity", "") or "").upper(), 0)
        if key not in best or r > best[key][0]:
            best[key] = (r, (key, f.severity, getattr(f, "severity_source", "") or ""))
    return [v for _r, v in best.values()]


def counts_of(kept):
    """{CRITICAL ... INFO, OTHERS: n} of a file's kept findings -- as the
    severity pop-up's ticks take them (severities.category)."""
    from src.backend.vapt.severities import TICKS, category
    out = {t: 0 for t in TICKS}
    for _key, sev, source in kept or []:
        out[category(sev, source)] += 1
    return out


def _as_written(name, read):
    """A written report's vulnerabilities as the scan keeps them (runner._as_written)."""
    from src.backend.jobs.runner import _as_written as as_written
    from src.backend.vapt.parsers.finding_schema import Finding
    return as_written(name, read, Finding)


def _screenshots_only(name, data):
    """A Word, PowerPoint, PDF or HTML document of pasted screenshots -- a few
    words around its pictures -- which the scan reads picture by picture."""
    if not str(name or "").lower().endswith(DOCUMENT_EXTS):
        return False
    try:
        from src.backend.jobs.runner import _SCREENSHOT_DOC_WORDS
        from src.backend.vapt import snapshots
        doc = snapshots.pictures_of(name, data)
        return bool(doc["pictures"]) and doc["words"] <= _SCREENSHOT_DOC_WORDS
    except Exception:
        return False


def _one(name, data):
    """(kind, reader, kept, expected) of one file (or one member of a zip /
    one sheet): kept is what the scan keeps of it (_kept), None when OCR reads
    it then; expected is (count, what was counted) of the findings the file's
    own structure holds (vapt/expected.py), or None."""
    low = name.lower()
    if low.endswith(IMAGE_EXTS):
        return "ocr", "Screenshot, read by OCR", None, None
    try:
        text = _text(name, data)
    except PermissionError:
        return "none", "Password-protected PDF", [], None
    if text is None:
        return "ocr", "Scanned PDF, read by OCR", None, None
    text = (text or "").lstrip("﻿")
    kind, reader, found = _read(name, data, text)
    est = None
    if found is not None and kind != "none":
        from src.backend.vapt.expected import expected
        n, basis = expected(name, text)
        est = (n, basis) if n is not None else None
    return kind, reader, found, est


def _read(name, data, text):
    """(kind, reader, kept) of a file whose text has been read (_one)."""
    low = name.lower()
    if not text.strip():
        # No words of its own: a document of pasted screenshots, else nothing.
        return (("ocr", "Screenshots in a document, read by OCR", None) if _screenshots_only(name, data)
                else ("none", "", []))
    from src.backend.vapt.parsers import (ALL_PARSERS, CodeScanParser, PentestReportParser, PQCParser,
                                          _split_tool_segments, parse_tool_file)
    # The output of two or more tools in one text (nmap, then Nikto): the scan
    # reads each tool's part by its own reader (parse_tool_file).
    if len(_split_tool_segments(text)) > 1:
        try:
            a, i = parse_tool_file(name, text, framework="vapt")
            found = list(a or []) + (i if isinstance(i, list) else [])
        except Exception:
            found = []
        if found:
            return "tool", ", ".join(dict.fromkeys(f.source_tool for f in found if f.source_tool)), _kept(found)
    # A tool's own reader that reads something from it. One that claims the
    # file and reads nothing gives way, as in the scan: the Nessus reader
    # claims an Acunetix XML and reads nothing; the general reader reads it.
    claimed = ""
    for parser in ALL_PARSERS:
        if isinstance(parser, (PentestReportParser, PQCParser)):
            continue
        try:
            if not parser.can_parse(name, text):
                continue
            a, i = parser.parse(name, text)
            found = list(a or []) + (i if isinstance(i, list) else [])
        except Exception:
            continue
        claimed = claimed or TOOL_NAMES.get(type(parser).__name__, type(parser).__name__)
        if found:
            tool = max(set(f.source_tool for f in found), key=[f.source_tool for f in found].count)
            if isinstance(parser, CodeScanParser) and tool == "JSON findings report":
                return "general", "General reader", _kept(found)
            return "tool", tool or claimed, _kept(found)
    # The scan's other readers, as it runs them: a findings table, the
    # last-resort reading of "Severity:" lines, the general reader.
    rows = []
    if low.endswith(".pdf"):
        from src.backend.shared.file_reader import extract_pdf_table_rows
        rows = extract_pdf_table_rows(data)
    elif low.endswith(".docx"):
        from src.backend.shared.file_reader import extract_docx_table_rows
        rows = extract_docx_table_rows(data)
    try:
        a, i = parse_tool_file(name, text, framework="vapt", table_rows=(lambda: rows) if rows else None)
        found = list(a or []) + (i if isinstance(i, list) else [])
    except Exception:
        found = []
    if found:
        # A written report the scan reads as written instead of as found here
        # (runner._written_report), and its labelled blocks when they hold more.
        if low.endswith((".docx", ".pdf", ".pptx", ".html", ".htm")):
            try:
                from src.backend.jobs.runner import _written_report
                read = _written_report(name, data, text, found)
            except Exception:
                read = None
            if read:
                if low.endswith((".docx", ".pdf", ".pptx")):
                    from src.backend.vapt.parsers.generic_report_parser import read_labelled
                    labelled = read_labelled(name, text)
                    if len(labelled) > len(read["findings"]):
                        return "general", "General reader", _kept(labelled)
                return "report", "Written report", _kept(_as_written(name, read))
        tools = [f.source_tool for f in found]
        if max(set(tools), key=tools.count) == "Pentest Report":
            return "report", "Findings table / written report", _kept(found)
        return "general", "General reader", _kept(found)
    # A tester's written report, read as written during the scan; or a
    # document of pasted screenshots, read picture by picture by OCR.
    if low.endswith(DOCUMENT_EXTS):
        try:
            from src.backend.vapt import manual_report
            read = manual_report.read_report(name, data)
            if read.get("findings") and not read.get("scanner"):
                return "report", "Written report", _kept(_as_written(name, read))
        except Exception:
            pass
        if _screenshots_only(name, data):
            return "ocr", "Screenshots in a document, read by OCR", None
    if claimed:
        return "tool", claimed, []           # the tool's own export, with nothing found in it
    return "none", "", []


def reader_status(name, data):
    """{"kind", "reader", "warning", "parts", "counts", "kept", "ocr"} for an
    uploaded file. A zip or a workbook is judged member by member (sheet by
    sheet), as the scan reads it; counts are its findings by severity tick."""
    low = str(name or "").lower()
    parts, kept = [], []
    if low.endswith((".zip", ".xlsx", ".xls")):
        from src.backend.jobs.runner import _expand_scan_containers
        units = _expand_scan_containers([{"name": name, "bytes": data, "text": None}])
    else:
        units = [{"name": name, "bytes": data}]
    for u in units:
        kind, reader, found, est = _one(u.get("name") or name, u.get("bytes") or b"")
        part = {"name": u.get("name") or name, "kind": kind, "reader": reader,
                "counts": None if found is None else counts_of(found)}
        # Fewer read than the file holds: its layout is not all its reader knows.
        if est and found is not None and est[0] > len(found):
            part["short"] = {"read": len(found), "expected": est[0], "basis": est[1]}
        parts.append(part)
        kept += found or []
    unread = [p for p in parts if p["kind"] == "none"]
    general = [p for p in parts if p["kind"] == "general"]
    if unread:
        kind = "none"
        reader = unread[0]["reader"] if len(parts) == 1 else f"{len(unread)} of {len(parts)} parts unreadable"
        warning = ("This PDF is password-protected: no reader can open it. Upload an unlocked copy."
                   if unread[0]["reader"] == "Password-protected PDF" and len(parts) == 1 else NO_READER)
        if len(parts) > 1:
            warning += " Not read: " + ", ".join(p["name"] for p in unread[:5])
    elif general:
        kind, reader, warning = "general", "General reader", GENERAL
    else:
        kinds = [p["kind"] for p in parts]
        kind = "tool" if "tool" in kinds else kinds[0] if kinds else "none"
        reader = ", ".join(dict.fromkeys(p["reader"] for p in parts if p["reader"]))
        warning = "" if parts else NO_READER
    # A file read only in part is said, whatever else is: no finding may go
    # missing unseen (vapt/expected.py).
    short = [dict(p["short"], name=p["name"]) for p in parts if p.get("short")]
    if short and kind != "none":
        s0 = short[0]
        warning = (SHORT.format(**s0) if len(parts) == 1 else
                   SHORT_PARTS + " " + "; ".join(f"{x['name']}: {x['read']} of about {x['expected']}" for x in short[:5]))
    # Its findings by severity, before the scan, one of each across its parts
    # as across the session's files (session_counts). OCR reads what "ocr"
    # names during the scan: those are counted then.
    first = {}
    for k, sev, src in kept:
        first.setdefault(k, (k, sev, src))
    kept = list(first.values())
    return {"kind": kind, "reader": reader, "warning": warning, "parts": parts,
            "counts": counts_of(kept), "kept": kept, "ocr": any(p["counts"] is None for p in parts),
            "short": short if kind != "none" else []}


def pqc_reader_status(name, data):
    """reader_status for a file of a PQC session: one reader, the PQC scanner,
    and the findings it holds by severity, read as the scan reads them. Nothing
    of it falls under Others, and its INFO is a quantum-safe finding."""
    from src.backend.vapt.parsers import parse_tool_file
    low = str(name or "").lower()
    if low.endswith((".zip", ".xlsx", ".xls")):
        from src.backend.jobs.runner import _expand_scan_containers
        units = _expand_scan_containers([{"name": name, "bytes": data, "text": None}])
    else:
        units = [{"name": name, "bytes": data}]
    found, ocr, locked = [], False, False
    for u in units:
        unit = u.get("name") or name
        if unit.lower().endswith(IMAGE_EXTS):
            ocr = True
            continue
        try:
            text = _text(unit, u.get("bytes") or b"")
        except PermissionError:
            locked = True
            continue
        if text is None:
            ocr = True
            continue
        a, i = parse_tool_file(unit, (text or "").lstrip("\ufeff"), framework="pqc")
        found += list(a or []) + (i if isinstance(i, list) else [])
    kept = _kept(found)
    if locked and not found:
        return {"kind": "none", "reader": "Password-protected PDF", "parts": [], "counts": counts_of(kept), "kept": kept,
                "warning": "This PDF is password-protected: no reader can open it. Upload an unlocked copy.",
                "ocr": False, "short": []}
    reader = "PQC scanner" + (", read by OCR during the scan" if ocr and not found else "")
    return {"kind": "ocr" if ocr and not found else "tool", "reader": reader, "warning": "", "parts": [],
            "counts": counts_of(kept), "kept": kept, "ocr": ocr, "short": []}


def session_counts(statuses):
    """The session's findings by severity, before the scan: each file's kept
    findings, one of each key across the files, the first file's, as the scan
    keeps them (runner's _seen_dedup_keys)."""
    seen, kept = set(), []
    for st in statuses:
        for k, sev, src in st.get("kept") or []:
            if k not in seen:
                seen.add(k)
                kept.append((k, sev, src))
    return counts_of(kept)
