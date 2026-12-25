# -*- coding: utf-8 -*-
"""A file's personal-data-bearing content, by kind.

    structured / semi-structured   CSV, TSV, Excel (.xlsx), JSON, JSON lines: fields and their values,
                                   judged like database columns (a column D of Aadhaar numbers is found
                                   whatever its header says)
    unstructured                   text, logs, PDF, Word (.docx), HTML, XML: the text, page by page,
                                   searched for personal data
    images                         .png / .jpg read by OCR, only when the source asks for it (slow)

A password-protected file is not opened: it is reported as protected, which is itself what DPDP-10
asks of personal data at rest.
"""
import csv
import io
import json
import os
import re
import zipfile
from typing import Dict, List, Optional

STRUCTURED = (".csv", ".tsv", ".xlsx", ".xlsm", ".json", ".jsonl", ".ndjson")
TEXT = (".txt", ".log", ".md", ".xml", ".html", ".htm", ".sql", ".yaml", ".yml", ".ini", ".conf", ".eml")
DOCS = (".pdf", ".docx")
IMAGES = (".png", ".jpg", ".jpeg", ".tif", ".tiff", ".bmp")
SUPPORTED = STRUCTURED + TEXT + DOCS + IMAGES
_OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


class Unreadable(Exception):
    pass


def kind_of(name: str) -> str:
    e = os.path.splitext(name.lower())[1]
    if e in STRUCTURED:
        return "Structured" if e in (".csv", ".tsv", ".xlsx", ".xlsm") else "Semi-structured"
    if e in IMAGES:
        return "Image"
    if e in TEXT + DOCS:
        return "Unstructured"
    return ""


def _decode(data: bytes) -> str:
    for enc in ("utf-8-sig", "utf-16", "cp1252"):
        try:
            s = data.decode(enc)
            if enc == "utf-16" and not data[:2] in (b"\xff\xfe", b"\xfe\xff"):
                continue
            return s
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1", "replace")


def _flatten(obj, prefix: str, out: Dict[str, list], limit: int):
    if isinstance(obj, dict):
        for k, v in obj.items():
            _flatten(v, f"{prefix}.{k}" if prefix else str(k), out, limit)
    elif isinstance(obj, list):
        for v in obj[:limit]:
            _flatten(v, prefix, out, limit)
    else:
        vals = out.setdefault(prefix or "value", [])
        if len(vals) < limit:
            vals.append(obj)


def read(name: str, data: bytes, sample_rows: int = 1000, ocr: bool = False) -> dict:
    """{kind, parts: [{label, fields|text}], rows, protection, note}. Raises Unreadable."""
    ext = os.path.splitext(name.lower())[1]
    out = {"kind": kind_of(name), "parts": [], "rows": 0, "protection": "", "note": ""}

    if ext in (".xlsx", ".xlsm", ".docx") and data[:8] == _OLE:
        out["protection"] = "Password protected"
        return out
    if ext == ".pdf" and b"/Encrypt" in data[-4096:] + data[:4096]:
        out["protection"] = "Password protected"
        return out

    if ext in (".csv", ".tsv"):
        text = _decode(data)
        dialect = "excel-tab" if ext == ".tsv" else "excel"
        rows = csv.reader(io.StringIO(text), dialect=dialect)
        header = next(rows, None) or []
        fields: Dict[str, list] = {h or f"column {i + 1}": [] for i, h in enumerate(header)}
        keys = list(fields)
        total = 0
        for r in rows:
            total += 1
            if total <= sample_rows:
                for i, v in enumerate(r[:len(keys)]):
                    fields[keys[i]].append(v)
        out["rows"] = total
        out["parts"].append({"label": "", "fields": fields})
        return out

    if ext in (".xlsx", ".xlsm"):
        import openpyxl
        try:
            wb = openpyxl.load_workbook(io.BytesIO(data), read_only=True, data_only=True)
        except Exception as exc:
            raise Unreadable(f"not a readable Excel file ({type(exc).__name__})") from exc
        try:
            for ws in wb.worksheets:
                it = ws.iter_rows(values_only=True)
                header = next(it, None)
                if not header:
                    continue
                cols = [str(h) if h not in (None, "") else f"column {openpyxl.utils.get_column_letter(i + 1)}"
                        for i, h in enumerate(header)]
                fields = {c: [] for c in cols}
                total = 0
                for r in it:
                    if not any(v not in (None, "") for v in r):
                        continue
                    total += 1
                    if total <= sample_rows:
                        for i, v in enumerate(r[:len(cols)]):
                            fields[cols[i]].append(v)
                out["rows"] += total
                out["parts"].append({"label": f"sheet {ws.title}", "fields": fields, "rows": total})
        finally:
            wb.close()
        return out

    if ext in (".json", ".jsonl", ".ndjson"):
        text = _decode(data)
        fields: Dict[str, list] = {}
        if ext == ".json":
            try:
                obj = json.loads(text)
            except ValueError as exc:
                raise Unreadable("not valid JSON") from exc
            if isinstance(obj, list):
                records = obj
            elif isinstance(obj, dict):
                lists = [v for v in obj.values() if isinstance(v, list) and v and isinstance(v[0], dict)]
                records = lists[0] if lists else [obj]
            else:
                records = [obj]
        else:
            records = []
            for line in text.splitlines():
                line = line.strip()
                if line:
                    try:
                        records.append(json.loads(line))
                    except ValueError:
                        continue
        out["rows"] = len(records)
        for rec in records[:sample_rows]:
            _flatten(rec, "", fields, sample_rows)
        out["parts"].append({"label": "", "fields": fields})
        return out

    if ext in TEXT:
        text = _decode(data)
        if ext in (".html", ".htm", ".xml"):
            text = re.sub(r"<[^>]+>", " ", text)
        out["parts"].append({"label": "", "text": text})
        return out

    if ext == ".pdf":
        import pdfplumber
        try:
            with pdfplumber.open(io.BytesIO(data)) as pdf:
                for i, page in enumerate(pdf.pages):
                    out["parts"].append({"label": f"page {i + 1}", "text": page.extract_text() or ""})
        except Exception as exc:
            raise Unreadable(f"not a readable PDF ({type(exc).__name__})") from exc
        if not any(p["text"].strip() for p in out["parts"]):
            out["note"] = "no text layer (a scan): read it with OCR to search it"
        return out

    if ext == ".docx":
        try:
            import docx
            d = docx.Document(io.BytesIO(data))
        except (zipfile.BadZipFile, KeyError, ValueError) as exc:
            raise Unreadable("not a readable Word file") from exc
        parts = [p.text for p in d.paragraphs]
        for ti, table in enumerate(d.tables):
            for row in table.rows:
                parts.append("  ".join(c.text for c in row.cells))
        out["parts"].append({"label": "", "text": "\n".join(parts)})
        return out

    if ext in IMAGES:
        if not ocr:
            out["note"] = "an image: turn on 'Read images (OCR)' to search it"
            return out
        try:
            from src.backend.shared.file_reader import ocr_image_row_text
            text = ocr_image_row_text(data)
        except Exception as exc:                          # pragma: no cover - depends on the OCR models
            raise Unreadable(f"OCR failed ({type(exc).__name__})") from exc
        if not text:
            out["note"] = "OCR is not available on this appliance"
        out["parts"].append({"label": "OCR", "text": text or ""})
        return out

    raise Unreadable("this kind of file is not read")
