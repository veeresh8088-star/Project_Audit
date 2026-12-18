# -*- coding: utf-8 -*-
"""A questionnaire's content and the rules that read it.

Content is JSON:

    {"sections": [{"key": "s1", "title": "...", "description": "...",
                   "questions": [{"key": "q1", "text": "...", "help": "...", "type": "single",
                                  "required": true, "reference": "Section 6", "category": "Consent",
                                  "options": [{"value": "no", "label": "No", "weight": 5,
                                               "risk": {"title": "...", "category": "...",
                                                        "likelihood": 4, "impact": 4},
                                               "trigger": "vendor-privacy-check"}],
                                  "show_if": {"question": "q0", "in": ["yes"]},
                                  "min": 0, "max": 100}]}]}

Types: yes_no, single, multi, text, number, date, file. An option's weight (0-100) is its
risk; the assessment's score is the answered weight over the most it could have been,
0 (no risk) to 100. An option may raise a risk in the register, or start a follow-up
assessment from another template (by its code), when the assessment is submitted.
show_if hides a question unless an earlier question's answer is one of the values
listed; a hidden question is neither required nor scored.
"""
import csv
import io
import json
import re
from typing import Dict, Iterable, List, Optional, Tuple

QTYPES = ("yes_no", "single", "multi", "text", "number", "date", "file")
OPTION_TYPES = ("yes_no", "single", "multi")
TYPE_LABELS = {"yes_no": "Yes / No", "single": "One choice", "multi": "Several choices", "text": "Text",
               "number": "Number", "date": "Date", "file": "File upload"}

_KEY_RE = re.compile(r"^[A-Za-z0-9_\-]{1,40}$")
_VALUE_RE = re.compile(r"^[A-Za-z0-9_ .\-]{1,60}$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
MAX_SECTIONS = 200
MAX_QUESTIONS = 1000
MAX_TEXT_ANSWER = 5000


class ContentError(ValueError):
    """A template's content is not valid; the message says where."""


def slug(text: str, limit: int = 60) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", str(text or "").strip().lower()).strip("_")
    return (s or "x")[:limit]


def _str(v, field: str, where: str, lo: int = 0, hi: int = 1000) -> str:
    s = "" if v is None else str(v).strip()
    if len(s) < lo:
        raise ContentError(f"{where}: {field} is required.")
    if len(s) > hi:
        raise ContentError(f"{where}: {field} is longer than {hi} characters.")
    return s


def _int_1_5(v, field: str, where: str) -> int:
    try:
        n = int(v)
    except (TypeError, ValueError):
        raise ContentError(f"{where}: {field} must be a number from 1 to 5.")
    if not 1 <= n <= 5:
        raise ContentError(f"{where}: {field} must be from 1 to 5.")
    return n


def _weight(v, where: str) -> float:
    if v in (None, ""):
        return 0.0
    try:
        w = float(v)
    except (TypeError, ValueError):
        raise ContentError(f"{where}: weight must be a number from 0 to 100.")
    if not 0 <= w <= 100:
        raise ContentError(f"{where}: weight must be from 0 to 100.")
    return w


def _option(o, where: str) -> dict:
    if isinstance(o, str):
        o = {"label": o}
    if not isinstance(o, dict):
        raise ContentError(f"{where}: an option must be a label or an object.")
    label = _str(o.get("label") or o.get("value"), "the option's label", where, 1, 200)
    value = str(o.get("value") or slug(label)).strip()
    if not _VALUE_RE.match(value):
        raise ContentError(f"{where}: option value '{value}' may use letters, digits, space, '.', '_' and '-' only.")
    out = {"value": value, "label": label, "weight": _weight(o.get("weight"), f"{where}, option '{label}'")}
    risk = o.get("risk")
    if risk:
        if not isinstance(risk, dict):
            raise ContentError(f"{where}, option '{label}': risk must be an object.")
        rw = f"{where}, option '{label}', risk"
        out["risk"] = {"title": _str(risk.get("title"), "title", rw, 1, 300),
                       "category": _str(risk.get("category"), "category", rw, 0, 100),
                       "likelihood": _int_1_5(risk.get("likelihood", 3), "likelihood", rw),
                       "impact": _int_1_5(risk.get("impact", 3), "impact", rw)}
    trig = o.get("trigger")
    if trig:
        t = str(trig).strip()
        if not re.match(r"^[a-z0-9][a-z0-9_\-]{0,79}$", t):
            raise ContentError(f"{where}, option '{label}': trigger must be a template code.")
        out["trigger"] = t
    return out


def normalize(content) -> dict:
    """The content checked and in its canonical shape, or ContentError naming the first problem."""
    if isinstance(content, str):
        try:
            content = json.loads(content)
        except ValueError:
            raise ContentError("The questionnaire is not valid JSON.")
    if not isinstance(content, dict) or not isinstance(content.get("sections"), list):
        raise ContentError("The questionnaire needs a list of sections.")
    secs = content["sections"]
    if not secs:
        raise ContentError("Add at least one section.")
    if len(secs) > MAX_SECTIONS:
        raise ContentError(f"At most {MAX_SECTIONS} sections.")
    seen_keys, options_of, out_secs, n_q = set(), {}, [], 0
    for si, s in enumerate(secs, 1):
        if not isinstance(s, dict):
            raise ContentError(f"Section {si} is not an object.")
        skey = str(s.get("key") or f"s{si}").strip()
        if not _KEY_RE.match(skey):
            raise ContentError(f"Section {si}: key '{skey}' may use letters, digits, '_' and '-' (up to 40).")
        if skey in seen_keys:
            raise ContentError(f"Section {si}: key '{skey}' is used twice.")
        seen_keys.add(skey)
        where_s = f"Section '{s.get('title') or skey}'"
        qs = s.get("questions") or []
        if not isinstance(qs, list):
            raise ContentError(f"{where_s}: questions must be a list.")
        out_qs = []
        for qi, q in enumerate(qs, 1):
            n_q += 1
            if n_q > MAX_QUESTIONS:
                raise ContentError(f"At most {MAX_QUESTIONS} questions.")
            if not isinstance(q, dict):
                raise ContentError(f"{where_s}, question {qi} is not an object.")
            qkey = str(q.get("key") or f"q{n_q}").strip()
            where = f"{where_s}, question {qi}"
            if not _KEY_RE.match(qkey):
                raise ContentError(f"{where}: key '{qkey}' may use letters, digits, '_' and '-' (up to 40).")
            if qkey in seen_keys:
                raise ContentError(f"{where}: key '{qkey}' is used twice.")
            seen_keys.add(qkey)
            qtype = str(q.get("type") or "yes_no").strip()
            if qtype not in QTYPES:
                raise ContentError(f"{where}: type '{qtype}' is not one of {', '.join(QTYPES)}.")
            oq = {"key": qkey, "text": _str(q.get("text"), "the question", where, 1, 1000), "type": qtype,
                  "required": bool(q.get("required", True)),
                  "help": _str(q.get("help"), "help", where, 0, 1000),
                  "reference": _str(q.get("reference"), "reference", where, 0, 120),
                  "category": _str(q.get("category"), "category", where, 0, 100)}
            if qtype in OPTION_TYPES:
                opts = q.get("options")
                if qtype == "yes_no" and not opts:
                    opts = [{"value": "yes", "label": "Yes"}, {"value": "no", "label": "No"}]
                if not isinstance(opts, list) or not opts:
                    raise ContentError(f"{where}: add the answer options.")
                if qtype == "single" and len(opts) < 2:
                    raise ContentError(f"{where}: a one-choice question needs at least two options.")
                norm = [_option(o, where) for o in opts]
                vals = [o["value"] for o in norm]
                if len(set(vals)) != len(vals):
                    raise ContentError(f"{where}: two options have the same value.")
                oq["options"] = norm
                options_of[qkey] = set(vals)
            if qtype == "number":
                for b in ("min", "max"):
                    if q.get(b) not in (None, ""):
                        try:
                            oq[b] = float(q[b])
                        except (TypeError, ValueError):
                            raise ContentError(f"{where}: {b} must be a number.")
            cond = q.get("show_if")
            if cond:
                if not isinstance(cond, dict) or not cond.get("question"):
                    raise ContentError(f"{where}: show_if needs the question it depends on.")
                ref = str(cond["question"]).strip()
                if ref not in options_of:
                    raise ContentError(f"{where}: show_if must name an EARLIER question that has options "
                                       f"('{ref}' is not one).")
                vals = cond.get("in")
                if isinstance(vals, str):
                    vals = [vals]
                if not vals or not isinstance(vals, list):
                    raise ContentError(f"{where}: show_if needs the answers that show this question.")
                vals = [str(v).strip() for v in vals]
                bad = [v for v in vals if v not in options_of[ref]]
                if bad:
                    raise ContentError(f"{where}: show_if answer '{bad[0]}' is not an option of '{ref}'.")
                oq["show_if"] = {"question": ref, "in": vals}
            out_qs.append(oq)
        out_secs.append({"key": skey, "title": _str(s.get("title"), "the title", f"Section {si}", 1, 200),
                         "description": _str(s.get("description"), "description", where_s, 0, 1000),
                         "questions": out_qs})
    if n_q == 0:
        raise ContentError("Add at least one question.")
    out = {"sections": out_secs}
    derived = content.get("derived_risks") or []
    if derived:
        if not isinstance(derived, list):
            raise ContentError("derived_risks must be a list.")
        qm = {q["key"]: q for s in out_secs for q in s["questions"]}
        out_d, dkeys = [], set()
        for i, d in enumerate(derived, 1):
            where = f"Derived risk {i}"
            if not isinstance(d, dict):
                raise ContentError(f"{where} is not an object.")
            dkey = str(d.get("key") or f"d{i}")
            if not _KEY_RE.match(dkey) or dkey in dkeys:
                raise ContentError(f"{where}: key '{dkey}' is not valid or is used twice.")
            dkeys.add(dkey)
            pair = {}
            for f in ("likelihood_from", "impact_from"):
                ref = str(d.get(f) or "")
                q = qm.get(ref)
                if not q or q["type"] != "single" or any(o["value"] not in ("1", "2", "3", "4", "5") for o in q["options"]):
                    raise ContentError(f"{where}: {f} must name a one-choice question answered 1 to 5.")
                pair[f] = ref
            out_d.append({"key": dkey, "title": _str(d.get("title"), "title", where, 1, 300),
                          "category": _str(d.get("category"), "category", where, 0, 100), **pair})
        out["derived_risks"] = out_d
    return out


def derived_risks(content: dict, answers: dict) -> List[dict]:
    """Risks whose likelihood and impact come from two answers (e.g. a DPIA's harm questions)."""
    shown, out = visible_keys(content, answers), []
    for d in content.get("derived_risks", []):
        li, im = answers.get(d["likelihood_from"]), answers.get(d["impact_from"])
        if d["likelihood_from"] in shown and d["impact_from"] in shown and li and im:
            out.append({"source_key": f"d:{d['key']}", "title": d["title"], "category": d.get("category", ""),
                        "likelihood": int(li), "impact": int(im),
                        "description": "Set by the answers on the likelihood and severity of harm."})
    return out


def questions(content: dict) -> Iterable[Tuple[dict, dict]]:
    for s in content.get("sections", []):
        for q in s.get("questions", []):
            yield s, q


def question_map(content: dict) -> Dict[str, dict]:
    return {q["key"]: q for _, q in questions(content)}


def section_of(content: dict) -> Dict[str, str]:
    return {q["key"]: s["key"] for s, q in questions(content)}


def _matches(value, wanted: List[str]) -> bool:
    if isinstance(value, list):
        return any(str(v) in wanted for v in value)
    return value is not None and str(value) in wanted


def visible_keys(content: dict, answers: Dict[str, object]) -> set:
    """The questions shown for these answers: a question whose show_if is not met is hidden,
    and so is one that depends on a hidden question."""
    shown = set()
    for _, q in questions(content):
        cond = q.get("show_if")
        if not cond or (cond["question"] in shown and _matches(answers.get(cond["question"]), cond["in"])):
            shown.add(q["key"])
    return shown


def check_answer(q: dict, value):
    """The answer in its stored shape, or ValueError saying what is wrong with it. None clears it."""
    if value is None or value == "" or value == []:
        return None
    t = q["type"]
    if t in ("yes_no", "single"):
        v = str(value)
        if v not in {o["value"] for o in q["options"]}:
            raise ValueError(f"'{v}' is not an answer to \"{q['text'][:80]}\".")
        return v
    if t == "multi":
        vals = value if isinstance(value, list) else [value]
        allowed = {o["value"] for o in q["options"]}
        out = []
        for v in vals:
            v = str(v)
            if v not in allowed:
                raise ValueError(f"'{v}' is not an answer to \"{q['text'][:80]}\".")
            if v not in out:
                out.append(v)
        return out
    if t == "number":
        try:
            n = float(value)
        except (TypeError, ValueError):
            raise ValueError(f"\"{q['text'][:80]}\" needs a number.")
        if "min" in q and n < q["min"]:
            raise ValueError(f"\"{q['text'][:80]}\": at least {q['min']:g}.")
        if "max" in q and n > q["max"]:
            raise ValueError(f"\"{q['text'][:80]}\": at most {q['max']:g}.")
        return int(n) if n == int(n) else n
    if t == "date":
        v = str(value).strip()
        if not _DATE_RE.match(v):
            raise ValueError(f"\"{q['text'][:80]}\" needs a date (YYYY-MM-DD).")
        return v
    if t == "file":
        raise ValueError(f"\"{q['text'][:80]}\" is answered by uploading a file.")
    v = str(value)
    if len(v) > MAX_TEXT_ANSWER:
        raise ValueError(f"\"{q['text'][:80]}\": at most {MAX_TEXT_ANSWER} characters.")
    return v


def is_answered(q: dict, value, n_files: int = 0) -> bool:
    if q["type"] == "file":
        return n_files > 0
    return value not in (None, "", [])


def missing_required(content: dict, answers: dict, files_by_key: Dict[str, int]) -> List[str]:
    shown = visible_keys(content, answers)
    return [q["key"] for _, q in questions(content)
            if q["key"] in shown and q.get("required")
            and not is_answered(q, answers.get(q["key"]), files_by_key.get(q["key"], 0))]


def progress(content: dict, answers: dict, files_by_key: Dict[str, int]) -> dict:
    shown = visible_keys(content, answers)
    total = done = 0
    for _, q in questions(content):
        if q["key"] in shown:
            total += 1
            done += is_answered(q, answers.get(q["key"]), files_by_key.get(q["key"], 0))
    return {"answered": done, "total": total, "percent": round(100 * done / total) if total else 0}


def score(content: dict, answers: dict) -> Optional[float]:
    """0 (no risk) to 100, over the shown questions with weighted options that are answered;
    None when none is."""
    shown = visible_keys(content, answers)
    got = most = 0.0
    for _, q in questions(content):
        if q["key"] not in shown or q["type"] not in OPTION_TYPES:
            continue
        val = answers.get(q["key"])
        if val in (None, "", []):
            continue
        weights = {o["value"]: o.get("weight", 0) for o in q["options"]}
        if q["type"] == "multi":
            top = sum(w for w in weights.values() if w > 0)
            sel = sum(weights.get(v, 0) for v in (val if isinstance(val, list) else [val]))
        else:
            top = max(weights.values()) if weights else 0
            sel = weights.get(str(val), 0)
        if top <= 0:
            continue
        got += min(sel, top)
        most += top
    if most <= 0:
        return None
    return round(100.0 * got / most, 1)


def _selected_options(q: dict, val) -> List[dict]:
    vals = val if isinstance(val, list) else [val]
    return [o for o in q.get("options", []) if o["value"] in [str(v) for v in vals]]


def raised_risks(content: dict, answers: dict) -> List[dict]:
    """The register entries the answers raise: one per selected option that carries a risk."""
    shown, out = visible_keys(content, answers), []
    for _, q in questions(content):
        if q["key"] not in shown or q["type"] not in OPTION_TYPES:
            continue
        for o in _selected_options(q, answers.get(q["key"])):
            r = o.get("risk")
            if r:
                out.append({"source_key": f"q:{q['key']}:{o['value']}", "title": r["title"],
                            "category": r.get("category") or q.get("category") or "",
                            "likelihood": r["likelihood"], "impact": r["impact"],
                            "description": f"Raised by the answer \"{o['label']}\" to: {q['text']}"})
    return out


def triggers(content: dict, answers: dict) -> List[Tuple[str, str]]:
    """(template code, why) for each follow-up assessment the answers ask for."""
    shown, out, seen = visible_keys(content, answers), [], set()
    for _, q in questions(content):
        if q["key"] not in shown or q["type"] not in OPTION_TYPES:
            continue
        for o in _selected_options(q, answers.get(q["key"])):
            code = o.get("trigger")
            if code and code not in seen:
                seen.add(code)
                out.append((code, f"Answer \"{o['label']}\" to: {q['text'][:200]}"))
    return out


def prefill(content: dict, old_answers: dict) -> dict:
    """The answers of an earlier assessment that still fit this content (same key, valid answer)."""
    qm, out = question_map(content), {}
    for k, v in (old_answers or {}).items():
        q = qm.get(k)
        if q is None or q["type"] == "file":
            continue
        try:
            nv = check_answer(q, v)
        except ValueError:
            continue
        if nv is not None:
            out[k] = nv
    return out


def answer_text(q: dict, value) -> str:
    """An answer as a person reads it (option labels, not values)."""
    if value in (None, "", []):
        return ""
    if q["type"] in OPTION_TYPES:
        labels = {o["value"]: o["label"] for o in q["options"]}
        vals = value if isinstance(value, list) else [value]
        return "; ".join(labels.get(str(v), str(v)) for v in vals)
    return str(value)


# ── Spreadsheet import and export ────────────────────────────────────────────
# One row per question. Options are "Label [weight]" separated by ";", e.g.
# "Yes [0]; Partly [3]; No [6]". "Show if" is "<question key> = <value>|<value>".
# "Option rules" holds the options' risks and triggers as JSON, when there are any.

SHEET_COLUMNS = ["Section", "Section key", "Section description", "Key", "Question", "Type", "Required", "Options", "Show if",
                 "Reference", "Category", "Help", "Option rules"]
_HEADER_ALIASES = {
    "section": "Section", "section title": "Section", "domain": "Section", "area": "Section",
    "section key": "Section key", "section description": "Section description", "key": "Key", "id": "Key", "question id": "Key",
    "question": "Question", "questions": "Question", "question text": "Question", "control": "Question",
    "requirement": "Question", "type": "Type", "answer type": "Type", "response type": "Type",
    "required": "Required", "mandatory": "Required", "options": "Options", "choices": "Options",
    "answers": "Options", "show if": "Show if", "condition": "Show if", "reference": "Reference",
    "clause": "Reference", "article": "Reference", "category": "Category", "help": "Help",
    "guidance": "Help", "option rules": "Option rules",
}
_TYPE_ALIASES = {"yes/no": "yes_no", "yes / no": "yes_no", "yesno": "yes_no", "boolean": "yes_no",
                 "one choice": "single", "single choice": "single", "choice": "single", "dropdown": "single",
                 "radio": "single", "several choices": "multi", "multiple choice": "multi",
                 "multi choice": "multi", "checkbox": "multi", "checkboxes": "multi", "text": "text",
                 "free text": "text", "number": "number", "numeric": "number", "date": "date",
                 "file": "file", "file upload": "file", "attachment": "file", "upload": "file"}
_OPT_RE = re.compile(r"^(.*?)\s*(?:\[\s*([0-9.]+)\s*\])?$")


def _fmt_options(q: dict) -> str:
    if q["type"] not in OPTION_TYPES:
        return ""
    return "; ".join(f"{o['value']}={o['label']} [{o.get('weight', 0):g}]" for o in q["options"])


_OPT_VALUE_RE = re.compile(r"^([A-Za-z0-9_.\-]{1,60})=(.+)$")


def to_rows(content: dict) -> List[dict]:
    rows = []
    for s, q in questions(content):
        rules = {o["value"]: {k: o[k] for k in ("risk", "trigger") if o.get(k)}
                 for o in q.get("options", []) if o.get("risk") or o.get("trigger")}
        cond = q.get("show_if")
        rows.append({"Section": s["title"], "Section key": s["key"], "Section description": s.get("description", ""), "Key": q["key"], "Question": q["text"],
                     "Type": q["type"], "Required": "yes" if q.get("required") else "no",
                     "Options": _fmt_options(q),
                     "Show if": f"{cond['question']} = {'|'.join(cond['in'])}" if cond else "",
                     "Reference": q.get("reference", ""), "Category": q.get("category", ""),
                     "Help": q.get("help", ""), "Option rules": json.dumps(rules) if rules else ""})
    return rows


def from_rows(rows: List[dict]) -> dict:
    """Content from spreadsheet rows. Only the question is needed; a row with no type is Yes / No."""
    secs: Dict[str, dict] = {}
    order: List[str] = []
    n = 0
    for i, raw in enumerate(rows, 2):
        row = {}
        for k, v in raw.items():
            name = _HEADER_ALIASES.get(str(k or "").strip().lower())
            if name and name not in row:
                row[name] = "" if v is None else str(v).strip()
        text = row.get("Question", "")
        if not text:
            continue
        n += 1
        sec_title = row.get("Section") or "General"
        skey = row.get("Section key") or slug(sec_title, 40)
        if skey not in secs:
            secs[skey] = {"key": skey, "title": sec_title[:200], "description": row.get("Section description", ""), "questions": []}
            order.append(skey)
        qtype = _TYPE_ALIASES.get(row.get("Type", "").strip().lower(), row.get("Type", "").strip().lower() or "")
        opts_raw = [p.strip() for p in row.get("Options", "").split(";") if p.strip()]
        if not qtype:
            qtype = "single" if opts_raw else "yes_no"
        q = {"key": row.get("Key") or f"q{n}", "text": text, "type": qtype,
             "required": row.get("Required", "yes").strip().lower() not in ("no", "n", "false", "0", "optional"),
             "reference": row.get("Reference", ""), "category": row.get("Category", ""), "help": row.get("Help", "")}
        if qtype in OPTION_TYPES and opts_raw:
            rules = {}
            if row.get("Option rules"):
                try:
                    rules = json.loads(row["Option rules"])
                except ValueError:
                    raise ContentError(f"Row {i}: 'Option rules' is not valid JSON.")
            opts = []
            for p in opts_raw:
                mv = _OPT_VALUE_RE.match(p)
                value, p = (mv.group(1), mv.group(2).strip()) if mv else (None, p)
                m = _OPT_RE.match(p)
                label, w = (m.group(1).strip(), m.group(2)) if m else (p, None)
                o = {"label": label, "value": value or slug(label), "weight": float(w) if w else 0}
                o.update(rules.get(o["value"], {}))
                opts.append(o)
            q["options"] = opts
        if row.get("Show if"):
            m = re.match(r"^\s*([A-Za-z0-9_\-]+)\s*(?:=|in)\s*(.+)$", row["Show if"])
            if not m:
                raise ContentError(f"Row {i}: 'Show if' should read like: q3 = yes|partly")
            q["show_if"] = {"question": m.group(1), "in": [v.strip() for v in re.split(r"[|;,]", m.group(2)) if v.strip()]}
        secs[skey]["questions"].append(q)
    if not n:
        raise ContentError("No questions found: the sheet needs a 'Question' column.")
    return normalize({"sections": [secs[k] for k in order]})


def export_xlsx(name: str, content: dict) -> bytes:
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill
    wb = Workbook()
    ws = wb.active
    ws.title = "Questions"
    ws.append(SHEET_COLUMNS)
    for c in ws[1]:
        c.font = Font(bold=True)
        c.fill = PatternFill("solid", fgColor="DCE6F1")
    for r in to_rows(content):
        ws.append([r[c] for c in SHEET_COLUMNS])
    for col, width in zip("ABCDEFGHIJKLM", (24, 14, 30, 10, 60, 10, 9, 36, 18, 16, 18, 40, 30)):
        ws.column_dimensions[col].width = width
    info = wb.create_sheet("About")
    info.append(["Template", name])
    info.append(["Types", ", ".join(QTYPES)])
    info.append(["Options", "value=Label [weight]; value=Label [weight] ... (weight 0-100 = risk of that answer; "
                            "'value=' may be left out, the label then gives the value)"])
    info.append(["Show if", "<question key> = <option value>|<option value>"])
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def import_file(filename: str, data: bytes) -> dict:
    """Content from an uploaded .xlsx, .csv or .json questionnaire."""
    name = (filename or "").lower()
    if name.endswith(".json"):
        try:
            obj = json.loads(data.decode("utf-8-sig"))
        except (UnicodeDecodeError, ValueError):
            raise ContentError("The file is not valid JSON.")
        return normalize(obj.get("content", obj) if isinstance(obj, dict) else obj)
    if name.endswith(".csv"):
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = data.decode("cp1252", errors="replace")
        return from_rows(list(csv.DictReader(io.StringIO(text))))
    if name.endswith(".xlsx") or name.endswith(".xlsm"):
        from openpyxl import load_workbook
        try:
            wb = load_workbook(io.BytesIO(data), read_only=True, data_only=True)
        except Exception:
            raise ContentError("The Excel file could not be read.")
        ws = wb["Questions"] if "Questions" in wb.sheetnames else wb.worksheets[0]
        rows = list(ws.iter_rows(values_only=True))
        if not rows:
            raise ContentError("The sheet is empty.")
        head = [str(h or "").strip() for h in rows[0]]
        return from_rows([dict(zip(head, r)) for r in rows[1:]])
    raise ContentError("Import an Excel (.xlsx), CSV or JSON file.")
