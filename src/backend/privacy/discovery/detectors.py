# -*- coding: utf-8 -*-
"""Personal data types and how each is recognised.

A value is recognised by what it is, not by what its column is called: 950 of 1,000 values of a
column named col7 that pass the Aadhaar checksum make col7 an Aadhaar column. The column's name is
a hint only: it raises the confidence, and it is all there is for data without a fixed shape
(names, addresses, health details), which is therefore reported as "likely" for the auditor to
confirm.

The checks:
  Aadhaar   12 digits, the first 2-9, and the Verhoeff check digit UIDAI uses
  PAN       5 letters, 4 digits, a letter; the 4th letter is the holder's kind (P person, C company ...)
  Card      13-19 digits passing the Luhn check, starting as card networks do (2-6)
  GSTIN     state code, the holder's PAN, entity number, Z, check character
  IFSC      4 letters, 0, 6 letters or digits
  Mobile    an Indian mobile number (6-9 and 9 more digits, +91 / 0 optional)
  Passport, Voter ID, bank account: shapes shared by other numbers, so in text they count only
            next to their own words ("passport", "EPIC", "account no")

Nothing found is kept as it is: mask() keeps the last four characters at most.
"""
import math
import re
from datetime import date, datetime
from typing import Dict, Iterable, List, Optional

# ── checks ───────────────────────────────────────────────────────────────────
_VD = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
       [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
       [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
       [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]
_VP = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
       [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
       [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]]
_VINV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def verhoeff_ok(digits: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VD[c][_VP[i % 8][int(ch)]]
    return c == 0


def verhoeff_digit(digits: str) -> str:
    """The check digit that completes `digits` (used to make test data)."""
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VD[c][_VP[(i + 1) % 8][int(ch)]]
    return str(_VINV[c])


def luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        n = int(ch)
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0


def _digits(s: str) -> str:
    return re.sub(r"\D", "", s)


def _aadhaar(s: str) -> bool:
    d = _digits(s)
    return len(d) == 12 and d[0] not in "01" and len(set(d)) > 2 and verhoeff_ok(d)


def _card(s: str) -> bool:
    d = _digits(s)
    return 13 <= len(d) <= 19 and d[0] in "23456" and len(set(d)) > 2 and luhn_ok(d)


def _gstin(s: str) -> bool:
    s = s.upper()
    return 1 <= int(s[:2]) <= 38 if s[:2].isdigit() else False


def _mobile(s: str) -> bool:
    d = _digits(s)
    if len(d) == 12 and d.startswith("91"):
        d = d[2:]
    elif len(d) == 11 and d.startswith("0"):
        d = d[1:]
    return len(d) == 10 and d[0] in "6789" and len(set(d)) > 2


_VALIDATORS = {"aadhaar": _aadhaar, "card": _card, "gstin": _gstin, "mobile": _mobile}

# ── the built-in types ───────────────────────────────────────────────────────
# value: the whole value's shape (a column's values). text: the same in running text (lookarounds
# keep a match from being part of a longer number or word). context: words that must stand within
# 60 characters before a match in text, when the shape alone is shared by other numbers.
# hints: words of a column / field name. shape: for types recognised by the name, what the values
# must look like (name, date, text, digits:N-M, any). strong: a check beyond the shape exists, so a
# column of passing values is certain.
BUILTIN: List[dict] = [
    {"key": "aadhaar", "label": "Aadhaar number", "category": "Government ID", "high": True, "strong": True,
     "value": r"[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}", "text": r"(?<![\d\-])[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?![\d\-])",
     "hints": ["aadhaar", "aadhar", "adhaar", "adhar", "uid", "uidai"]},
    {"key": "pan", "label": "PAN", "category": "Government ID", "high": True, "strong": True,
     "value": r"[A-Za-z]{3}[ABCFGHLJPTabcfghljpt][A-Za-z]\d{4}[A-Za-z]",
     "text": r"(?<![A-Za-z0-9])[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z](?![A-Za-z0-9])",
     "hints": ["pan", "panno", "pannumber", "pancard", "pan_no"]},
    {"key": "card", "label": "Payment card number", "category": "Financial", "high": True, "strong": True,
     "value": r"\d(?:[ -]?\d){12,18}", "text": r"(?<![\d\-])[2-6]\d{3}(?:[ -]?\d){9,15}(?![\d\-])",
     "hints": ["card", "cardno", "cardnumber", "ccnum", "creditcard", "debitcard"]},
    {"key": "bank_account", "label": "Bank account number", "category": "Financial", "high": True,
     "value": None, "text": r"(?<![\d\-])\d{9,18}(?![\d\-])", "shape": "digits:9-18",
     "context": ["account", "a/c", "acct", "acc no", "acc. no"],
     "hints": ["accountno", "accountnumber", "acctno", "acno", "bankaccount", "account_no", "acc_no"]},
    {"key": "ifsc", "label": "IFSC code", "category": "Financial", "high": False, "strong": True,
     "value": r"[A-Za-z]{4}0[A-Za-z0-9]{6}", "text": r"(?<![A-Za-z0-9])[A-Z]{4}0[A-Z0-9]{6}(?![A-Za-z0-9])",
     "hints": ["ifsc"]},
    {"key": "upi", "label": "UPI ID", "category": "Financial", "high": False,
     "value": r"[A-Za-z0-9.\-_]{2,64}@[A-Za-z]{2,32}", "text": r"(?<![\w.@])[A-Za-z0-9.\-_]{2,64}@[A-Za-z]{2,32}(?![\w.@])",
     "context": ["upi", "vpa", "pay"], "hints": ["upi", "vpa"]},
    {"key": "gstin", "label": "GSTIN", "category": "Government ID", "high": False, "strong": True,
     "value": r"\d{2}[A-Za-z]{5}\d{4}[A-Za-z][1-9A-Za-z][Zz][0-9A-Za-z]",
     "text": r"(?<![A-Za-z0-9])\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z](?![A-Za-z0-9])", "hints": ["gst", "gstin"]},
    {"key": "passport", "label": "Passport number", "category": "Government ID", "high": True,
     "value": r"[A-PR-WYa-pr-wy][1-9]\d{5}[1-9]", "text": r"(?<![A-Za-z0-9])[A-PR-WY][1-9]\d{5}[1-9](?![A-Za-z0-9])",
     "context": ["passport"], "hints": ["passport", "passportno"]},
    {"key": "voter_id", "label": "Voter ID (EPIC)", "category": "Government ID", "high": True,
     "value": r"[A-Za-z]{3}\d{7}", "text": r"(?<![A-Za-z0-9])[A-Z]{3}\d{7}(?![A-Za-z0-9])",
     "context": ["voter", "epic", "election"], "hints": ["voter", "voterid", "epic"]},
    {"key": "mobile", "label": "Mobile number", "category": "Contact", "high": False,
     "value": r"(?:\+?91[ -]?|0)?[6-9]\d{4}[ -]?\d{5}", "text": r"(?<![\d+])(?:\+91[ -]?|0)?[6-9]\d{4}[ -]?\d{5}(?!\d)",
     "context": ["mobile", "phone", "mob", "contact", "cell", "whatsapp", "tel", "+91"],
     "hints": ["mobile", "phone", "mobileno", "phoneno", "contactno", "msisdn", "cell"]},
    {"key": "email", "label": "Email address", "category": "Contact", "high": False, "strong": True,
     "value": r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}",
     "text": r"(?<![\w.])[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}(?![\w])",
     "hints": ["email", "emailid", "mail"]},
    {"key": "dob", "label": "Date of birth", "category": "Identity", "high": False,
     "value": None, "text": None, "shape": "date", "hints": ["dob", "dateofbirth", "birthdate", "birth_date", "birthday"]},
    {"key": "name", "label": "Person's name", "category": "Identity", "high": False,
     "value": None, "text": None, "shape": "name",
     "hints": ["name", "fullname", "firstname", "lastname", "customername", "custname", "fathername",
               "mothername", "nominee", "applicant", "holdername"]},
    {"key": "address", "label": "Postal address", "category": "Contact", "high": False,
     "value": None, "text": None, "shape": "text", "hints": ["address", "addr", "street", "residence"]},
    {"key": "pincode", "label": "PIN code", "category": "Contact", "high": False,
     "value": None, "text": None, "shape": "digits:6-6", "hints": ["pincode", "pin_code", "postalcode", "zipcode", "zip"]},
    {"key": "health", "label": "Health information", "category": "Health", "high": True,
     "value": None, "shape": "any",
     "text": r"(?i)\b(?:diagnos(?:is|ed)|blood group|prescription|HIV|diabetes|hypertension|tuberculosis|cancer)\b",
     "hints": ["diagnosis", "disease", "medical", "bloodgroup", "blood_group", "prescription", "treatment",
               "health", "illness", "allergy"]},
    {"key": "biometric", "label": "Biometric data", "category": "Biometric", "high": True,
     "value": None, "text": None, "shape": "any", "hints": ["fingerprint", "biometric", "iris", "facetemplate", "faceimage"]},
]
BUILTIN_KEYS = [t["key"] for t in BUILTIN]
# The order matches run in text: a number taken by an earlier type is not counted again.
_TEXT_ORDER = ["gstin", "aadhaar", "card", "pan", "ifsc", "email", "upi", "passport", "voter_id", "mobile",
               "bank_account", "health"]


class BadType(ValueError):
    pass


def custom_type(d: dict) -> dict:
    """An organisation's own type, checked: {label, pattern, hints, context, high}."""
    label = str(d.get("label") or "").strip()[:80]
    if not label:
        raise BadType("Give the data type a name.")
    pattern = str(d.get("pattern") or "").strip()
    hints = [h.strip().lower() for h in (d.get("hints") or []) if str(h).strip()][:20]
    context = [c.strip().lower() for c in (d.get("context") or []) if str(c).strip()][:20]
    if not pattern and not hints:
        raise BadType(f"{label}: give a pattern (what the values look like) or column names to look for.")
    if len(pattern) > 200:
        raise BadType(f"{label}: the pattern is longer than 200 characters.")
    if pattern:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise BadType(f"{label}: the pattern is not a valid regular expression ({exc}).") from exc
    key = str(d.get("key") or "").strip() or "custom_" + re.sub(r"[^a-z0-9]+", "_", label.lower()).strip("_")[:40]
    return {"key": key, "label": label, "category": str(d.get("category") or "Organisation's own")[:40],
            "high": bool(d.get("high")), "custom": True,
            "value": pattern or None,
            "text": (r"(?<![A-Za-z0-9])(?:" + pattern + r")(?![A-Za-z0-9])") if pattern else None,
            "context": context, "hints": hints, "shape": None if pattern else "any"}


def catalogue(custom: Iterable[dict] = ()) -> Dict[str, dict]:
    out = {t["key"]: t for t in BUILTIN}
    for c in custom or ():
        out[c["key"]] = c
    return out


# ── helpers ──────────────────────────────────────────────────────────────────
def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


def _tokens(name: str) -> List[str]:
    s = re.sub(r"([a-z])([A-Z])", r"\1 \2", name or "")
    return [w for w in re.split(r"[^a-z0-9]+", s.lower()) if w]


def hint_matches(t: dict, field_name: str) -> bool:
    n, toks = _norm(field_name), _tokens(field_name)
    for h in t.get("hints") or []:
        hn = _norm(h)
        if not hn:
            continue
        if len(hn) >= 4 and hn in n:
            return True
        if hn in toks:
            return True
    return False


def _fullmatch(t: dict, s: str) -> bool:
    if not t.get("value"):
        return False
    try:
        if not re.fullmatch(t["value"], s):
            return False
    except re.error:
        return False
    v = _VALIDATORS.get(t["key"])
    return v(s) if v else True


def looks_encrypted(s: str) -> bool:
    """Ciphertext, a hash or a token: long, no spaces, base64 / hex alphabet, high randomness."""
    if s.startswith(("$2a$", "$2b$", "$2y$", "$argon2", "$pbkdf2", "$6$", "$5$", "enc:", "ENC(", "vault:v")):
        return True
    if len(s) < 16 or " " in s:
        return False
    if not re.fullmatch(r"[A-Za-z0-9+/=_\-:.]+", s):
        return False
    counts: Dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    ent = -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())
    return ent >= 3.3 and sum(ch.isdigit() for ch in s) < len(s)


def looks_masked(s: str) -> bool:
    """XXXX-XXXX-4821, ****4821, 9XXXXXX210: mostly mask characters, few digits left."""
    marks = sum(ch in "xX*#•" for ch in s)
    shown = sum(ch.isalnum() and ch not in "xX" for ch in s)
    return marks >= 4 and marks >= shown


def mask(s: str, key: str = "") -> str:
    """The value with nothing but its last four characters (an email: its first letter and domain)."""
    s = str(s).strip()
    if key == "email" and "@" in s:
        user, dom = s.split("@", 1)
        return (user[:1] or "*") + "***@" + dom
    if key in ("name", "address") or (key == "health" and not any(ch.isdigit() for ch in s)):
        return " ".join((w[:1] + "***") for w in s.split()[:4]) or "***"
    if key == "dob":
        return "XX-XX-" + (re.findall(r"(?:19|20)\d\d", s) or ["XXXX"])[0]
    keep = 4
    alnum_pos = [i for i, ch in enumerate(s) if ch.isalnum()]
    hide = set(alnum_pos[:-keep]) if len(alnum_pos) > keep else set(alnum_pos[:max(0, len(alnum_pos) - 1)])
    return "".join("X" if i in hide else ch for i, ch in enumerate(s))[:40]


_DATE_FORMATS = ("%Y-%m-%d", "%d-%m-%Y", "%d/%m/%Y", "%Y/%m/%d", "%d.%m.%Y", "%d-%b-%Y", "%d %b %Y", "%Y-%m-%d %H:%M:%S")


def as_date(v) -> Optional[date]:
    if isinstance(v, datetime):
        return v.date()
    if isinstance(v, date):
        return v
    s = str(v).strip()[:19]
    for f in _DATE_FORMATS:
        try:
            return datetime.strptime(s, f).date()
        except ValueError:
            continue
    return None


def _shape_ok(shape: str, s: str, raw) -> bool:
    if shape in (None, "any"):
        return True
    if shape == "date":
        return as_date(raw) is not None
    if shape == "name":
        return bool(re.fullmatch(r"[A-Za-z][A-Za-z .'\-]{1,80}", s)) and not looks_encrypted(s)
    if shape == "text":
        return len(s) >= 8 and bool(re.search(r"[A-Za-z]", s))
    if shape.startswith("digits:"):
        lo, hi = (int(x) for x in shape[7:].split("-"))
        d = _digits(s)
        return d == re.sub(r"[ \-]", "", s) and lo <= len(d) <= hi
    return True


def age_on(born: date, today: Optional[date] = None) -> int:
    t = today or date.today()
    return t.year - born.year - ((t.month, t.day) < (born.month, born.day))


# ── a column (or a field of a file / a document collection) ──────────────────
def classify_column(field: str, values: list, types: Dict[str, dict], enabled: Iterable[str]) -> List[dict]:
    """What personal data a column holds, judged on its sampled values (and its name as a hint).

    One result per type found: {type, label, category, high, method, matched, sampled, confidence,
    protection, sample, minors}. Values that are bytes count as binary (stored encrypted or as a file)."""
    enabled = [k for k in enabled if k in types]
    raw = [v for v in values if v is not None and not (isinstance(v, str) and not v.strip())]
    if not raw:
        return []
    binary = sum(isinstance(v, (bytes, bytearray, memoryview)) for v in raw)
    strs = [str(v).strip() for v in raw if not isinstance(v, (bytes, bytearray, memoryview))]
    n = len(raw)
    named = [k for k in enabled if hint_matches(types[k], field)]

    def result(k, method, matched, confidence, protection, sample="", minors=0):
        t = types[k]
        return {"type": k, "label": t["label"], "category": t.get("category", ""), "high": bool(t.get("high")),
                "method": method, "matched": matched, "sampled": n, "confidence": confidence,
                "protection": protection, "sample": sample, "minors": minors}

    # Stored protected: binary, encrypted / hashed, or masked values under a personal-data name.
    if named:
        if binary >= 0.8 * n:
            return [result(named[0], "column name", binary, "Medium", "Encrypted or binary")]
        enc = sum(looks_encrypted(s) for s in strs)
        if strs and enc >= 0.8 * len(strs):
            return [result(named[0], "column name", enc, "Medium", "Encrypted or hashed",
                           mask(next(s for s in strs if looks_encrypted(s)))[:20])]
        msk = [s for s in strs if looks_masked(s)]
        if strs and len(msk) >= 0.8 * len(strs):
            return [result(named[0], "column name", len(msk), "Medium", "Masked", msk[0][:24])]
    if not strs:
        return []

    # By the values: the type most values pass.
    best, best_hits, best_first = None, 0, ""
    for k in enabled:
        t = types[k]
        if not t.get("value"):
            continue
        hits, first = 0, ""
        for s in strs:
            if _fullmatch(t, s):
                hits += 1
                first = first or s
        if hits > best_hits:
            best, best_hits, best_first = k, hits, first
    if best and best_hits >= 0.5 * len(strs) and (best_hits >= 3 or best_hits == len(strs)):
        t = types[best]
        rate = best_hits / len(strs)
        confidence = "High" if (best in named or (t.get("strong") and rate >= 0.8)) else "Medium"
        return [result(best, "values" + (" + column name" if best in named else ""), best_hits, confidence,
                       "Plain text", mask(best_first, best))]

    # By the name, when the values have the type's shape (names, addresses, dates ...).
    out = []
    for k in named:
        t = types[k]
        if t.get("value"):
            continue
        ok = [(s, r) for s, r in zip(strs, [v for v in raw if not isinstance(v, (bytes, bytearray, memoryview))])
              if _shape_ok(t.get("shape"), s, r)]
        if len(ok) < 0.5 * len(strs):
            continue
        minors = 0
        if k == "dob":
            minors = sum(1 for _, r in ok if (as_date(r) and age_on(as_date(r)) < 18))
        confidence = "Medium" if k in ("dob", "pincode") else "Likely"
        out.append(result(k, "column name + values", len(ok), confidence, "Plain text", mask(ok[0][0], k), minors))
        break
    if out:
        return out

    # Free text: personal data written inside longer values (remarks, notes, JSON blobs).
    long_vals = [s for s in strs if len(s) >= 20]
    if long_vals and len(long_vals) >= 0.3 * len(strs):
        found: Dict[str, dict] = {}
        for s in long_vals:
            for k, hit in scan_text(s, types, enabled).items():
                f = found.setdefault(k, {"values": 0, "sample": hit["sample"]})
                f["values"] += 1
        for k, f in found.items():
            if k == "health":
                continue                         # a word in a remark is no health record
            out.append(result(k, "inside text", f["values"], "Medium", "Plain text", f["sample"]))
    return out


# ── running text (documents, files, long values) ─────────────────────────────
def scan_text(text: str, types: Dict[str, dict], enabled: Iterable[str]) -> Dict[str, dict]:
    """Personal data written in text: {type: {count, sample, lines}}. A number taken by one type is
    not counted again by another; types whose shape is shared need their own words nearby."""
    if not text:
        return {}
    enabled = set(k for k in enabled if k in types)
    order = [k for k in _TEXT_ORDER if k in enabled] + sorted(k for k in enabled if k not in _TEXT_ORDER)
    taken: List[tuple] = []
    out: Dict[str, dict] = {}
    low = text.lower()
    for k in order:
        t = types[k]
        pat = t.get("text")
        if not pat:
            continue
        try:
            rx = re.compile(pat)
        except re.error:
            continue
        ctx = t.get("context") or []
        for m in rx.finditer(text):
            a, b = m.span()
            if any(a < y and x < b for x, y in taken):
                continue
            s = m.group(0)
            v = _VALIDATORS.get(k)
            if v and not v(s):
                continue
            if ctx:
                window = low[max(0, a - 60):a]
                plus91 = k == "mobile" and s.startswith("+91")
                if not plus91 and not any(c in window for c in ctx):
                    continue
            taken.append((a, b))
            hit = out.setdefault(k, {"count": 0, "sample": mask(s, k), "lines": []})
            hit["count"] += 1
            if len(hit["lines"]) < 5:
                hit["lines"].append(text.count("\n", 0, a) + 1)
    return out
