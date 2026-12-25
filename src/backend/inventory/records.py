"""What a discovery read: evidence documents, and the CBOM records shown on screen.

A collector returns documents (Doc). Each document becomes one evidence file of
the session, which Run Audit Scan judges like an uploaded file. A document is
either:
  - items: statements the collector wrote, one per thing it found (a setting,
    a certificate, a crypto call), each under a comment line saying where it
    came from. Comment lines are provenance only: the PQC scanner skips them.
  - raw: a file read as it is (a config file from a repository), judged whole,
    exactly as the same file uploaded would be.

Records are the same items as a list a person reads (CBOM type, what, where),
each with the status the PQC scanner gives it -- VULNERABLE, WEAK, SAFE, or INFO
when it names nothing the scanner judges. Nothing here decides a status itself.
"""
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional

STATUS_RANK = {"VULNERABLE": 3, "WEAK": 2, "SAFE": 1, "INFO": 0}
SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0, "": 0}
CBOM_TYPES = ("algorithm", "certificate", "protocol", "related-crypto-material")
MAX_RECORDS = 3000


@dataclass
class Item:
    cbom_type: str            # one of CBOM_TYPES
    what: str                 # one line a person reads; "" when this is evidence only, its records being other items
    where: str                # where it was found
    evidence: str             # the lines the PQC scanner reads for it; "" when another item's lines already name it
    comment: str = ""         # provenance, written as a comment line above it
    judge_as: Optional[str] = None   # what this record alone is judged on, when that is not its evidence
    each: str = ""            # a list (cipher suites): one record per algorithm in it, `each` naming what is counted


@dataclass
class Doc:
    filename: str
    header: List[str] = field(default_factory=list)
    items: List[Item] = field(default_factory=list)
    raw: Optional[str] = None     # a file judged as it is
    raw_where: str = ""           # its path, for its records
    asset: Dict[str, object] = field(default_factory=dict)   # what the scanner is told about it (see _asset_line)


def _comment(line: str) -> str:
    return "# " + " ".join(str(line).split())


def _asset_line(doc: Doc) -> str:
    """What discovery already knows, for the PQC scanner (pqc_parser._declared_asset):
    category and platform decide the control and the advice, exposure=unknown stops it
    guessing internet-facing from words in the code, name is what the report calls it."""
    if not doc.asset:
        return ""
    clean = (" ".join(str(v).replace(";", ",").split()) for v in doc.asset.values())
    return "# @asset " + "; ".join(f"{k}={v}" for k, v in zip(doc.asset, clean))


def doc_text(doc: Doc) -> str:
    head = "\n".join(x for x in [_asset_line(doc)] + [_comment(h) for h in doc.header] if x)
    if doc.raw is not None:
        return (head + "\n\n" if head else "") + doc.raw.rstrip("\n") + "\n"
    blocks = []
    for it in doc.items:
        if not it.evidence:
            continue
        lines = ["# @ " + " ".join(str(it.comment).split())] if it.comment else []
        lines.append(it.evidence.rstrip())
        blocks.append("\n".join(lines))
    # Two blank lines: the scanner reads two lines either side of a match for what
    # an algorithm does, and one item must not be judged by its neighbour.
    return (head + "\n\n\n" if head else "") + "\n\n\n".join(blocks) + "\n"


def judge(filename: str, text: str, gaps: bool = False) -> List[dict]:
    """The PQC scanner's verdicts on text: one per finding, informational ones included.
    gaps: also a TLS service's "PQC Readiness Gap" (status GAP), which is no record."""
    from src.backend.vapt.parsers.pqc_parser import PQCParser
    findings, informational = PQCParser().parse(filename, text)
    out = []
    for f in list(findings) + list(informational):
        title = f.title or ""
        if title.startswith("PQC Readiness Gap"):
            # About the whole service, not one item; the audit reports it.
            if gaps:
                out.append({"status": "GAP", "severity": (f.severity or "").upper(), "role": "",
                            "name": title.split(": ", 1)[-1]})
            continue
        out.append({
            "status": (f.quantum_status or "INFO").upper(),
            "severity": (f.severity or "").upper(),
            "role": getattr(f, "pqc_role", "") or "",
            "name": title.split(": ", 1)[-1],
            "line": getattr(f, "_pqc_line", "") or "", "count": getattr(f, "_pqc_count", 1),
        })
    return out


def _worst(verdicts: List[dict]) -> dict:
    if not verdicts:
        return {"status": "INFO", "severity": ""}
    top = max(verdicts, key=lambda v: (STATUS_RANK.get(v["status"], 0), SEVERITY_RANK.get(v["severity"], 0)))
    return {"status": top["status"], "severity": top["severity"]}


def records_for(doc: Doc) -> List[dict]:
    """The document's records, each with the status the PQC scanner gives it."""
    if doc.raw is not None:
        return _raw_records(doc)
    cache: Dict[str, List[dict]] = {}
    out = []
    declared = _asset_line(doc)
    for it in doc.items:
        said = it.evidence if it.judge_as is None else it.judge_as
        if said not in cache:
            cache[said] = judge(doc.filename, f"{declared}\n\n\n{said}" if declared else said) if said else []
        verdicts = cache[said]
        if it.each:
            out.extend(_list_records(doc, it, verdicts))
            continue
        if not it.what:
            continue
        worst = _worst(verdicts)
        out.append({
            "type": it.cbom_type, "what": it.what, "where": it.where,
            "status": worst["status"], "severity": worst["severity"],
            "algorithms": sorted({v["name"] for v in verdicts}),
            "file": doc.filename,
        })
    return out


def _list_records(doc: Doc, it: Item, verdicts: List[dict]) -> List[dict]:
    """One record per algorithm of a list: "3DES / Triple DES: 4 cipher suites, e.g. TLS_RSA_WITH_3DES_EDE_CBC_SHA"."""
    out = []
    for v in sorted(verdicts, key=lambda v: (-STATUS_RANK.get(v["status"], 0), -SEVERITY_RANK.get(v["severity"], 0))):
        example, n = v["line"].split(": ", 1)[-1].strip(), v["count"]
        out.append({
            "type": "protocol" if v["role"] == "protocol" else "algorithm",
            "what": f"{v['name']}: {n} {it.each}{'' if n == 1 else 's'}, " + (f"e.g. {example}" if n > 1 else example),
            "where": it.where, "status": v["status"], "severity": v["severity"], "algorithms": [v["name"]],
            "file": doc.filename,
        })
    return out


def _raw_records(doc: Doc) -> List[dict]:
    out = []
    for v in judge(doc.filename, doc.raw or ""):
        role = f" ({_ROLE_WORDS.get(v['role'], v['role'])})" if v["role"] else ""
        out.append({
            "type": "protocol" if v["role"] == "protocol" else "algorithm",
            # A fallback's name already says so: "ECC P-256 / secp256r1 (classical fallback)".
            "what": v["name"] if v["name"].endswith(role) else v["name"] + role,
            "where": doc.raw_where,
            "status": v["status"], "severity": v["severity"],
            "algorithms": [v["name"]], "file": doc.filename,
        })
    return out


_ROLE_WORDS = {
    "kex": "key exchange", "sig": "signature", "pk": "public key", "fallback": "classical fallback",
    "protocol": "protocol", "cipher": "cipher", "mode": "cipher mode", "mac": "MAC", "hash": "hash",
    "password": "password hashing",
}


def summary(records: List[dict]) -> dict:
    counts = {k: 0 for k in STATUS_RANK}
    for r in records:
        counts[r.get("status", "INFO")] = counts.get(r.get("status", "INFO"), 0) + 1
    return {"records": len(records), "vulnerable": counts["VULNERABLE"], "weak": counts["WEAK"],
            "safe": counts["SAFE"], "info": counts["INFO"]}


# ── Certificates and keys, written the way `openssl x509 -text` writes them ────
# The PQC scanner's certificate reading is tested on that layout
# (dev_only/tests/fixtures/pqc/certs_x509.txt). An EC key is written on one line
# ("id-ecPublicKey (ECDSA P-256, 256 bit)"): openssl's separate "NIST CURVE: P-256"
# line reads as a key-exchange curve, and a certificate key only signs.

_SIG_OIDS = {
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.14": "sha224WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.10": "rsassaPss (RSA-PSS)",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.2.840.10040.4.3": "dsaWithSHA1 (DSA)",
    "2.16.840.1.101.3.4.3.2": "dsa_with_SHA256 (DSA)",
    "1.3.101.112": "ED25519",
    "1.3.101.113": "ED448",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}
_SLH_DSA = ["SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
            "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f"]
for _i, _v in enumerate(_SLH_DSA):
    _SIG_OIDS[f"2.16.840.1.101.3.4.3.{20 + _i}"] = f"SLH-DSA-{_v}"

# A key's algorithm by the OID in its SubjectPublicKeyInfo / PKCS#8 wrapper: what a key
# file says when the cryptography library cannot load it (ML-KEM, ML-DSA, SLH-DSA keys).
KEY_OIDS = dict(_SIG_OIDS)
KEY_OIDS.update({
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.10045.2.1": "ECC",
    "1.2.840.10040.4.1": "DSA",
    "1.3.101.110": "X25519",
    "1.3.101.111": "X448",
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
})


def _der_tlv(b: bytes, i: int):
    """(tag, start of value, end of value) of the DER element at i."""
    tag, ln = b[i], b[i + 1]
    i += 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(b[i:i + n], "big")
        i += n
    return tag, i, i + ln


def _der_oid(v: bytes) -> str:
    first = v[0]
    parts, n = [str(min(first // 40, 2)), str(first - 40 * min(first // 40, 2))], 0
    for c in v[1:]:
        n = (n << 7) | (c & 0x7F)
        if not c & 0x80:
            parts.append(str(n))
            n = 0
    return ".".join(parts)


def key_algorithm_from_der(der: bytes):
    """(algorithm name, "public" | "private") from a DER SubjectPublicKeyInfo or PKCS#8
    private key, or None. Reads only the algorithm identifier, never the key."""
    try:
        tag, s, e = _der_tlv(der, 0)
        if tag != 0x30:
            return None
        kind = "public"
        tag, s2, e2 = _der_tlv(der, s)
        if tag == 0x02:                                   # PKCS#8: version INTEGER first
            kind = "private"
            tag, s2, e2 = _der_tlv(der, e2)
        if tag != 0x30:
            return None
        tag, s3, e3 = _der_tlv(der, s2)                   # AlgorithmIdentifier's OID
        if tag != 0x06:
            return None
        name = KEY_OIDS.get(_der_oid(der[s3:e3]))
        return (name, kind) if name else None
    except Exception:
        return None


def key_name(key) -> str:
    """'ML-DSA-65', 'ML-KEM-768' ... for a key object the code has no branch for: the
    library's class name (MLDSA65PublicKey) means nothing to the scanner. Read from the
    class name, else from the OID in the key's SubjectPublicKeyInfo; "" if neither."""
    m = re.match(r"(ML|SLH)[_-]?(DSA|KEM)[_-]?(\d+)", type(key).__name__, re.I)
    if m:
        return f"{m.group(1).upper()}-{m.group(2).upper()}-{m.group(3)}"
    try:
        from cryptography.hazmat.primitives import serialization
        pub = key.public_key() if hasattr(key, "public_key") else key
        der = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        found = key_algorithm_from_der(der)
        return found[0] if found else ""
    except Exception:
        return ""


def key_algorithm_from_pem(text: str):
    """The same for a PEM "PUBLIC KEY" / "PRIVATE KEY" block (unencrypted)."""
    import base64
    m = re.search(r"-----BEGIN (PUBLIC KEY|PRIVATE KEY)-----(.*?)-----END \1-----", text or "", re.S)
    if not m:
        return None
    try:
        return key_algorithm_from_der(base64.b64decode("".join(m.group(2).split())))
    except Exception:
        return None


_CURVES = {"secp256r1": "P-256", "prime256v1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521",
           "secp256k1": "secp256k1"}


def _cn(name) -> str:
    try:
        from cryptography.x509.oid import NameOID
        vals = name.get_attributes_for_oid(NameOID.COMMON_NAME)
        if vals:
            return str(vals[0].value)
        return name.rfc4514_string()
    except Exception:
        return ""


def _subject(name) -> str:
    """'CN=host' when the name has a common name, else the whole name (O=..., OU=...)."""
    cn = _cn(name)
    return f"CN={cn}" if cn and "=" not in cn else cn


def public_key_lines(pub) -> List[str]:
    """The 'Public Key Algorithm' lines for a public key object."""
    from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448, dsa
    if isinstance(pub, rsa.RSAPublicKey):
        return ["Public Key Algorithm: rsaEncryption", f"    Public-Key: ({pub.key_size} bit)"]
    if isinstance(pub, ec.EllipticCurvePublicKey):
        curve = _CURVES.get(pub.curve.name, pub.curve.name)
        return [f"Public Key Algorithm: id-ecPublicKey (ECDSA {curve}, {pub.key_size} bit)"]
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return ["Public Key Algorithm: ED25519"]
    if isinstance(pub, ed448.Ed448PublicKey):
        return ["Public Key Algorithm: ED448"]
    if isinstance(pub, dsa.DSAPublicKey):
        return [f"Public Key Algorithm: DSA ({pub.key_size} bit)"]
    from cryptography.hazmat.primitives.asymmetric import x25519, x448
    if isinstance(pub, x25519.X25519PublicKey):
        return ["Public Key Algorithm: X25519"]
    if isinstance(pub, x448.X448PublicKey):
        return ["Public Key Algorithm: X448"]
    return [f"Public Key Algorithm: {key_name(pub) or type(pub).__name__}"]


def cert_dump(cert) -> str:
    """One certificate in openssl's text layout (the fields the PQC scanner reads)."""
    from cryptography import x509
    sig_oid = cert.signature_algorithm_oid.dotted_string
    sig = _SIG_OIDS.get(sig_oid) or getattr(cert.signature_algorithm_oid, "_name", "") or sig_oid
    try:
        key_lines = public_key_lines(cert.public_key())
    except Exception:
        oid = getattr(cert, "public_key_algorithm_oid", None)
        dotted = oid.dotted_string if oid is not None else ""
        key_lines = [f"Public Key Algorithm: {KEY_OIDS.get(dotted, dotted or 'unknown')}"]
    try:
        nb, na = cert.not_valid_before_utc, cert.not_valid_after_utc
    except AttributeError:
        nb, na = cert.not_valid_before, cert.not_valid_after
    # No subject or issuer names here: the scanner reads every line, and a name
    # such as "CN=rsa-gw.example.org" would read as an algorithm. The record and
    # the comment line above the dump carry the names (cert_names).
    lines = [
        "Certificate:",
        "    Data:",
        "        Version: 3 (0x2)",
        f"        Signature Algorithm: {sig}",
        "        Validity",
        f"            Not Before: {nb:%b %d %H:%M:%S %Y} GMT",
        f"            Not After : {na:%b %d %H:%M:%S %Y} GMT",
        "        Subject Public Key Info:",
    ] + ["            " + k for k in key_lines]
    ext = []
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        ext += ["            X509v3 Basic Constraints: critical", f"                CA:{'TRUE' if bc.ca else 'FALSE'}"]
    except Exception:
        pass
    try:
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        uses = []
        if ku.digital_signature:
            uses.append("Digital Signature")
        if ku.key_cert_sign:
            uses.append("Certificate Sign")
        if ku.key_encipherment:
            uses.append("Key Encipherment")
        if uses:
            ext += ["            X509v3 Key Usage:", "                " + ", ".join(uses)]
    except Exception:
        pass
    if ext:
        lines += ["        X509v3 extensions:"] + ext
    return "\n".join(lines)


def cert_names(cert) -> str:
    """Subject, issuer, serial number and expiry, for a comment line (never a judged line: a
    serial's hex digits or a name such as "CN=rsa-gw" would read as algorithms). The CBOM
    (vapt/pqc_cbom.py) reads them back from the finding's "Found at" line."""
    out = f"subject {_subject(cert.subject)}, issuer {_subject(cert.issuer)}"
    try:
        out += f", serial {cert.serial_number:X}"
    except Exception:
        pass
    try:
        na = cert.not_valid_after_utc
    except AttributeError:
        na = getattr(cert, "not_valid_after", None)
    if na is not None:
        out += f", expires {na:%Y-%m-%d}"
    return out


def cert_what(cert) -> str:
    """A one-line description of a certificate for its record."""
    try:
        key = public_key_lines(cert.public_key())
        key_txt = " ".join(k.strip() for k in key).replace("Public Key Algorithm: ", "")
        key_txt = key_txt.replace("rsaEncryption Public-Key: (", "RSA ").replace(" bit)", "-bit")
    except Exception:
        key_txt = "key not readable"
    sig = _SIG_OIDS.get(cert.signature_algorithm_oid.dotted_string, cert.signature_algorithm_oid.dotted_string)
    return f"Certificate {_subject(cert.subject)}: {key_txt}, signed {sig}"


# ── Secrets in pulled files ───────────────────────────────────────────────────
# A config file from a repository can hold a password or a private key. Discovery
# reads algorithms; it has no business carrying those off the asset, so their
# values are removed before the file is judged or stored. Names that merely hold
# a setting about a secret (its algorithm, size, file, URL) keep their value.
_PEM_PRIVATE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.S)
_SECRET_NAME = re.compile(r"password|passwd|\bpwd\b|passphrase|secret|token|api[_-]?key|access[_-]?key|"
                          r"private[_-]?key|credential|tls\.key|client[_-]?key", re.I)
_NOT_SECRET_VALUE = re.compile(r"algorithm|\balgo\b|\balg\b|cipher|\btype\b|size|length|bits|file|path|location|"
                               r"name|url|uri|endpoint|enabled|ttl|timeout|expir|encryption\b", re.I)
_ASSIGNMENT = re.compile(r"""^(\s*(?:-\s+)?["']?)([\w.\-\[\]]+)(["']?\s*[:=]\s*)(\S.*)$""")
REMOVED = "[removed by discovery]"


def redact_secrets(text: str) -> str:
    """The text with private keys and the values of secret-named settings removed."""
    text = _PEM_PRIVATE.sub(REMOVED, text or "")
    out = []
    for line in text.split("\n"):
        m = _ASSIGNMENT.match(line)
        if m and _SECRET_NAME.search(m.group(2)) and not _NOT_SECRET_VALUE.search(m.group(2)):
            line = m.group(1) + m.group(2) + m.group(3) + REMOVED
        out.append(line)
    return "\n".join(out)


_SLUG_RE = re.compile(r"[^a-z0-9]+")


def slug(name: str, limit: int = 40) -> str:
    s = _SLUG_RE.sub("-", (name or "").lower()).strip("-")
    return (s[:limit].strip("-")) or "asset"
