"""A PQC session's crypto inventory: one row per algorithm per asset, and the same rows as a CBOM.

The owner (2026-12-21): every asset's algorithm, key size, key exchange or signature, TLS version,
certificate (issuer, expiry, serial), crypto library, key management, quantum vulnerability and
migration status, "also i need cbom".

Nothing here judges. The rows are the PQC scanner's findings (pqc_parser, rule-based), read back:
  - algorithm, what it is used for, TLS version, quantum status, asset: the finding's own fields;
  - key size: from the algorithm's name, else from the evidence line it was found on;
  - certificate: discovery writes "subject ..., issuer ..., serial ..., expires ..." on the line a
    certificate was found at (inventory/records.cert_names); an upload states what it states;
  - crypto library: the libraries the asset's evidence names (OpenSSL 3.0.13, OpenSSH_9.6 ...);
  - key management: the asset's type (an HSM, a cloud KMS) or where the key was found (a key file);
  - migration status: what the auditor set on the inventory asset; "Not recorded" for an upload.
A value the evidence does not state is "Not stated", never a guess.

cyclonedx() writes CycloneDX 1.6 (cryptographic-asset components, as the CBOM standard defines
them); the app's own CBOM reader (pqc_evidence._from_cbom) reads it back.
"""
import re
import uuid
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional

NOT_STATED = "Not stated"
QUANTUM_WORDS = {"VULNERABLE": "Vulnerable", "WEAK": "Weak (classically broken)", "SAFE": "Not vulnerable",
                 "INFO": "Unknown", "": "Unknown"}

COLUMNS = [
    ("asset", "Asset"), ("category", "Asset category"), ("algorithm", "Algorithm"), ("key_size", "Key size"),
    ("used_for", "Used for"), ("tls", "TLS version"), ("certificate", "Certificate"),
    ("library", "Crypto library"), ("key_store", "Key management"), ("quantum", "Quantum vulnerability"),
    ("migration", "Migration status"), ("found_at", "Found at"),
]

_ASSET_FILE = re.compile(r"realtime_a(\d+)_")


# ── Reading a finding ─────────────────────────────────────────────────────────

def _status(f) -> str:
    return str(f.get("quantum_status") or "").strip().upper()


def algorithm(f) -> str:
    algo = str(f.get("ca_algorithm") or f.get("key_algorithm") or "").strip()
    if algo:
        return algo
    title = str(f.get("control_name") or f.get("title") or "")
    return title.split(":", 1)[1].strip() if ":" in title else title


def _snippet(f) -> str:
    return str(f.get("evidence_snippet") or f.get("evidence_quote") or "")


def found_at(f) -> str:
    m = re.search(r"Found at:\s*(.+)", _snippet(f))
    if m:
        return m.group(1).strip()
    src = str(f.get("source_files") or f.get("evidence_source_file") or "").strip()
    return src


def _evidence_line(f) -> str:
    """The evidence line itself: the snippet's last line after the plugin header."""
    lines = [x.strip() for x in _snippet(f).splitlines() if x.strip()]
    body = [x for x in lines if not re.match(r"(Target Host|Plugin ID|Scanner|Plugin Output|Found at):", x)]
    return " ".join(body)[:600]


_PROTOCOL = re.compile(r"^(?:TLS|SSL|DTLS)\s*v?\d|^(?:SSLv|TLSv)", re.I)
_HASH = re.compile(r"^(?:SHA|MD[245]|RIPEMD|BLAKE|SHA3|SHAKE)", re.I)
_MAC = re.compile(r"HMAC|CMAC|GMAC|UMAC", re.I)
_CIPHER = re.compile(r"AES|3DES|Triple DES|\bDES\b|RC4|RC2|ChaCha|Camellia|ARIA|SEED|IDEA|Blowfish|CBC|GCM", re.I)
_KEX = re.compile(r"ML-KEM|Kyber|X25519|X448|ECDHE?|\bDHE?\b|Diffie|ffdhe|MLKEM|sntrup|mlkem|curve25519", re.I)
_SIG = re.compile(r"ML-DSA|SLH-DSA|Dilithium|SPHINCS|Falcon|ECDSA|Ed25519|Ed448|EdDSA|DSA|RSA", re.I)


def used_for(f) -> str:
    name = algorithm(f)
    title = str(f.get("control_name") or "")
    if title.startswith("PQC Readiness Gap"):
        return "TLS configuration"
    low = name.lower()
    if "password" in low or "scram" in low or "bcrypt" in low or "pbkdf2" in low:
        return "Password hashing"
    if _PROTOCOL.search(name):
        return "Protocol"
    if str(f.get("key_algorithm") or "").strip() or ("key exchange" in low) or ("fallback" in low):
        return "Key exchange"
    if str(f.get("ca_algorithm") or "").strip():
        return "Signature / certificate key"
    if _KEX.search(name):
        return "Key exchange"
    if _SIG.search(name):
        return "Signature / public key"
    if _MAC.search(name):
        return "MAC"
    if _CIPHER.search(name):                          # ChaCha20-Poly1305, AES-256-GCM: ciphers, not MACs
        return "Cipher"
    if _HASH.search(name):
        return "Hash"
    return "Other"


# (family, pattern, words). A size read from the evidence line counts only when its family is the
# algorithm's: a cipher suite "ECDHE-RSA-AES128-GCM-SHA256" names AES's 128 bits, not ECDHE's.
_SIZE_PATTERNS = [
    # "mlkem768x25519-sha256": the size runs straight on into the next name.
    ("pk", re.compile(r"(?:ML-KEM|MLKEM|Kyber)[-_ ]?(512|768|1024)(?!\d)", re.I), lambda m: f"{m.group(1)} (parameter set)"),
    ("pk", re.compile(r"ML-?DSA[-_ ]?(44|65|87)(?!\d)", re.I), lambda m: f"ML-DSA-{m.group(1)} (parameter set)"),
    ("pk", re.compile(r"\bSLH-DSA-[\w-]+", re.I), lambda m: f"{m.group(0)} (parameter set)"),
    ("pk-num", re.compile(r"\b(?:RSA|DSA|DH|DHE|Diffie-Hellman|ffdhe|MODP)[\s_-]*(\d{3,5})\b", re.I), lambda m: f"{m.group(1)}-bit"),
    ("pk-num", re.compile(r"(?:RSA|DSA|\bDH\b|Diffie-Hellman|Modulus|Public-Key|public key|key size|key length)[^\n]{0,40}?"
                          r"\b(\d{3,5})[\s-]*bits?\b", re.I), lambda m: f"{m.group(1)}-bit"),
    ("pk-num", re.compile(r"(?:Diffie-Hellman|DH|MODP|Modulus|RSA)[^\n]{0,20}?size\s*\(bits\)\s*:\s*(\d{3,5})\b", re.I),
     lambda m: f"{m.group(1)}-bit"),
    ("pk-curve", re.compile(r"\b(?:P|ECP)-?(192|224|256|384|521)\b|\bsecp(192|224|256|384|521)[rk]1\b|\bprime(192|256)v1\b", re.I),
     lambda m: f"{next(g for g in m.groups() if g)}-bit"),
    ("pk", re.compile(r"\b(?:X|Ed|curve)25519\b", re.I), lambda m: "256-bit"),
    ("pk", re.compile(r"\b(?:X|Ed)448\b", re.I), lambda m: "448-bit"),
    ("cipher", re.compile(r"\b(?:AES|Camellia|ARIA)[-_ ]?(128|192|256)\b", re.I), lambda m: f"{m.group(1)}-bit"),
    ("cipher", re.compile(r"\bChaCha20\b", re.I), lambda m: "256-bit"),
    ("cipher", re.compile(r"\b(?:3DES|Triple DES|DES-EDE3|TRIPLE_DES)\b", re.I), lambda m: "168-bit (112-bit effective)"),
    ("digest", re.compile(r"\bSHA-?(224|256|384|512)\b|\bSHA3-(224|256|384|512)\b", re.I),
     lambda m: f"{next(g for g in m.groups() if g)}-bit digest"),
    ("digest", re.compile(r"\bSHA-?1\b", re.I), lambda m: "160-bit digest"),
    ("digest", re.compile(r"\bMD5\b", re.I), lambda m: "128-bit digest"),
]
_FAMILY = {"Key exchange": "pk", "Signature / certificate key": "pk", "Signature / public key": "pk",
           "Cipher": "cipher", "Hash": "digest", "Password hashing": "digest", "MAC": "digest"}


def key_size(f) -> str:
    """From the algorithm's name (any family), else from its evidence line (its own family only)."""
    name = algorithm(f)
    use = used_for(f)
    if use == "Protocol" or name.lower().startswith("no encryption"):
        return "Not applicable"
    for _fam, rx, word in _SIZE_PATTERNS:
        m = rx.search(name)
        if m:
            return word(m)
    fam = _FAMILY.get(use)
    if fam == "pk":
        # A list of algorithms on one line ("KexAlgorithms curve25519-sha256,diffie-hellman-group-exchange...")
        # must not lend one its neighbour's size: RSA / DSA / DH take a modulus size, EC a named curve.
        if re.search(r"\bEC|ECC|ECDSA|ECDHE?|elliptic", name, re.I):
            allowed = [p for p in _SIZE_PATTERNS if p[0] == "pk-curve"]
        elif re.search(r"RSA|DSA|\bDHE?\b|Diffie|MODP|ffdhe", name, re.I) and not re.search(r"group[ -]?exchange", name, re.I):
            allowed = [p for p in _SIZE_PATTERNS if p[0] == "pk-num"]
        else:
            allowed = []
    elif fam == "cipher" and not re.search(r"AES|DES|Camellia|ARIA|ChaCha|RC4|Blowfish|SEED|IDEA", name, re.I):
        allowed = []                                  # "CBC-mode cipher": a mode, its suites of every size
    else:
        allowed = [p for p in _SIZE_PATTERNS if p[0] == fam] if fam else []
    line = _evidence_line(f)
    for _family, rx, word in allowed:
        m = rx.search(line)
        if m:
            return word(m)
    return NOT_STATED


_TLS_RX = re.compile(r"TLSv?\s?1\.[0-3]|SSLv?[23]", re.I)


def tls_version(f) -> str:
    v = re.sub(r"\s*\([^)]*\)", "", str(f.get("protocol_version") or "")).strip()
    if v:
        return v
    if re.search(r"\bSSH\b|KexAlgorithms|HostKeyAlgorithms|sshd|ssh_host_|ssh-", found_at(f) + " " + _evidence_line(f)):
        return "Not applicable (SSH)"
    found = _TLS_RX.findall(algorithm(f))
    return " / ".join(dict.fromkeys(x.upper().replace(" ", "") for x in found)) or NOT_STATED


_CERT_RX = re.compile(r"(?:subject\s+(?P<subject>[^,\n]+(?:,\s*(?:O|OU|C|L|ST)=[^,\n]+)*),\s*)?"
                      r"issuer\s+(?P<issuer>[^,\n]+(?:,\s*(?:O|OU|C|L|ST)=[^,\n]+)*)"
                      r"(?:,\s*serial\s+(?P<serial>[0-9A-Fa-f:]+))?(?:,\s*expires\s+(?P<expires>\d{4}-\d{2}-\d{2}))?")
_NOT_AFTER_RX = re.compile(r"Not After\s*:\s*([A-Z][a-z]{2}\s+\d{1,2}\s[\d:]+\s\d{4})")


def certificate(f) -> Dict[str, str]:
    """{subject, issuer, serial, expires} the evidence states for the finding's certificate; {} when none."""
    m = _CERT_RX.search(found_at(f)) or _CERT_RX.search(_snippet(f))
    out = {}
    if m:
        out = {k: (v or "").strip() for k, v in m.groupdict().items() if v}
    na = _NOT_AFTER_RX.search(_snippet(f))
    if na and "expires" not in out:
        try:
            out["expires"] = datetime.strptime(" ".join(na.group(1).split()), "%b %d %H:%M:%S %Y").strftime("%Y-%m-%d")
        except ValueError:
            pass
    return out


def certificate_words(cert: Dict[str, str]) -> str:
    if not cert:
        return "-"
    parts = []
    if cert.get("subject"):
        parts.append(cert["subject"])
    if cert.get("issuer"):
        parts.append(f"issuer {cert['issuer']}")
    if cert.get("expires"):
        parts.append(f"expires {cert['expires']}")
    if cert.get("serial"):
        parts.append(f"serial {cert['serial']}")
    return "; ".join(parts)


_LIBRARIES = [
    (re.compile(r"\bOpenSSL[ _/-]?v?(\d+\.\d+(?:\.\d+)?[a-z]?)", re.I), "OpenSSL"),
    (re.compile(r"\bOpenSSH[ _/-]?(?:for_Windows_)?(\d+\.\d+(?:p\d+)?)", re.I), "OpenSSH"),
    (re.compile(r"\bLibreSSL[ _/-]?(\d+\.\d+(?:\.\d+)?)", re.I), "LibreSSL"),
    (re.compile(r"\bBoringSSL\b()", re.I), "BoringSSL"),
    (re.compile(r"\bGnuTLS[ _/-]?(\d+\.\d+(?:\.\d+)?)?", re.I), "GnuTLS"),
    (re.compile(r"\bwolfSSL[ _/-]?(\d+\.\d+(?:\.\d+)?)?", re.I), "wolfSSL"),
    (re.compile(r"\bmbed ?TLS[ _/-]?(\d+\.\d+(?:\.\d+)?)?", re.I), "Mbed TLS"),
    (re.compile(r"\bBouncy ?Castle[ _/-]?(\d+\.\d+(?:\.\d+)?)?", re.I), "Bouncy Castle"),
    (re.compile(r"\b(?:liboqs|Open Quantum Safe)[ _/-]?(\d+\.\d+(?:\.\d+)?)?", re.I), "liboqs"),
    (re.compile(r"\bjava\.security\b()|\bJCA\b()|\bJCE\b()", re.I), "Java JCA/JCE"),
    (re.compile(r"\bparamiko[ _/-]?(\d+\.\d+(?:\.\d+)?)", re.I), "paramiko"),
    (re.compile(r"\bcryptography[ _=/-]+(\d+\.\d+(?:\.\d+)?)", re.I), "Python cryptography"),
    (re.compile(r"\bNSS[ _/-]?(\d+\.\d+(?:\.\d+)?)", re.I), "NSS"),
    (re.compile(r"\bSChannel\b()", re.I), "Windows SChannel"),
]


def libraries(texts: Iterable[str]) -> List[str]:
    found: Dict[str, str] = {}
    for t in texts:
        for rx, name in _LIBRARIES:
            for m in rx.finditer(t or ""):
                ver = next((g for g in m.groups() if g), "")
                key = f"{name} {ver}".strip()
                if name not in found or (ver and found[name] == name):
                    found[name] = key
    return sorted(found.values(), key=str.lower)


_KEY_STORE_BY_TYPE = {"hsm": "HSM", "aws_kms": "Cloud KMS (AWS KMS / CloudHSM)",
                      "azure_key_vault": "Cloud KMS (Azure Key Vault)", "gcp_kms": "Cloud KMS (Google Cloud KMS)",
                      "kms": "KMS", "secrets_vault": "Secrets vault", "pki_ca": "CA (PKI)", "other_hsm_pki": "HSM / KMS"}


def key_store(f, asset_type: str = "") -> str:
    if asset_type in _KEY_STORE_BY_TYPE:
        return _KEY_STORE_BY_TYPE[asset_type]
    text = f"{found_at(f)} {_evidence_line(f)}"
    if re.search(r"\bCloudHSM\b|\bHSM\b|PKCS#?11|nShield|Luna", text, re.I):
        return "HSM"
    if re.search(r"\bKMS\b|Key ?Vault|kms\.|cryptoKeys|KeySpec", text, re.I):
        return "Cloud KMS"
    if re.search(r"\bACM\b|Certificate Manager|sslCertificates", text):
        return "Cloud certificate manager"
    if re.search(r"Secret[s]? (?:Manager|vault)|HashiCorp|CyberArk", text, re.I):
        return "Secrets vault"
    if re.search(r"\.(?:pem|key|crt|cer|p12|pfx|jks|keystore|pub)\b|ssh_host_\w+_key|/etc/(?:ssl|pki)/|keystore", text, re.I):
        return "Local file on the asset"
    return NOT_STATED


# ── The rows ──────────────────────────────────────────────────────────────────

def asset_id_of(f) -> Optional[int]:
    m = _ASSET_FILE.search(str(f.get("source_files") or f.get("evidence_source_file") or ""))
    return int(m.group(1)) if m else None


def rows(findings: Iterable[dict], assets: Optional[Dict[int, dict]] = None) -> List[dict]:
    """One row per finding that names an algorithm. assets: inventory asset id -> {name, type,
    category_label, migration}; a finding of a discovered asset (evidence realtime_a<id>_...) takes
    its migration status and type from it."""
    assets = assets or {}
    fs = [f for f in findings if not str(f.get("control_name") or "").startswith("PQC Readiness Gap")
          and (f.get("quantum_status") or f.get("ca_algorithm") or f.get("key_algorithm"))]
    by_asset: Dict[str, List[dict]] = {}
    for f in fs:
        by_asset.setdefault(_asset_name(f, assets), []).append(f)
    libs = {name: libraries(found_at(f) + " " + _evidence_line(f) for f in group) for name, group in by_asset.items()}
    out = []
    for f in fs:
        inv = assets.get(asset_id_of(f) or -1) or {}
        name = _asset_name(f, assets)
        cert = certificate(f)
        out.append({
            "asset": name,
            "category": inv.get("category_label") or str(f.get("asset_category") or "") or "Unknown",
            "algorithm": algorithm(f),
            "key_size": key_size(f),
            "used_for": used_for(f),
            "tls": tls_version(f),
            "certificate": certificate_words(cert),
            "library": ", ".join(libs.get(name) or []) or NOT_STATED,
            "key_store": key_store(f, inv.get("type") or ""),
            "quantum": QUANTUM_WORDS.get(_status(f), "Unknown"),
            "migration": inv.get("migration") or ("Not started" if inv else "Not recorded"),
            "found_at": found_at(f),
            # for the CBOM file
            "_status": _status(f), "_cert": cert, "_asset_id": inv.get("id"), "_severity": str(f.get("severity") or ""),
            "_finding_status": str(f.get("status") or ""),
        })
    out.sort(key=lambda r: (r["asset"].lower(), _RANK.get(r["_status"], 9), r["algorithm"].lower()))
    return out


_RANK = {"VULNERABLE": 0, "WEAK": 1, "INFO": 2, "SAFE": 3}


def _asset_name(f, assets=None) -> str:
    """The finding's asset as the reports name it (a discovered database: "kyc-mongo (MongoDB)")."""
    return str(f.get("asset_name") or f.get("target") or "Unnamed asset")


def public_rows(rs: List[dict]) -> List[dict]:
    return [{k: r[k] for k, _ in COLUMNS} for r in rs]


def csv_text(rs: List[dict]) -> str:
    import csv
    import io
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([label for _, label in COLUMNS])
    for r in rs:
        w.writerow([_csv_safe(r[k]) for k, _ in COLUMNS])
    return buf.getvalue()


def _csv_safe(v) -> str:
    s = str(v if v is not None else "")
    return "'" + s if s[:1] in ("=", "+", "-", "@") else s     # a spreadsheet must not run it as a formula


# ── CycloneDX 1.6 ─────────────────────────────────────────────────────────────

def _primitive(r) -> str:
    use, name = r["used_for"], r["algorithm"]
    if re.search(r"ML-KEM|Kyber|MLKEM", name, re.I):
        return "kem"
    if use == "Key exchange":
        return "key-agree"
    if use.startswith("Signature"):
        return "signature"
    if use == "Hash" or use == "Password hashing":
        return "hash"
    if use == "MAC":
        return "mac"
    if use == "Cipher":
        if re.search(r"GCM|CCM|Poly1305", name, re.I):
            return "ae"
        if re.search(r"RC4|ChaCha", name, re.I):
            return "stream-cipher"
        return "block-cipher"
    return "other"


_FUNCTIONS = {"kem": ["encapsulate", "decapsulate"], "key-agree": ["keygen"], "signature": ["sign", "verify"],
              "hash": ["digest"], "mac": ["tag"], "ae": ["encrypt", "decrypt"], "block-cipher": ["encrypt", "decrypt"],
              "stream-cipher": ["encrypt", "decrypt"]}
_LEVELS = [(r"ML-KEM[-_ ]?512|Kyber512", 1), (r"ML-KEM[-_ ]?768|Kyber768|MLKEM768", 3), (r"ML-KEM[-_ ]?1024|Kyber1024", 5),
           (r"ML-DSA[-_ ]?44", 2), (r"ML-DSA[-_ ]?65", 3), (r"ML-DSA[-_ ]?87", 5), (r"AES[-_ ]?128", 1),
           (r"AES[-_ ]?192", 3), (r"AES[-_ ]?256|ChaCha20", 5), (r"SHA-?384|SHA3-384", 4), (r"SHA-?512|SHA3-512", 5),
           (r"SHA-?256|SHA3-256", 2)]


def _quantum_level(r) -> Optional[int]:
    if r["_status"] in ("VULNERABLE", "WEAK"):
        return 0
    if r["_status"] != "SAFE":
        return None
    for rx, lvl in _LEVELS:
        if re.search(rx, r["algorithm"], re.I):
            return lvl
    return None


def _param(r) -> Optional[str]:
    k = r["key_size"]
    if k == NOT_STATED:
        return None
    m = re.match(r"(\d+)", k)
    return m.group(1) if m else k.split(" ")[0]


def _props(pairs) -> List[dict]:
    return [{"name": n, "value": str(v)} for n, v in pairs if v not in (None, "", NOT_STATED, "-")]


def cyclonedx(rs: List[dict], title: str = "PQC Readiness Assessment", session_id: str = "") -> dict:
    """The rows as a CycloneDX 1.6 CBOM: one component per asset, one cryptographic-asset per
    algorithm, protocol and certificate, each algorithm linked to its asset (dependencies)."""
    comps, deps = [], {}
    asset_refs: Dict[str, str] = {}
    algo_refs: Dict[tuple, str] = {}
    for r in rs:
        aref = asset_refs.get(r["asset"])
        if aref is None:
            aref = asset_refs[r["asset"]] = f"asset-{len(asset_refs) + 1}"
            comps.append({"type": "device" if r["category"] not in ("Source Code",) else "application",
                          "bom-ref": aref, "name": r["asset"],
                          "properties": _props([("dhiware:assetCategory", r["category"]),
                                                ("dhiware:migrationStatus", r["migration"]),
                                                ("dhiware:cryptoLibrary", r["library"])])})
            deps[aref] = []
        common = _props([("dhiware:asset", r["asset"]), ("dhiware:quantumStatus", r["quantum"]),
                         ("dhiware:usedFor", r["used_for"]), ("dhiware:keySize", r["key_size"]),
                         ("dhiware:tlsVersion", r["tls"]), ("dhiware:keyManagement", r["key_store"]),
                         ("dhiware:migrationStatus", r["migration"])])
        evidence = {"occurrences": [{"location": r["found_at"]}]} if r["found_at"] else None
        if r["used_for"] == "Protocol":
            m = re.search(r"(TLS|SSL|DTLS)\s*v?(\d(?:\.\d)?)", r["algorithm"], re.I)
            ref = f"crypto-{len(comps) + 1}"
            c = {"type": "cryptographic-asset", "bom-ref": ref, "name": r["algorithm"],
                 "cryptoProperties": {"assetType": "protocol",
                                      "protocolProperties": {"type": (m.group(1).lower() if m else "other"),
                                                             **({"version": m.group(2)} if m else {})}},
                 "properties": common}
            if evidence:
                c["evidence"] = evidence
            comps.append(c)
            deps[aref].append(ref)
            continue
        key = (r["algorithm"], r["key_size"])
        ref = algo_refs.get(key)
        if ref is None:
            ref = algo_refs[key] = f"crypto-{len(comps) + 1}"
            prim = _primitive(r)
            ap = {"primitive": prim}
            if _param(r):
                ap["parameterSetIdentifier"] = _param(r)
            if prim in _FUNCTIONS:
                ap["cryptoFunctions"] = _FUNCTIONS[prim]
            lvl = _quantum_level(r)
            if lvl is not None:
                ap["nistQuantumSecurityLevel"] = lvl
            c = {"type": "cryptographic-asset", "bom-ref": ref, "name": r["algorithm"],
                 "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": ap},
                 "properties": _props([("dhiware:quantumStatus", r["quantum"]), ("dhiware:keySize", r["key_size"])])}
            comps.append(c)
        if ref not in deps[aref]:
            deps[aref].append(ref)
        # The algorithm on this asset: where it was found and what the asset uses it for.
        use_ref = f"crypto-{len(comps) + 1}"
        if r["_cert"]:
            cp = {k: v for k, v in (("subjectName", r["_cert"].get("subject")), ("issuerName", r["_cert"].get("issuer")),
                                    ("notValidAfter", (r["_cert"].get("expires") or "") and
                                     r["_cert"]["expires"] + "T00:00:00Z")) if v}
            cp["subjectPublicKeyRef" if r["used_for"] != "Signature / certificate key" else "signatureAlgorithmRef"] = ref
            # CycloneDX 1.6 has no field for a certificate's serial number: a property carries it.
            c = {"type": "cryptographic-asset", "bom-ref": use_ref,
                 "name": f"Certificate {r['_cert'].get('subject') or ''}".strip(),
                 "cryptoProperties": {"assetType": "certificate", "certificateProperties": cp},
                 "properties": common + _props([("dhiware:certificateSerial", r["_cert"].get("serial"))])}
        else:
            c = {"type": "cryptographic-asset", "bom-ref": use_ref, "name": f"{r['algorithm']} on {r['asset']}",
                 "cryptoProperties": {"assetType": "related-crypto-material",
                                      "relatedCryptoMaterialProperties": {
                                          "type": _material(r), "algorithmRef": ref,
                                          **({"size": int(_param(r))} if (_param(r) or "").isdigit()
                                             and r["used_for"] not in ("Hash", "Password hashing") else {})}},
                 "properties": common}
        if evidence:
            c["evidence"] = evidence
        comps.append(c)
        deps[aref].append(use_ref)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {
            "timestamp": now,
            "tools": {"components": [{"type": "application", "name": "AISecurityAuditOps PQC Readiness",
                                      "publisher": "Dhiware Technologies Pvt Ltd"}]},
            "component": {"type": "application", "bom-ref": "assessment", "name": title,
                          **({"properties": _props([("dhiware:session", session_id)])} if session_id else {})},
            "properties": _props([("dhiware:note", "Quantum status by the PQC scanner's rules (NIST IR 8547, FIPS "
                                                   "203/204/205); values the evidence does not state are left out.")]),
        },
        "components": comps,
        "dependencies": [{"ref": a, "dependsOn": d} for a, d in deps.items()],
    }


def _material(r) -> str:
    use = r["used_for"]
    if use == "Key exchange":
        return "shared-secret"
    if use.startswith("Signature"):
        return "public-key"
    if use == "Cipher":
        return "secret-key"
    if use in ("Hash", "Password hashing"):
        return "digest"
    if use == "MAC":
        return "tag"
    return "other"


def migration_by_asset(findings: Iterable[dict], assets: Dict[int, dict]) -> Dict[str, str]:
    """The reports' asset name -> the migration status the auditor set; an asset only uploaded is absent."""
    out: Dict[str, str] = {}
    for f in findings:
        inv = assets.get(asset_id_of(f) or -1)
        if inv:
            out.setdefault(_asset_name(f), inv.get("migration") or "Not started")
    return out


def migration_of_findings(findings: Iterable[dict]) -> Dict[str, str]:
    """The reports' asset name -> its migration status, for the assets these findings were
    discovered from (evidence realtime_a<id>_...). {} when there are none or the database
    cannot be read: the report then says "Not recorded"."""
    findings = list(findings)
    ids = {i for i in (asset_id_of(f) for f in findings) if i}
    if not ids:
        return {}
    try:
        import json
        from src.database.db import SessionLocal, InventoryAsset
        db = SessionLocal()
        try:
            got = {a.id: {"migration": (json.loads(a.details_json or "{}") or {}).get("migration") or "Not started"}
                   for a in db.query(InventoryAsset).filter(InventoryAsset.id.in_(ids)).all()}
        finally:
            db.close()
    except Exception:
        return {}
    return migration_by_asset(findings, got)


def inventory_assets(db, session_id: str) -> Dict[int, dict]:
    """The inventory assets a session's evidence can come from (its own and the client-wide ones):
    id -> {id, name, type, category_label, migration}."""
    import json
    from src.database.db import InventoryAsset, InventoryCategory, InventorySource
    q = (db.query(InventoryAsset, InventorySource.code, InventoryCategory.label)
         .join(InventorySource, InventorySource.id == InventoryAsset.source_id)
         .join(InventoryCategory, InventoryCategory.id == InventoryAsset.category_id))
    out = {}
    for a, code, label in q.all():
        if a.scope == "session" and a.session_id != session_id:
            continue
        try:
            details = json.loads(a.details_json or "{}")
        except ValueError:
            details = {}
        out[a.id] = {"id": a.id, "name": a.name, "type": code, "category_label": label,
                     "migration": details.get("migration") or "Not started"}
    return out
