# -*- coding: utf-8 -*-
"""
Deterministic Post-Quantum Cryptography (PQC) Readiness scanner.

Scans uploaded evidence text -- TLS/SSL, SSH, IPSec/VPN, PKI/certificate, database
encryption-at-rest, HSM/KMS, or code-signing configuration exports/dumps (plain
text, HTML/XML, or PDF-extracted text; any filename) -- for known cryptographic
algorithm strings and classifies each hit as:
  - "VULNERABLE": broken by Shor's algorithm on a sufficiently large quantum
    computer (RSA, DSA, Diffie-Hellman/DHE, ECC/ECDSA/ECDH).
  - "WEAK": classically weak/deprecated, not PQC-specific but still flagged
    (MD5, SHA-1, DES/3DES/RC4, SSLv2/SSLv3/TLS1.0/TLS1.1, CBC-mode).
  - "SAFE": quantum-resistant / NIST-selected PQC (AES-256, SHA-256+, SHA-3,
    CRYSTALS-Kyber/ML-KEM, CRYSTALS-Dilithium/ML-DSA, SPHINCS+/SLH-DSA,
    Falcon/FN-DSA, ChaCha20-Poly1305).

100% deterministic regex/keyword matching -- zero LLM/RAG involvement. Same
design principle as nessus_parser.py / trivy_parser.py for VAPT scanner
findings: identifying a known algorithm string is exact pattern matching, not
judgment, so there is nothing for an LLM to usefully add here.

Supported input formats (as of this version):
  - Plain text / config exports (.conf, .cnf, .ini, .cfg, .properties, .yaml,
    .yml, .toml, .sh, .bat, .ps1, .reg)
  - PDF documents (.pdf)  -- text-layer extracted via pdfplumber; scanned
    PDFs fall back to doctr OCR
  - Microsoft Word documents (.docx)  -- paragraphs + table cells extracted
    via python-docx
  - Images (.png, .jpg, .jpeg, .webp, .bmp, .tiff, .tif)  -- OCR via doctr
"""
import io
import json
import os
import re
from typing import List, Tuple, Any, Callable, Dict, Optional, Union
from src.backend.shared import paths as _paths

from .base_parser import BaseParser, is_image_file
from .finding_schema import Finding
from .control_mapper import map_pqc_findings_list
from .pqc_crypto_db import (
    scan_oids_in_text,
    scan_iana_hex_in_text,
    scan_liboqs_in_text,
)

# ══════════════════════════════════════════════════════════════════════════════
# DETECTION GATE (can_parse)
# ══════════════════════════════════════════════════════════════════════════════

# Broad crypto/protocol/config vocabulary. PQC evidence isn't one fixed export
# format (unlike Nessus's native XML) -- it can be a TLS server config export, an
# sshd_config, an IPSec policy dump, a certificate listing, a DB encryption
# settings screen, etc. Any single one of these words alone is common in
# unrelated documents (an HR policy can say "encryption"), so -- mirroring
# nessus_parser.py's "weak_signal_count >= 2" pattern for exactly this kind of
# non-exclusive-signature situation -- at least 2 distinct hits are required.
_PQC_KEYWORDS = (
    "tls", "ssl", "cipher", "cipher suite", "ssh", "sshd", "ipsec", "vpn",
    "pki", "certificate", "x.509", "x509", "encryption", "encrypted",
    "key exchange", "key size", "keysize", "hsm", "keystore", "kms",
    "rsa", "ecc", "ecdsa", "ecdh", "aes", "sha", "algorithm", "handshake",
    "cryptograph", "signature algorithm", "diffie-hellman", "diffie hellman",
    "elliptic curve", "public key", "private key", "tde", "code signing",
    "code-signing", "firmware signing",
)

# Config-export filename extensions -- still content-gated (never filename-only,
# per every other parser's can_parse() convention), just given a lower keyword
# bar since the extension itself is already a meaningful signal.
_PQC_CONFIG_EXTENSIONS = (".conf", ".cnf", ".pem", ".crt", ".cer", ".key", ".p12", ".pfx", ".jks",
                          ".config", ".ini", ".cfg",
                          ".yaml", ".yml",        # Kubernetes, Docker Compose, Ansible
                          ".properties",          # Spring Boot / Java / Kafka
                          ".toml",                # Rust / server configs (rustls, actix, etc.)
                          ".sh", ".bat", ".ps1",  # Shell/PowerShell startup scripts with JVM -D flags
                          ".reg")                 # Windows CryptoAPI / CNG registry exports

# Binary document formats that require text extraction before regex scanning.
# PQCParser handles these natively via pqc_extract_text().
_PQC_BINARY_EXTENSIONS = (
    ".pdf",                                    # PDF -- text layer + OCR fallback
    ".docx", ".doc",                           # Microsoft Word
    ".png", ".jpg", ".jpeg",                   # Raster images (OCR)
    ".webp", ".bmp", ".tiff", ".tif",          # Additional image formats
    # ── Binary certificate / key / keystore formats ─────────────────────────
    ".cer", ".crt", ".der",                    # DER / PEM X.509 certificates
    ".key",                                    # PEM private keys (RSA/EC/Ed25519)
    ".p12", ".pfx",                            # PKCS#12 keystores
    ".jks",                                    # Java KeyStore
    ".pub",                                    # SSH public key files
)


def pqc_extract_text(filename: str, raw_bytes: bytes) -> str:
    """Extract plain text from a binary document for PQC regex scanning.

    Dispatch table (by extension):
      .pdf          pdfplumber text layer → doctr OCR fallback for scanned PDFs
      .docx / .doc  python-docx paragraphs + table cells
      .png/.jpg/... doctr OCR (via existing doc_parsers.extract_text)

    Returns extracted plain text, or empty string on any error.
    """
    ext = os.path.splitext(filename.lower())[1]

    # ── PDF ────────────────────────────────────────────────────────────────────
    if ext == ".pdf":
        text = ""
        try:
            import pdfplumber
            with pdfplumber.open(io.BytesIO(raw_bytes)) as pdf:
                pages = [p.extract_text() or "" for p in pdf.pages]
            text = "\n".join(pages).strip()
        except Exception:
            text = ""
        # Fallback to OCR for scanned / image-only PDFs
        if not text or len(text.strip()) < 50:
            try:
                from src.backend.shared.file_reader import extract_text
                buf = io.BytesIO(raw_bytes)
                buf.name = filename
                text = extract_text(buf) or ""
            except Exception:
                pass
        return text

    # ── DOCX / DOC ─────────────────────────────────────────────────────────────
    if ext in (".docx", ".doc"):
        try:
            import docx
            doc = docx.Document(io.BytesIO(raw_bytes))
            parts = [p.text for p in doc.paragraphs if p.text.strip()]
            for table in doc.tables:
                for row in table.rows:
                    for cell in row.cells:
                        if cell.text.strip():
                            parts.append(cell.text)
            return "\n".join(parts)
        except Exception:
            return ""

    # ── PNG / JPG / JPEG / WEBP / BMP / TIFF ───────────────────────────────────
    if ext in (".png", ".jpg", ".jpeg", ".webp", ".bmp", ".tiff", ".tif"):
        try:
            from src.backend.shared.file_reader import extract_text
            buf = io.BytesIO(raw_bytes)
            buf.name = filename
            return extract_text(buf) or ""
        except Exception:
            return ""

    # ── X.509 Certificates: DER / PEM (.cer / .crt / .der) ──────────────────────
    if ext in (".cer", ".crt", ".der"):
        try:
            from cryptography import x509 as _x509
            from cryptography.hazmat.primitives.asymmetric import (
                rsa as _rsa, ec as _ec,
                ed25519 as _ed25519, ed448 as _ed448,
            )
            from cryptography.hazmat.primitives.asymmetric.dsa import DSAPublicKey as _DSAKey

            def _cert_to_text(cert):
                subject  = cert.subject.rfc4514_string()
                issuer   = cert.issuer.rfc4514_string()
                sig_oid  = cert.signature_algorithm_oid.dotted_string
                sig_hash = (cert.signature_hash_algorithm.name
                            if cert.signature_hash_algorithm else "unknown")
                try:
                    nb = cert.not_valid_before_utc
                    na = cert.not_valid_after_utc
                except AttributeError:
                    nb = cert.not_valid_before
                    na = cert.not_valid_after
                pub = cert.public_key()
                if isinstance(pub, _rsa.RSAPublicKey):
                    key_info = f"RSA key_size={pub.key_size}"
                elif isinstance(pub, _ec.EllipticCurvePublicKey):
                    key_info = f"ECDSA elliptic_curve={pub.curve.name}"
                elif isinstance(pub, _ed25519.Ed25519PublicKey):
                    key_info = "Ed25519 elliptic curve"
                elif isinstance(pub, _ed448.Ed448PublicKey):
                    key_info = "Ed448 elliptic curve"
                elif isinstance(pub, _DSAKey):
                    key_info = f"DSA key_size={pub.key_size}"
                else:
                    key_info = "unknown_algorithm"
                return (
                    f"X.509 Certificate\nSubject: {subject}\nIssuer: {issuer}\n"
                    f"Signature Algorithm OID: {sig_oid}\nSignature Hash: {sig_hash}\n"
                    f"Public Key: {key_info}\n"
                    f"Valid From: {nb}\nValid Until: {na}\n"
                    f"ssl certificate tls algorithm encryption key exchange\n"
                )

            lines_out = []
            try:
                for cert in _x509.load_pem_x509_certificates(raw_bytes):
                    lines_out.append(_cert_to_text(cert))
            except Exception:
                pass
            if not lines_out:
                try:
                    lines_out.append(_cert_to_text(_x509.load_pem_x509_certificate(raw_bytes)))
                except Exception:
                    pass
            if not lines_out:
                try:
                    lines_out.append(_cert_to_text(_x509.load_der_x509_certificate(raw_bytes)))
                except Exception:
                    pass
            if lines_out:
                return "\n".join(lines_out)
        except Exception:
            pass
        return ""

    # ── PEM Private Keys (.key) ───────────────────────────────────────────────────
    if ext == ".key":
        try:
            text = raw_bytes.decode("utf-8", errors="ignore")
            if "-----BEGIN" in text:
                if "RSA" in text:
                    return f"RSA private key ssl tls algorithm encryption\n{text[:2000]}"
                if "EC PRIVATE" in text:
                    return f"ECDSA elliptic curve private key ssl tls algorithm encryption\n{text[:2000]}"
                if "ED25519" in text.upper():
                    return "Ed25519 elliptic curve private key ssl tls algorithm encryption"
                if "DSA" in text:
                    return f"DSA private key ssl tls algorithm encryption\n{text[:2000]}"
                return f"private key ssl tls algorithm encryption\n{text[:2000]}"
            from cryptography.hazmat.primitives.serialization import load_der_private_key
            from cryptography.hazmat.primitives.asymmetric import rsa as _rsa, ec as _ec
            key = load_der_private_key(raw_bytes, password=None)
            if isinstance(key, _rsa.RSAPrivateKey):
                return f"RSA private key key_size={key.key_size} ssl tls algorithm encryption"
            if isinstance(key, _ec.EllipticCurvePrivateKey):
                return f"ECDSA elliptic curve private key curve={key.curve.name} ssl tls algorithm encryption"
            return "private key ssl tls algorithm encryption"
        except Exception:
            pass
        return ""

    # ── PKCS#12 Keystores (.p12 / .pfx) ─────────────────────────────────────────
    if ext in (".p12", ".pfx"):
        try:
            from cryptography.hazmat.primitives.serialization import pkcs12 as _pkcs12
            from cryptography.hazmat.primitives.asymmetric import rsa as _rsa, ec as _ec
            lines_out = ["PKCS12 keystore ssl tls certificate key exchange algorithm encryption"]
            for pwd in (None, b"", b"changeit", b"password"):
                try:
                    _, cert, chain = _pkcs12.load_key_and_certificates(raw_bytes, pwd)
                    if cert:
                        sig_oid = cert.signature_algorithm_oid.dotted_string
                        pub = cert.public_key()
                        if isinstance(pub, _rsa.RSAPublicKey):
                            lines_out.append(f"RSA key_size={pub.key_size} signature_algorithm_oid={sig_oid}")
                        elif isinstance(pub, _ec.EllipticCurvePublicKey):
                            lines_out.append(f"ECDSA elliptic_curve={pub.curve.name} signature_algorithm_oid={sig_oid}")
                        else:
                            lines_out.append(f"algorithm signature_algorithm_oid={sig_oid}")
                    if chain:
                        for c in chain:
                            oid = c.signature_algorithm_oid.dotted_string
                            lines_out.append(f"chain certificate signature_algorithm_oid={oid}")
                    break
                except Exception:
                    continue
            return "\n".join(lines_out)
        except Exception:
            pass
        return "PKCS12 keystore ssl tls certificate algorithm encryption"

    # ── Java KeyStore (.jks) ──────────────────────────────────────────────────────
    if ext == ".jks":
        try:
            if raw_bytes[:4] == b'\xfe\xed\xfe\xed':
                text_layer = raw_bytes.decode("latin-1", errors="ignore")
                hints = []
                if "RSA" in text_layer: hints.append("RSA")
                if "EC"  in text_layer: hints.append("ECDSA elliptic curve")
                if "DSA" in text_layer: hints.append("DSA")
                if "AES" in text_layer: hints.append("AES")
                if not hints:           hints.append("algorithm")
                return (
                    "Java KeyStore JKS keystore ssl tls algorithm encryption key exchange\n"
                    + " ".join(hints) + "\n"
                )
        except Exception:
            pass
        return "Java KeyStore JKS keystore ssl tls algorithm encryption"

    # ── SSH Public Key Files (.pub) ───────────────────────────────────────────────
    if ext == ".pub":
        try:
            text = raw_bytes.decode("utf-8", errors="ignore").strip()
            _SSH_TYPE_MAP = {
                "ssh-rsa":                    "RSA ssh algorithm key exchange",
                "rsa-sha2-256":               "RSA ssh algorithm key exchange",
                "rsa-sha2-512":               "RSA ssh algorithm key exchange",
                "ssh-dss":                    "DSA ssh algorithm key exchange",
                "ecdsa-sha2-nistp256":        "ECDSA elliptic curve secp256r1 ssh algorithm",
                "ecdsa-sha2-nistp384":        "ECDSA elliptic curve secp384r1 ssh algorithm",
                "ecdsa-sha2-nistp521":        "ECDSA elliptic curve secp521r1 ssh algorithm",
                "ssh-ed25519":                "Ed25519 elliptic curve ssh algorithm",
                "ssh-ed448":                  "Ed448 elliptic curve ssh algorithm",
                "sk-ssh-ed25519@openssh.com": "Ed25519 elliptic curve fido2 ssh algorithm",
                "sk-ecdsa-sha2-nistp256@openssh.com": "ECDSA elliptic curve fido2 ssh algorithm",
            }
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                key_type = line.split()[0].lower()
                algo_desc = _SSH_TYPE_MAP.get(key_type, f"{key_type} ssh algorithm key exchange")
                return f"SSH public key {algo_desc}\ntls ssl cipher encryption\n"
        except Exception:
            pass
        return "SSH public key ssl tls algorithm"

    return ""


# Keywords whose intent is a prefix match ("cryptograph" must still catch
# "cryptography" and "cryptographic"), so they get a leading boundary only.
_PQC_PREFIX_KEYWORDS = frozenset({"cryptograph", "encrypt", "encrypted"})


def _count_pqc_signals(sample_lower: str) -> int:
    """Counts PQC-relevant keyword hits, matched on word boundaries.

    Plain substring matching (`kw in sample_lower`) made several of these
    three-letter entries fire on ordinary prose: "sha" matched "shall" and
    "shared", "rsa" matched "universal" and "reversal", "aes" matched "Caesar".
    Since can_parse() claims a file at only two hits, and the remaining keywords
    are generic ("encryption", "algorithm", "certificate"), any ISO policy
    document containing the word "shall" was one common noun away from being
    routed to the PQC parser.
    """
    if not sample_lower:
        return 0
    hits = 0
    for kw in _PQC_KEYWORDS:
        esc = re.escape(kw)
        pattern = (
            r'(?<![a-z0-9])' + esc
            if kw in _PQC_PREFIX_KEYWORDS
            else r'(?<![a-z0-9])' + esc + r'(?![a-z0-9])'
        )
        if re.search(pattern, sample_lower):
            hits += 1
    return hits


# ══════════════════════════════════════════════════════════════════════════════
# ALGORITHM LOOKUP TABLE
# ══════════════════════════════════════════════════════════════════════════════
# Each rule: (rule_id, regex, namer, quantum_status, crypto_category, severity)
#   rule_id         -- short stable key used to build a dedup-friendly plugin_id.
#   regex           -- compiled pattern matched against the raw evidence text.
#   namer           -- None (use the raw matched text as the display name),
#                       a fixed string, or a callable(match) -> str.
#   quantum_status  -- "VULNERABLE" | "WEAK" | "SAFE".
#   crypto_category -- human-readable category folded into title/description.
#   severity        -- fixed string, or callable(match) -> str for size/group-
#                       dependent rules (RSA key size, DH group number).

_SEV_INFO = "INFO"

# Rules that detect the *presence of TLS configuration* rather than a specific
# algorithm. Their evidence is a directive or a file path (e.g.
# "ssl-cert = /path/to/cert"), so titling them "Quantum-Vulnerable Algorithm
# Detected: ..." claims something the evidence does not support and reads as a
# false positive beside a real algorithm finding. They answer "is this service
# PQC-ready?", so they are titled as readiness gaps instead -- and suppressed
# outright when the same document already shows a NIST PQC algorithm, because
# the gap they assert ("TLS enabled with no post-quantum suite") is then false.
_CONFIG_PRESENCE_RULES = frozenset({
    "db-ssl-cert", "db-ssl-key", "db-tls13-no-pqc",
    "springboot-ssl-enabled", "java-keystore-pkcs12",
    "k8s-tls-secret", "k8s-ingress-tls",
    "kafka-ssl-keystore", "kafka-ssl-keystore-type", "kafka-ssl-protocol",
    "gnutls-no-pqc",
})

# Rule ids that identify an actual NIST-selected post-quantum algorithm.
# Finding one of these is what suppresses _CONFIG_PRESENCE_RULES above.
_PQC_ALGORITHM_RULES = frozenset({
    "kyber", "dilithium", "sphincs", "falcon", "pqc-hybrid-kem",
    # Set by the extended OID / IANA-suite / liboqs scan for a SAFE hit in a PQC
    # category, so PQC expressed only as an OID or suite code also counts.
    "pqc-extended-scan",
})


def _rsa_sized_severity(m: "re.Match") -> str:
    size_m = re.search(r'(\d{3,5})', m.group(0))
    if size_m:
        try:
            return "CRITICAL" if int(size_m.group(1)) < 3072 else "HIGH"
        except ValueError:
            pass
    return "CRITICAL"


def _rsa_sized_namer(m: "re.Match") -> str:
    size_m = re.search(r'(\d{3,5})', m.group(0))
    return f"RSA{size_m.group(1)}" if size_m else m.group(0)


def _dh_group_severity(m: "re.Match") -> str:
    grp_m = re.search(r'(\d{1,2})', m.group(0))
    if grp_m:
        try:
            return "CRITICAL" if int(grp_m.group(1)) <= 14 else "HIGH"
        except ValueError:
            pass
    return "CRITICAL"


# IKE group numbers that are elliptic curves (IANA "IKEv2 Key Exchange Method Transform IDs").
_DH_GROUP_CURVES = {"19": "ECP-256", "20": "ECP-384", "21": "ECP-521", "25": "ECP-192", "26": "ECP-224",
                    "27": "brainpoolP224r1", "28": "brainpoolP256r1", "29": "brainpoolP384r1",
                    "30": "brainpoolP512r1", "31": "X25519", "32": "X448"}


def _dh_group_namer(m: "re.Match") -> str:
    grp_m = re.search(r'(\d{1,2})', m.group(0))
    if not grp_m:
        return "Diffie-Hellman Group"
    curve = _DH_GROUP_CURVES.get(grp_m.group(1))
    return f"Diffie-Hellman Group {grp_m.group(1)}" + (f" ({curve})" if curve else "")


class _Within:
    """A pattern that counts only inside another: the number in a firewall's "group 14 19", the ECB of
    "AES/ECB/PKCS5Padding". Each step is searched inside the one before it; the last one is the match."""

    def __init__(self, *steps: "re.Pattern"):
        self.steps = steps

    def finditer(self, text: str, start: int = 0, end: Optional[int] = None):
        def go(i, s, e):
            for m in self.steps[i].finditer(text, s, e):
                if i == len(self.steps) - 1:
                    yield m
                else:
                    yield from go(i + 1, m.start(), m.end())
        return go(0, start, len(text) if end is None else end)


_GROUP_NUMBER = re.compile(r'(?<![\d.])(?:3[0-2]|[12]\d|[1-9])(?![\d.])')
# How each vendor writes a VPN's Diffie-Hellman groups. A bare "group 14" means nothing on its own.
_VENDOR_DH = [
    # Cisco IOS and ASA: "group 14 19" inside an ISAKMP / IKE policy or proposal
    _Within(re.compile(r'^crypto (?:isakmp policy|ikev1 policy|ikev2 (?:policy|proposal))[^\n]*(?:\n[ \t]+[^\n]*)*',
                       re.IGNORECASE | re.MULTILINE),
            re.compile(r'^[ \t]+group[ \t]+[\d \t]+$', re.IGNORECASE | re.MULTILINE), _GROUP_NUMBER),
    # "set pfs group14" (Cisco), "perfect-forward-secrecy { keys group14; }" (Junos)
    _Within(re.compile(r'\b(?:pfs|perfect-forward-secrecy)\b[\s{]*(?:keys[ \t]+)?group[ \t]?\d{1,2}\b', re.IGNORECASE),
            _GROUP_NUMBER),
    # FortiGate: "set dhgrp 14 5"
    _Within(re.compile(r'^[ \t]*set[ \t]+dhgrp[ \t]+[\d \t]+$', re.IGNORECASE | re.MULTILINE), _GROUP_NUMBER),
    # PAN-OS and Junos: "dh-group group14", "dh-group [ group14 group19 ]", and PAN-OS's XML
    _Within(re.compile(r'\bdh-group[ \t]*(?:\[[ \t]*)?(?:group[ \t-]?\d{1,2}[ \t]*)+', re.IGNORECASE), _GROUP_NUMBER),
    _Within(re.compile(r'<dh-group>(?:(?:\s*<member>[^<\n]*</member>)+|\s*group\d{1,2}\s*(?=<))', re.IGNORECASE),
            re.compile(r'group\d{1,2}', re.IGNORECASE), _GROUP_NUMBER),
    # ASA's TLS: "ssl ecdh-group group20"
    re.compile(r'(?<=\bssl )ecdh-group[ \t]+group\d{1,2}\b', re.IGNORECASE),
    # Written out: "Diffie-Hellman groups: 14, 19", "DH groups 14/19"
    _Within(re.compile(r'\b(?:DH|Diffie[\s-]?Hellman)[ \t_-]*groups?[ \t]*[:=]?[ \t]*(?:group[ \t]*)?\d{1,2}\b'
                       r'(?:[ \t]*[,/][ \t]*(?:group[ \t]*)?\d{1,2}\b)*', re.IGNORECASE), _GROUP_NUMBER),
]


def _sized_dh_namer(m: "re.Match") -> str:
    return f"Diffie-Hellman {re.findall(r'[0-9]{3,5}', m.group(0))[-1]}-bit"


# FortiGate's additional key exchange (RFC 9370), by number: "set addke1 36"
_FORTI_ADDKE = {"35": "ML-KEM-512", "36": "ML-KEM-768", "37": "ML-KEM-1024", "1080": "Kyber512 (draft)",
                "1081": "Kyber768 (draft)", "1082": "Kyber1024 (draft)"}


def _forti_addke_namer(m: "re.Match") -> str:
    return f"{_FORTI_ADDKE.get(m.group(0), 'Post-quantum KEM')} (IKEv2 additional key exchange)"


_SLH_RE = re.compile(r'(SHA2|SHAKE)[_-]?(\d{3})[_-]?([SF])', re.IGNORECASE)


def _slh_namer(m: "re.Match") -> str:
    p = _SLH_RE.search(m.group(0))
    return f"SLH-DSA-{p.group(1).upper()}-{p.group(2)}{p.group(3).lower()}" if p else "SLH-DSA"


ALGORITHM_RULES: List[Tuple[str, "re.Pattern", Union[None, str, Callable], str, str, Union[str, Callable]]] = [
    # ── QUANTUM-VULNERABLE: asymmetric / key-exchange (broken by Shor's algorithm) ──
    # rsa-sized: matches 'RSA 2048', 'RSA-2048', 'RSA2048', and also
    # OpenSSL key config style 'default_bits = 4096' without the RSA keyword.
    # ... and a certificate's key as openssl x509 -text prints it: "RSA
    # Public-Key: (2048 bit)" (OpenSSL 1.1), or "Public Key Algorithm:
    # rsaEncryption" over "Public-Key: (2048 bit)" (OpenSSL 3). Both were read
    # as "RSA (unspecified key size)" or not at all.
    ("rsa-sized", re.compile(
        r'(?:\bRSA[\s\-_:]?(?:512|1024|2048|3072|4096|8192)\b'
        r'|\bRSA\s*\(\s*(?:512|1024|2048|3072|4096|8192)\s*bits?\s*\)'
        r'|\bdefault[_\-]bits\s*=\s*(?:512|1024|2048|3072|4096|8192)\b'
        r'|\bRSA\s+Public[\s\-]Key:\s*\(\s*(?:512|1024|2048|3072|4096)\s*bit\s*\)'
        r'|\brsaEncryption\b[^\n]*\n[ \t]*Public[\s\-]Key:\s*\(\s*(?:512|1024|2048|3072|4096)\s*bit\s*\))',
        re.IGNORECASE),
     _rsa_sized_namer, "VULNERABLE", "Asymmetric Encryption (RSA)", _rsa_sized_severity),
    # Google Cloud KMS: RSA_SIGN_PKCS1_2048_SHA256, RSA_SIGN_RAW_PKCS1_2048, RSA_DECRYPT_OAEP_3072_SHA256
    ("rsa-sized", re.compile(r'(?<![A-Za-z0-9])RSA_(?:SIGN|DECRYPT)_(?:RAW_)?(?:PKCS1|PSS|OAEP)_(?:2048|3072|4096)'
                             r'(?:_SHA\d+)?(?![A-Za-z0-9])'),
     _rsa_sized_namer, "VULNERABLE", "Asymmetric Encryption (RSA)", _rsa_sized_severity),
    # Cisco: "rsakeypair SITE-KEY 2048", "crypto key generate rsa modulus 2048"
    ("rsa-sized", _Within(re.compile(r'\brsakeypair[ \t]+\S+[ \t]+\d{3,4}\b|\bkey generate rsa\b[^\n]*?\bmodulus[ \t]+\d{3,4}\b',
                                     re.IGNORECASE),
                          re.compile(r'(?<=[ \t])(?:512|768|1024|2048|3072|4096)\Z')),
     _rsa_sized_namer, "VULNERABLE", "Asymmetric Encryption (RSA)", _rsa_sized_severity),
    ("rsa-generic", re.compile(r'\bRSA\b(?!\s*[\d])', re.IGNORECASE),
     "RSA (key size not shown)", "VULNERABLE", "Asymmetric Encryption (RSA)", "MEDIUM"),
    # dsa: must NOT match the NIST PQC signature names that embed 'DSA' after a
    # hyphen -- ML-DSA (FIPS 204), SLH-DSA (FIPS 205), FN-DSA (Falcon). Plain
    # '\bDSA\b' matched all three, because '-' is a non-word character and so
    # forms a word boundary, raising a false CRITICAL "quantum-vulnerable DSA"
    # on exactly the algorithms a *completed* PQC migration is supposed to show.
    # The lookbehind rejects a preceding word char or hyphen; ECDSA stays
    # excluded by the leading \b as before.
    # Static RSA key exchange: an IANA "TLS_RSA_WITH_*" suite, or an OpenSSL
    # suite name with no key-exchange prefix ("AES256-SHA", "DES-CBC3-SHA").
    # The client encrypts the session key to the server's RSA key: no forward
    # secrecy, and the worst case for "harvest now, decrypt later". Case-
    # sensitive: OpenSSL and IANA write these in capitals, and IPsec/SSH
    # proposals ("aes128-sha1") are not suites.
    ("rsa-kx", re.compile(
        r'\b(?:TLS|SSL)-RSA-(?:EXPORT(?:1024)?-)?WITH-[A-Z0-9-]+'
        r'|(?<![\w-])(?:AES(?:128|256)(?:-GCM)?-SHA(?:256|384)?|AES(?:128|256)-CCM8?|DES-CBC3-SHA|DES-CBC-SHA'
        r'|RC4-(?:SHA|MD5)|CAMELLIA(?:128|256)-SHA(?:256)?|SEED-SHA|IDEA-CBC-SHA|ARIA(?:128|256)-GCM-SHA(?:256|384)'
        r'|NULL-(?:SHA256|SHA|MD5))(?![\w-])'
        r'|\bset ssl-static-key-ciphers enable\b'),            # FortiGate's administration page
     "Static RSA key exchange (no forward secrecy)", "VULNERABLE", "Key Exchange (RSA key transport)", "MEDIUM"),
    # "ssh-rsa" signs with SHA-1; OpenSSH turned it off by default in 8.8.
    ("ssh-rsa", re.compile(r'(?<![\w-])ssh-rsa(?![\w-])'),
     "ssh-rsa (RSA signatures with SHA-1)", "WEAK", "Digital Signature (RSA with SHA-1)", "MEDIUM"),
    ("dsa", re.compile(r'(?<![\w-])DSA\b', re.IGNORECASE),
     "DSA", "VULNERABLE", "Asymmetric Digital Signature (DSA)", "CRITICAL"),
    # ... by its older name, DSS: an SSH host key, or a TLS suite's certificate
    ("dsa", re.compile(r'(?<![\w-])ssh-dss(?![\w-])|(?<=-)DSS(?=-WITH-)|(?<=DHE-)DSS(?=-)'),
     "DSA", "VULNERABLE", "Asymmetric Digital Signature (DSA)", "CRITICAL"),
    # SSH's finite-field Diffie-Hellman methods, read whole with their hash:
    # "diffie-hellman-group14-sha1" was "Diffie-Hellman" plus a separate SHA-1
    # finding, and its group (2048-bit) went unstated. SSH's "group1" is
    # Oakley group 2, 1024-bit (RFC 4253), not IKE group 1.
    ("ssh-dh", re.compile(
        r'\bdiffie-hellman-group(?:(1|14|15|16|17|18)-sha(?:1|256|512)|-exchange-sha(?:1|256))\b',
        re.IGNORECASE),
     lambda m: _ssh_dh_namer(m), "VULNERABLE", "Key Exchange (Diffie-Hellman)", "MEDIUM"),
    # ... as ASA and Junos write them: "ssh key-exchange group dh-group14-sha1", "ssh key-exchange group14-sha1"
    ("ssh-dh", _Within(re.compile(r'\bssh\b[^\n]*\bkey-exchange\b[^\n]*', re.IGNORECASE),
                       re.compile(r'(?<![\w-])(?:dh-)?group(?:(1|14|15|16|17|18)-sha(?:1|256|512)|-exchange-sha(?:1|2|256))'
                                  r'(?![\w-])', re.IGNORECASE)),
     lambda m: _ssh_dh_namer(m), "VULNERABLE", "Key Exchange (Diffie-Hellman)", "MEDIUM"),
    # "DH group 19 (ECP-256)": the name in brackets is the same group, not a second finding.
    ("dh-group", re.compile(r'\bDH\s*Group\s*(?:3[0-2]|[12]\d|[1-9])\b'
                            r'(?:\s*\((?:ECP|MODP|X25519|X448|brainpoolP)[^)\n]{0,24}\))?', re.IGNORECASE),
     _dh_group_namer, "VULNERABLE", "Key Exchange (Diffie-Hellman)", _dh_group_severity),
    *[("dh-group", rx, _dh_group_namer, "VULNERABLE", "Key Exchange (Diffie-Hellman)", _dh_group_severity)
      for rx in _VENDOR_DH],
    ("ffdhe", re.compile(r'\bffdhe(2048|3072|4096|6144|8192)\b', re.IGNORECASE),
     lambda m: f"Diffie-Hellman ffdhe{m.group(1)} ({m.group(1)}-bit)", "VULNERABLE", "Key Exchange (Diffie-Hellman)",
     "MEDIUM"),
    # A group whose size is measured or set: "Diffie-Hellman 1024-bit", "DHE group size: 2048 bit",
    # Cisco's "ip ssh dh min size 2048"
    ("dh-sized", re.compile(r'\b(?:DHE?|Diffie[\s\-]?Hellman)(?:[ \t]+(?:group|parameters?|params?|key|size|min))*'
                            r'[ \t]*[:=]?[ \t]*(?:\d{4,5}[\s\-]?bits?|(?:512|768)[\s\-]?bits?)\b'
                            r'|\bdh min size \d{3,5}\b', re.IGNORECASE),
     _sized_dh_namer, "VULNERABLE", "Key Exchange (Diffie-Hellman)", "MEDIUM"),
    ("dhe", re.compile(r'\bDHE\b', re.IGNORECASE),
     "DHE (Diffie-Hellman Ephemeral)", "VULNERABLE", "Key Exchange (Diffie-Hellman)", "HIGH"),
    ("dh-generic", re.compile(r'\bDiffie[\s\-]?Hellman\b', re.IGNORECASE),
     "Diffie-Hellman", "VULNERABLE", "Key Exchange (Diffie-Hellman)", "HIGH"),
    ("ecc-p256", re.compile(r'\b(?:P-256|secp256r1|prime256v1|nistp256)\b', re.IGNORECASE),
     "ECC P-256 / secp256r1", "VULNERABLE", "Elliptic Curve Cryptography (ECC)", "HIGH"),
    ("ecc-p384", re.compile(r'\b(?:P-384|secp384r1|nistp384)\b', re.IGNORECASE),
     "ECC P-384 / secp384r1", "VULNERABLE", "Elliptic Curve Cryptography (ECC)", "HIGH"),
    ("ecc-p521", re.compile(r'\b(?:P-521|secp521r1|nistp521)\b', re.IGNORECASE),
     "ECC P-521 / secp521r1", "VULNERABLE", "Elliptic Curve Cryptography (ECC)", "HIGH"),
    ("ecc-secp256k1", re.compile(r'\bsecp256k1\b', re.IGNORECASE),
     "ECC secp256k1", "VULNERABLE", "Elliptic Curve Cryptography (ECC)", "HIGH"),
    ("ecc-x25519", re.compile(r'\b(?:Curve25519|X25519)\b', re.IGNORECASE),
     "Curve25519 / X25519", "VULNERABLE", "Elliptic Curve Cryptography (ECC)", "HIGH"),
    ("ecc-ed25519", re.compile(r'\bEd25519\b', re.IGNORECASE),
     "Ed25519", "VULNERABLE", "Elliptic Curve Cryptography (ECC)", "HIGH"),
    ("ecc-x448", re.compile(r'\b(?:X448|Curve448)\b', re.IGNORECASE),
     "X448", "VULNERABLE", "Elliptic Curve Cryptography (ECC)", "HIGH"),
    ("ecc-ed448", re.compile(r'\bEd448\b', re.IGNORECASE),
     "Ed448", "VULNERABLE", "Elliptic Curve Cryptography (ECC)", "HIGH"),
    ("ecc-brainpool", re.compile(r'\bbrainpoolP(\d{3})[rt]1(?:tls13)?\b', re.IGNORECASE),
     lambda m: f"ECC brainpoolP{m.group(1)}r1", "VULNERABLE", "Elliptic Curve Cryptography (ECC)", "HIGH"),
    ("ecc-sm2", re.compile(r'\b(?:SM2|curveSM2|sm2p256v1)\b', re.IGNORECASE),
     "SM2", "VULNERABLE", "Elliptic Curve Cryptography (ECC)", "HIGH"),
    # The same curves as strongSwan (ecp256), AWS KMS (ECC_NIST_P256) and Google Cloud KMS
    # (EC_SIGN_P256_SHA256) write them.
    *[(rule, re.compile(rf'(?<![A-Za-z0-9])(?:ecp{bits}(?:bp)?|ECC_NIST_P{bits}|EC_SIGN_P{bits}(?:_SHA\d+)?|EC_P{bits})'
                        r'(?![A-Za-z0-9])', re.IGNORECASE),
       f"ECC P-{bits} / secp{bits}r1", "VULNERABLE", "Elliptic Curve Cryptography (ECC)", "HIGH")
      for rule, bits in (("ecc-p256", 256), ("ecc-p384", 384), ("ecc-p521", 521))],
    # ... and F5 and Go in a list of groups: "dh-groups X25519MLKEM768:P256"
    *[(rule, _Within(re.compile(r'\b(?:dh-groups?|ecdhe?-groups?|curves?|groups?|CurvePreferences)\b[^\n]*', re.IGNORECASE),
                     re.compile(rf'(?<![\w-])(?:Curve)?P{bits}(?![\w-])')),
       f"ECC P-{bits} / secp{bits}r1", "VULNERABLE", "Elliptic Curve Cryptography (ECC)", "HIGH")
      for rule, bits in (("ecc-p256", 256), ("ecc-p384", 384), ("ecc-p521", 521))],
    ("ecc-secp256k1", re.compile(r'(?<![A-Za-z0-9])(?:ECC_SECG_P256K1|EC_SIGN_SECP256K1(?:_SHA\d+)?)(?![A-Za-z0-9])'),
     "ECC secp256k1", "VULNERABLE", "Elliptic Curve Cryptography (ECC)", "HIGH"),
    ("ecc-ed25519", re.compile(r'(?<![A-Za-z0-9])(?:ECC_NIST_EDWARDS25519|EC_SIGN_ED25519)(?![A-Za-z0-9])'),
     "Ed25519", "VULNERABLE", "Elliptic Curve Cryptography (ECC)", "HIGH"),
    # ecdhe: the dominant quantum-vulnerable key exchange in real TLS configs,
    # and previously undetected entirely -- '\bDHE\b' cannot match it (preceded
    # by 'C') and '\bECDH\b' cannot either (followed by 'E'), so every
    # ECDHE-* cipher suite was reported with only its signature and symmetric
    # parts flagged while the key exchange itself stayed invisible. Listed
    # before ecdsa purely so key exchange reads before signature.
    ("ecdhe", re.compile(r'\bECDHE\b', re.IGNORECASE),
     "ECDHE (Elliptic Curve Diffie-Hellman Ephemeral)", "VULNERABLE",
     "Key Exchange (Elliptic Curve)", "HIGH"),
    ("ecdsa", re.compile(r'\bECDSA\b', re.IGNORECASE),
     "ECDSA", "VULNERABLE", "Elliptic Curve Cryptography (ECC)", "HIGH"),
    ("ecdh", re.compile(r'\bECDH\b', re.IGNORECASE),
     "ECDH", "VULNERABLE", "Elliptic Curve Cryptography (ECC)", "HIGH"),
    ("ecc-generic", re.compile(r'\bECC\b', re.IGNORECASE),
     "ECC (generic elliptic-curve reference)", "VULNERABLE", "Elliptic Curve Cryptography (ECC)", "HIGH"),

    # ── CLASSICALLY WEAK / DEPRECATED (not PQC-specific, still flagged) ──
    # A cipher suite's bare "SHA" ("DHE-RSA-AES128-SHA") is its record MAC,
    # HMAC-SHA1 -- not the SHA-1 hash whose collisions break signatures. Every
    # such suite is CBC, RC4 or 3DES, which have findings of their own (the CBC
    # one says the suites use HMAC-SHA1), so it is not a finding by itself.
    # SSH and IPsec name HMAC-SHA1 outright.
    # Suites that encrypt nothing, use 40/56-bit keys, or do not say who the server is. Placed first: they
    # claim only their own word, so the suite's other parts keep their findings.
    ("tls-null", re.compile(r'(?<=-WITH-)NULL(?=-)|(?<![\w!-])NULL(?=-(?:SHA256|SHA384|SHA|MD5)(?![\w-]))'
                            r'|(?<=[A-Z0-9]-)NULL(?=-(?:SHA256|SHA384|SHA|MD5)(?![\w-]))'),
     "NULL cipher suites (no encryption)", "WEAK", "Symmetric Cipher", "CRITICAL"),
    ("tls-export", re.compile(r'(?<=-)EXPORT(?:1024)?(?=-WITH-)|(?<![\w!-])EXP(?:1024)?(?=-[A-Z0-9])'),
     "Export-grade cipher suites (40 or 56-bit keys)", "WEAK", "Symmetric Cipher", "CRITICAL"),
    ("tls-anon", re.compile(r'(?<=-)anon(?=-(?:EXPORT-)?WITH-)|(?<![\w!-])A(?:EC)?DH(?=-[A-Z0-9])'),
     "Anonymous cipher suites (no server authentication)", "WEAK", "Key Exchange (no authentication)", "CRITICAL"),
    ("hmac-sha1", re.compile(r'\bhmac[-_]sha1(?:-96|-etm@openssh\.com)?(?![\w-])', re.IGNORECASE),
     "HMAC-SHA1", "WEAK", "Message Authentication (MAC)", "LOW"),
    # Cisco's bare "sha" is SHA-1: "hash sha" and "integrity sha" in an IKE policy, "esp-sha-hmac"
    ("hmac-sha1", re.compile(r'\b(?:esp|ah)-sha-hmac\b', re.IGNORECASE),
     "HMAC-SHA1", "WEAK", "Message Authentication (MAC)", "LOW"),
    ("hmac-sha1", _Within(re.compile(r'^crypto (?:isakmp policy|ikev1 policy|ikev2 (?:policy|proposal))[^\n]*(?:\n[ \t]+[^\n]*)*',
                                     re.IGNORECASE | re.MULTILINE),
                          re.compile(r'^[ \t]+(?:hash|integrity|prf)[ \t]+[^\n]+$', re.IGNORECASE | re.MULTILINE),
                          re.compile(r'(?<![\w-])sha(?![\w-])', re.IGNORECASE)),
     "HMAC-SHA1", "WEAK", "Message Authentication (MAC)", "LOW"),
    ("md5", re.compile(r'\bMD5(?:(?=with)|(?=rsa)|\b)', re.IGNORECASE),
     "MD5", "WEAK", "Hash Function", "HIGH"),
    # sha1: matches 'SHA-1', 'SHA1', 'SHA 1' (including fused forms like SHA1withRSA), and MySQL's
    # mysql_native_password, which stores SHA1(SHA1(password)) (removed in MySQL 9.0)
    ("sha1", re.compile(r'\bSHA[\s\-_]?1(?:(?=with)|(?=rsa)|(?=dsa)|(?=ecdsa)|\b)|\bmysql_native_password\b',
                        re.IGNORECASE),
     "SHA-1", "WEAK", "Hash Function", "HIGH"),
    # "DES-CBC3-SHA" is OpenSSL's name for a 3DES suite; "\bDES\b" read it as
    # single DES (and CRITICAL).
    ("3des", re.compile(r'\b(?:3DES|Triple[\s\-_]?DES(?:_3KEY)?|TripleDES|DES-CBC3|DES[-_]EDE3?|TDEA)\b'
                        r'|(?<![A-Za-z0-9])DES_192_EDE3(?=_CBC)', re.IGNORECASE),
     "3DES / Triple DES", "WEAK", "Symmetric Cipher", "CRITICAL"),
    ("des", re.compile(r'\bDES\b|(?<![A-Za-z0-9])DES(?=_64_CBC)', re.IGNORECASE),
     "DES", "WEAK", "Symmetric Cipher", "CRITICAL"),
    ("rc4", re.compile(r'\bRC4\b|\barcfour(?:128|256)?\b', re.IGNORECASE),
     "RC4", "WEAK", "Symmetric Cipher", "CRITICAL"),
    # 64-bit block ciphers besides 3DES: open to the same birthday attack (SWEET32). Only as a cipher's
    # name: "idea", "cast" and "rc2" are ordinary words too.
    ("block64", re.compile(r'\bblowfish(?=-(?:cbc|ctr|ecb|cfb|ofb)\b)|(?<![\w-])BF(?=-(?:CBC|ECB|CFB|OFB)\b)'
                           r'|\bBlowfish\b(?=\s*/|["\'])', re.IGNORECASE),
     "Blowfish (64-bit block cipher)", "WEAK", "Symmetric Cipher", "HIGH"),
    ("block64", re.compile(r'\bcast(?:128|5)(?=-(?:cbc|ctr|ecb|cfb|ofb)\b)', re.IGNORECASE),
     "CAST-128 (64-bit block cipher)", "WEAK", "Symmetric Cipher", "HIGH"),
    ("block64", re.compile(r'(?<![\w!])IDEA(?=-CBC\b)', re.IGNORECASE),
     "IDEA (64-bit block cipher)", "WEAK", "Symmetric Cipher", "HIGH"),
    ("block64", re.compile(r'(?<![\w!])RC2(?=-(?:CBC|ECB|40|64|128)\b)', re.IGNORECASE),
     "RC2 (64-bit block cipher)", "WEAK", "Symmetric Cipher", "HIGH"),
    # ECB encrypts equal blocks to equal blocks. "ECB" alone is also a bank.
    ("ecb-mode", _Within(re.compile(r'\b(?:AES|DESede|3DES|DES|SM4|ARIA|Camellia|Blowfish|RC2)[-_/ ]?(?:\d{3}[-_/ ]?)?ECB\b'
                                    r'|\bECB[\s_-]?mode\b|\bmode["\']?\s*[:=]\s*["\']?ECB\b|\bMODE_ECB\b'
                                    r'|\bCipherMode\.ECB\b|\bmodes\.ECB\b', re.IGNORECASE),
                         re.compile(r'ECB', re.IGNORECASE)),
     "ECB-mode cipher", "WEAK", "Cipher Mode", "MEDIUM"),
    # RFC 9395 (April 2023) made IKEv1 historic; ML-KEM exists only in IKEv2.
    ("ikev1", re.compile(r'^IKEv1 accepted\b|^[ \t]*crypto[ \t]+(?:isakmp|ikev1)[ \t]+policy\b|\bset[ \t]+ike-version[ \t]+1\b'
                         r'|\bkeyexchange[ \t]*=[ \t]*ikev1\b|\bversion[ \t]+v1-only\b|<version>ikev1</version>',
                         re.IGNORECASE | re.MULTILINE),
     "IKEv1 (deprecated VPN key exchange protocol)", "WEAK", "Protocol Version", "MEDIUM"),
    # No encryption at all. Our own network test's words, and the settings that turn TLS off.
    ("no-tls", re.compile(r'^Encryption in transit: none\b|^[ \t]*ssl\s*=\s*["\']?(?:off|false|no|0)["\']?[ \t]*(?=[#;\r\n]|$)'
                          r'|^[ \t]*skip[-_]ssl\b(?!\s*=\s*["\']?(?:0|off|false|no)\b)|\bsslmode\s*=\s*["\']?disable\b|\buseSSL\s*=\s*false\b'
                          r'|\bsecurity\.protocol\s*=\s*PLAINTEXT\b|\bserver\.ssl\.enabled\s*[:=]\s*false\b',
                          re.IGNORECASE | re.MULTILINE),
     "No encryption in transit (plain text)", "WEAK", "Protocol Version", "HIGH"),
    ("sslv2", re.compile(r'\bSSL\s?v?2\b', re.IGNORECASE),
     "SSLv2", "WEAK", "Protocol Version", "CRITICAL"),
    ("sslv3", re.compile(r'\bSSL\s?v?3\b', re.IGNORECASE),
     "SSLv3", "WEAK", "Protocol Version", "CRITICAL"),
    # tls10: matches 'TLSv1.0' and bare 'TLSv1' (no .0 suffix -- common in NGINX ssl_protocols)
    # FortiGate writes "tlsv1-1" and PAN-OS "tls1-0"; "TLSv1_2" is Java's TLS 1.2, "TLSv1_2016" AWS's old policy.
    ("tls10", re.compile(r'\bTLS\s?v?1(?:\.0|[-_]0(?!\d))?(?![.\d]|[-_][1-3](?!\d))', re.IGNORECASE),
     "TLS 1.0", "WEAK", "Protocol Version", "CRITICAL"),
    ("tls11", re.compile(r'\bTLS\s?v?1(?:\.1\b|[-_]1(?!\d))', re.IGNORECASE),
     "TLS 1.1", "WEAK", "Protocol Version", "CRITICAL"),
    ("cbc-mode", re.compile(r'\bCBC\b', re.IGNORECASE),
     "CBC-mode cipher (non-AEAD)", "WEAK", "Cipher Mode", "MEDIUM"),
    # ... and the OpenSSL names that do not say it: a block cipher followed
    # directly by its MAC ("AES128-SHA", "ECDHE-RSA-AES256-SHA384") is CBC; the
    # AEAD suites name GCM, CCM or CHACHA20 there. Only the "-" between the two
    # is claimed, so the cipher, the key exchange and the MAC keep their findings.
    ("cbc-mode", re.compile(
        r'(?:(?<=\bAES)|(?<=\bAES128)|(?<=\bAES256)|(?<=-AES)|(?<=-AES128)|(?<=-AES256)'
        r'|(?<=CAMELLIA128)|(?<=CAMELLIA256)|(?<=ARIA128)|(?<=ARIA256)|(?<=\bSEED)|(?<=-SEED))'
        r'-(?=SHA(?:256|384)?(?![\w-]))',
        re.IGNORECASE),
     "CBC-mode cipher (non-AEAD)", "WEAK", "Cipher Mode", "MEDIUM"),

    # ── QUANTUM-SAFE / NIST PQC-SELECTED ──
    # aes256-gcm: matches 'AES-256-GCM', 'AES_256_GCM', and TLS 1.3 suite name 'TLS_AES_256_GCM_SHA384'
    ("aes256-gcm", re.compile(
        r'(?:\bAES[\s\-_]?256[\s\-_]?GCM\b|(?<![A-Z0-9])AES_256_GCM(?![A-Z0-9])|TLS_AES_256_GCM|\baes256gcm\d*\b)',
        re.IGNORECASE),
     "AES-256-GCM", "SAFE", "Symmetric Cipher (AEAD)", _SEV_INFO),
    # A cloud's default key: AWS KMS SYMMETRIC_DEFAULT and Google's GOOGLE_SYMMETRIC_ENCRYPTION are AES-256-GCM.
    ("aes256-gcm", re.compile(r'(?<![A-Za-z0-9_])(?:SYMMETRIC_DEFAULT|GOOGLE_SYMMETRIC_ENCRYPTION)(?![A-Za-z0-9_])'),
     "AES-256-GCM", "SAFE", "Symmetric Cipher (AEAD)", _SEV_INFO),
    ("aes256-gcm", re.compile(r'\b(?:esp-)?aes-?gcm[- ]256\b|\besp-gcm 256\b', re.IGNORECASE),
     "AES-256-GCM", "SAFE", "Symmetric Cipher (AEAD)", _SEV_INFO),
    ("aes256", re.compile(r'\bAES[\s\-_]?256\b|(?<=\bAES-CBC-)256\b|(?<=\bAES-CTR-)256\b', re.IGNORECASE),
     "AES-256", "SAFE", "Symmetric Cipher", _SEV_INFO),
    ("aes192", re.compile(r'\bAES[\s\-_]?192\b|\baes192gcm\d*\b|(?<=\bAES-CBC-)192\b|(?<=\bAES-CTR-)192\b', re.IGNORECASE),
     "AES-192 (quantum-safe but AES-256 preferred)", "SAFE", "Symmetric Cipher", _SEV_INFO),
    # Cisco's "esp-aes" with no size is AES-128
    ("aes128", re.compile(r'\bAES[\s\-_]?128\b|\baes128gcm\d*\b|(?<=\bAES-CBC-)128\b|(?<=\bAES-CTR-)128\b'
                          r'|\b(?:esp-)?aes-?gcm[- ]128\b|\besp-aes(?![\w-])(?![ \t]+(?:128|192|256)\b)', re.IGNORECASE),
     "AES-128 (quantum-safe but AES-256 preferred)", "SAFE", "Symmetric Cipher", _SEV_INFO),
    # SSH's hybrid key exchanges, whole with their hash.
    ("pqc-hybrid-kem", re.compile(r'(?<![\w-])mlkem\d{3,4}(?:x25519|nistp(?:256|384))-sha\d{3}(?:@openssh\.com)?(?![\w-])',
                                  re.IGNORECASE),
     lambda m: m.group(0).split("@")[0], "SAFE", "PQC Hybrid Key Exchange (NIST-selected, hybrid mode)", _SEV_INFO),
    ("pqc-hybrid-kem", re.compile(r'(?<![\w-])sntrup761x25519-sha512(?:@openssh\.com)?(?![\w-])', re.IGNORECASE),
     "sntrup761x25519-sha512", "SAFE",
     "PQC Hybrid Key Exchange (Streamlined NTRU Prime: quantum-resistant, not a NIST standard)", _SEV_INFO),
    ("sha384", re.compile(r'\bSHA[\s\-_]?384\b', re.IGNORECASE),
     "SHA-384", "SAFE", "Hash Function", _SEV_INFO),
    ("sha512", re.compile(r'\bSHA[\s\-_]?512\b', re.IGNORECASE),
     "SHA-512", "SAFE", "Hash Function", _SEV_INFO),
    ("sha256", re.compile(r'\bSHA[\s\-_]?256\b', re.IGNORECASE),
     "SHA-256 (acceptable minimum)", "SAFE", "Hash Function", _SEV_INFO),
    ("sha3", re.compile(r'\bSHA[\s\-_]?3\b', re.IGNORECASE),
     "SHA-3", "SAFE", "Hash Function", _SEV_INFO),
    # pqc-hybrid-kem: the *fused* hybrid group names that real TLS stacks
    # actually negotiate -- 'X25519MLKEM768' (the IETF/browser default),
    # 'X25519Kyber768Draft00', 'SecP256r1MLKEM768', 'X448MLKEM1024'. These were
    # invisible to the 'kyber' rule below, because '\bML[\s\-]?KEM\b' cannot
    # match inside 'X25519MLKEM768' -- the preceding '9' is a word character, so
    # there is no word boundary. The effect was that a server which had already
    # deployed hybrid post-quantum key exchange got no credit for it, the exact
    # mirror of the ML-DSA false positive. Must be listed before 'kyber' so the
    # fused form claims the span first.
    ("pqc-hybrid-kem", re.compile(
        r'\b(?:X25519|X448|SecP256r1|SecP384r1|P256|P384)'
        r'(?:[\s\-_]?(?:MLKEM|ML[\s\-]KEM|Kyber))'
        r'[\s\-_]?\d{3,4}(?:Draft\d+)?\b',
        re.IGNORECASE),
     None, "SAFE", "PQC Hybrid Key Exchange (NIST-selected, hybrid mode)", _SEV_INFO),
    # strongSwan's additional key exchange (RFC 9370)
    ("pqc-hybrid-kem", re.compile(r'(?<![A-Za-z0-9_])ke[1-7]_mlkem(512|768|1024)(?![A-Za-z0-9_])', re.IGNORECASE),
     lambda m: f"ML-KEM-{m.group(1)} (IKEv2 additional key exchange)", "SAFE",
     "PQC Hybrid Key Exchange (NIST-selected, hybrid mode)", _SEV_INFO),
    # FortiGate: "set addke1 36"
    ("pqc-hybrid-kem", _Within(re.compile(r'^[ \t]*set[ \t]+addke[1-7][ \t]+[\d \t]+$', re.IGNORECASE | re.MULTILINE),
                               re.compile(r'(?<=[ \t])(?:3[5-7]|10(?:8[0-5]|89|9[0-4]))(?!\d)')),
     _forti_addke_namer, "SAFE", "PQC Hybrid Key Exchange (NIST-selected, hybrid mode)", _SEV_INFO),
    # Without hyphens: OpenSSL's group "MLKEM768", a cloud's "ML_KEM_768", "PQ_SIGN_ML_DSA_65"
    ("kyber", re.compile(r'(?<![A-Za-z0-9])ML_?KEM_?(512|768|1024)(?![A-Za-z0-9])', re.IGNORECASE),
     lambda m: f"ML-KEM-{m.group(1)}", "SAFE", "PQC Key Encapsulation (NIST-selected)", _SEV_INFO),
    ("dilithium", re.compile(r'(?<![A-Za-z0-9])ML_?DSA_?(44|65|87)(?![A-Za-z0-9])', re.IGNORECASE),
     lambda m: f"ML-DSA-{m.group(1)}", "SAFE", "PQC Digital Signature (NIST-selected)", _SEV_INFO),
    ("sphincs", re.compile(r'(?<![A-Za-z0-9])SLH_DSA_(?:SHA2|SHAKE)_\d{3}[SF](?![A-Za-z0-9])', re.IGNORECASE),
     _slh_namer, "SAFE", "PQC Digital Signature (NIST-selected)", _SEV_INFO),
    ("kyber", re.compile(r'\b(?:CRYSTALS[\s\-]?Kyber|ML[\s\-]?KEM)\b', re.IGNORECASE),
     "CRYSTALS-Kyber / ML-KEM", "SAFE", "PQC Key Encapsulation (NIST-selected)", _SEV_INFO),
    ("dilithium", re.compile(r'\b(?:CRYSTALS[\s\-]?Dilithium|ML[\s\-]?DSA)\b', re.IGNORECASE),
     "CRYSTALS-Dilithium / ML-DSA", "SAFE", "PQC Digital Signature (NIST-selected)", _SEV_INFO),
    # sphincs: matches 'SPHINCS+', 'SPHINCS+-SHA2-128s', 'SLH-DSA'
    # Note: \b doesn't work after '+' so use a lookahead instead.
    ("sphincs", re.compile(r'\bSPHINCS[+]?(?:-SHA\d+)?\b|\bSLH[\s\-]?DSA\b', re.IGNORECASE),
     "SPHINCS+ / SLH-DSA", "SAFE", "PQC Digital Signature (NIST-selected)", _SEV_INFO),
    ("falcon", re.compile(r'\b(?:Falcon|FN[\s\-]?DSA)\b', re.IGNORECASE),
     "Falcon / FN-DSA", "SAFE", "PQC Digital Signature (NIST-selected)", _SEV_INFO),
    # chacha20: matches 'ChaCha20-Poly1305', 'ChaCha20_Poly1305', and TLS 1.3 cipher suite
    # 'TLS_CHACHA20_POLY1305_SHA256' (underscore form used in NGINX/HAProxy ssl_ciphers).
    ("chacha20", re.compile(
        r'(?:\bChaCha20[\s\-_]?Poly1305\b|TLS[_\-]CHACHA20[_\-]POLY1305|\bCHACHA20[_\-]POLY1305\b)',
        re.IGNORECASE),
     "ChaCha20-Poly1305", "SAFE", "Symmetric Cipher (AEAD)", _SEV_INFO),

    # ── WEB SERVER TLS (signals: TLS is served here) ──────────────────────────
    ("web-tls", re.compile(r'^[ \t]*(?:ssl_certificate|SSLEngine\s+on|SSLCertificateFile)\b.*$',
                           re.IGNORECASE | re.MULTILINE),
     "Web server TLS", "VULNERABLE", "Web Server TLS Configuration", "MEDIUM"),
    ("haproxy-tls", re.compile(r'^[ \t]*bind\s[^\n]*\bssl\b[^\n]*$', re.IGNORECASE | re.MULTILINE),
     "HAProxy TLS", "VULNERABLE", "Web Server TLS Configuration", "MEDIUM"),

    # ── DATABASE / SERVER TLS CONFIG PATTERNS ──────────────────────────────────
    # Catches MySQL/MariaDB/PostgreSQL config files that enable SSL/TLS transport
    # but do not specify a PQC-ready cipher suite.
    ("db-ssl-cert",
     re.compile(r'^\s*ssl[\-_]cert\s*=\s*.+', re.IGNORECASE | re.MULTILINE),
     "Database TLS Certificate",
     "VULNERABLE",
     "Database TLS Configuration",
     "HIGH"),
    ("db-ssl-key",
     re.compile(r'^\s*ssl[\-_]key\s*=\s*.+', re.IGNORECASE | re.MULTILINE),
     "Database TLS Key",
     "VULNERABLE",
     "Database TLS Configuration",
     "HIGH"),
    ("db-tls12",
     re.compile(r'\btls[_\-]?version\s*=\s*["\']?TLSv1\.2["\']?', re.IGNORECASE),
     "TLSv1.2",
     "VULNERABLE",
     "Protocol Version",
     "HIGH"),
    ("db-tls13-no-pqc",
     re.compile(r'\btls[_\-]?version\s*=\s*["\']?TLSv1\.3["\']?', re.IGNORECASE),
     "TLSv1.3",
     "VULNERABLE",
     "Protocol Version",
     "MEDIUM"),

    # ── SPRING BOOT / JAVA APPLICATION TLS ────────────────────────────────────
    ("springboot-ssl-enabled",
     re.compile(r'^\s*server\.ssl\.enabled\s*[=:]\s*true', re.IGNORECASE | re.MULTILINE),
     "Spring Boot TLS",
     "VULNERABLE", "Application TLS Configuration", "HIGH"),
    ("java-keystore-pkcs12",
     re.compile(r'^\s*server\.ssl\.key[\-_]store[\-_]type\s*[=:]\s*PKCS12', re.IGNORECASE | re.MULTILINE),
     "Java PKCS12 Keystore",
     "VULNERABLE", "Application TLS Configuration", "HIGH"),

    # ── KUBERNETES / CONTAINER TLS ────────────────────────────────────────────
    ("k8s-tls-secret",
     re.compile(r'kubernetes\.io/tls', re.IGNORECASE),
     "Kubernetes TLS Secret",
     "VULNERABLE", "Container / Cloud TLS Configuration", "HIGH"),
    ("k8s-ingress-tls",
     re.compile(r'^\s*tls:\s*$', re.IGNORECASE | re.MULTILINE),
     "Kubernetes Ingress TLS",
     "VULNERABLE", "Container / Cloud TLS Configuration", "MEDIUM"),

    # ── STRONGSWAN / IPSEC modpXXXX DH GROUPS ─────────────────────────────
    ("ipsec-modp",
     re.compile(r'\bmodp(1024|1536|2048|3072|4096|6144|8192)\b', re.IGNORECASE),
     lambda m: f"DH modp{m.group(1)}",
     "VULNERABLE", "Key Exchange (Diffie-Hellman)",
     lambda m: "CRITICAL" if int(m.group(1)) <= 2048 else "HIGH"),

    # ── GENERIC TLS VERSION IN ENV / YAML / TOML FORMATS ──────────────────────
    ("tls12-env-var",
     re.compile(r'TLS[_\-]?VERSION\s*[=:]\s*["\']?(?:TLSv?)?1\.2["\']?', re.IGNORECASE),
     "TLSv1.2",
     "VULNERABLE", "Protocol Version", "HIGH"),
    ("tls-min-version",
     re.compile(r'\bmin[_\-]?(?:tls[_\-]?)?version\s*[=:]\s*["\']?(?:TLSv?)?1\.2["\']?', re.IGNORECASE),
     "TLSv1.2",
     "VULNERABLE", "Protocol Version", "HIGH"),

    # ── APACHE KAFKA TLS CONFIGURATION ────────────────────────────────────
    ("kafka-ssl-keystore",
     re.compile(r'^\s*ssl\.keystore\.location\s*=\s*.+', re.IGNORECASE | re.MULTILINE),
     "Kafka Broker TLS",
     "VULNERABLE", "Application TLS Configuration", "HIGH"),
    ("kafka-ssl-keystore-type",
     re.compile(r'^\s*ssl\.keystore\.type\s*=\s*(?:JKS|PKCS12)', re.IGNORECASE | re.MULTILINE),
     "Kafka PKCS12 Keystore",
     "VULNERABLE", "Application TLS Configuration", "HIGH"),
    ("kafka-ssl-protocol",
     re.compile(r'^\s*ssl\.protocol\s*=\s*TLS', re.IGNORECASE | re.MULTILINE),
     "Kafka TLS",
     "VULNERABLE", "Application TLS Configuration", "MEDIUM"),
    ("kafka-ssl-enabled-protocols",
     re.compile(r'^\s*ssl\.enabled\.protocols\s*=\s*.*TLSv?1\.2', re.IGNORECASE | re.MULTILINE),
     "TLSv1.2",
     "VULNERABLE", "Protocol Version", "HIGH"),

    # ── GnuTLS PRIORITY STRINGS ───────────────────────────────────────────
    ("gnutls-tls12",
     re.compile(r'VERS-TLS1\.2', re.IGNORECASE),
     "TLSv1.2",
     "VULNERABLE", "Protocol Version", "HIGH"),
    ("gnutls-tls10",
     re.compile(r'VERS-TLS1\.0', re.IGNORECASE),
     "TLSv1.0",
     "WEAK", "Protocol Version", "CRITICAL"),
    ("gnutls-no-pqc",
     re.compile(r'GnuTLS[:\s].*(?:NORMAL|SECURE)', re.IGNORECASE),
     "GnuTLS Profile",
     "VULNERABLE", "Protocol Version", "MEDIUM"),

    # ── HAPROXY DH PARAM SIZE ───────────────────────────────────────────
    ("haproxy-dh-param",
     re.compile(r'tune\.ssl\.default-dh-param\s+(\d+)', re.IGNORECASE),
     lambda m: f"DH {m.group(1)}-bit",
     "VULNERABLE", "Key Exchange (Diffie-Hellman)",
     lambda m: "CRITICAL" if int(m.group(1)) <= 2048 else "HIGH"),

    # ── JVM / JDK SYSTEM PROPERTIES ───────────────────────────────────────────
    ("jvm-https-protocols",
     re.compile(r'-Dhttps?\.protocols\s*=\s*[\w,.]*TLSv?1\.2', re.IGNORECASE),
     "TLSv1.2",
     "VULNERABLE", "Protocol Version", "HIGH"),
    ("jvm-disabled-algorithms",
     re.compile(r'-Djdk\.tls\.disabledAlgorithms\s*=\s*\S+', re.IGNORECASE),
     "JVM disabledAlgorithms",
     "VULNERABLE", "Application TLS Configuration", "MEDIUM"),
    ("jvm-tls-version",
     re.compile(r'-Djavax\.net\.ssl\.(?:trustStore|keyStore)\w*\s*=\s*.+', re.IGNORECASE),
     "JVM JSSE Keystore",
     "VULNERABLE", "Application TLS Configuration", "HIGH"),

    # ── WINDOWS CRYPTOAPI / CNG REGISTRY EXPORTS (.reg) ──────────────────
    ("winreg-schannel-tls10",
     re.compile(r'SCHANNEL[\\]+Protocols[\\]+TLS 1\.0', re.IGNORECASE),
     "TLSv1.0",
     "WEAK", "Protocol Version", "CRITICAL"),
    ("winreg-schannel-tls12",
     re.compile(r'SCHANNEL[\\]+Protocols[\\]+TLS 1\.2', re.IGNORECASE),
     "TLSv1.2",
     "VULNERABLE", "Protocol Version", "HIGH"),
    # CNG RSA: matches HKEY path containing CNG and RSA (used in CNG algorithm provider entries)
    ("winreg-cng-rsa",
     re.compile(r'(?:HKEY_LOCAL_MACHINE|HKLM).*CNG.*RSA', re.IGNORECASE),
     "Windows CNG RSA provider registry entry (quantum-vulnerable asymmetric key)",
     "VULNERABLE", "Asymmetric Encryption (RSA)", "HIGH"),
]

# Recommendations and developer steps: src/backend/vapt/pqc_fixes.py (by what the
# algorithm does and the platform). The per-algorithm text that stood here told
# IKE users to configure "kyber3", called modp2048 classically weak, and cited
# NIST IR 8413 (a status report) as a standard.


# ══════════════════════════════════════════════════════════════════════════════
#  STANDARDS REFERENCES -- impacted FIPS and NIST SP 800-53 controls
# ══════════════════════════════════════════════════════════════════════════════
# Auditor feedback: a finding that says "NIST Reference: FIPS 203, FIPS 204,
# FIPS 205" tells the reader nothing -- it lists every PQC standard regardless
# of what was actually found. The description has to name the ONE standard that
# replaces the primitive in this finding.
#
# The mapping is by primitive, and the distinction that matters is:
#
#   FIPS 203  ML-KEM    replaces KEY ESTABLISHMENT  (RSA key transport, DH, ECDH)
#   FIPS 204  ML-DSA    replaces SIGNATURES         (RSA sig, DSA, ECDSA, EdDSA)
#   FIPS 205  SLH-DSA   alternative signature scheme, hash-based
#   FIPS 206  FN-DSA    still DRAFT -- never cited as a remediation target
#
# Symmetric ciphers and hash functions are deliberately absent. Grover's
# algorithm only halves their effective strength, so they are addressed by
# larger parameters (AES-256, SHA-384+) under CNSA 2.0 -- NOT by any of the
# FIPS 203-206 standards. Naming a PQC standard on an RC4 or MD5 finding would
# be precisely the imprecision this table exists to remove.
_FIPS_BY_CATEGORY = {
    "Asymmetric Encryption (RSA)":
        "FIPS 203 (ML-KEM) where RSA performs key establishment, and FIPS 204 "
        "(ML-DSA) where it performs digital signatures",
    "Asymmetric Digital Signature (DSA)":
        "FIPS 204 (ML-DSA), with FIPS 205 (SLH-DSA) as the hash-based alternative",
    "Key Exchange (Diffie-Hellman)":            "FIPS 203 (ML-KEM)",
    "Key Exchange (Elliptic Curve)":            "FIPS 203 (ML-KEM)",
    "Elliptic Curve Cryptography (ECC)":
        "FIPS 203 (ML-KEM) where the curve performs key agreement, and FIPS 204 "
        "(ML-DSA) where it performs signatures",
    "Database TLS Configuration":               "FIPS 203 (ML-KEM) for the TLS handshake",
    "Application TLS Configuration":            "FIPS 203 (ML-KEM) for the TLS handshake",
    "Container / Cloud TLS Configuration":      "FIPS 203 (ML-KEM) for the TLS handshake",
    "Protocol Version":                         "FIPS 203 (ML-KEM) for the TLS handshake",
}

# Rule-level overrides, where the curve's ROLE is unambiguous and the broader
# "Elliptic Curve Cryptography (ECC)" category answer would be vaguer than it
# needs to be. X25519 only ever does key agreement; Ed25519 only ever signs.
_FIPS_BY_RULE = {
    "ecc-x25519": "FIPS 203 (ML-KEM)",
    "ecc-ed25519": "FIPS 204 (ML-DSA)",
    "ecdh":        "FIPS 203 (ML-KEM)",
    "ecdhe":       "FIPS 203 (ML-KEM)",
    "ecdsa":       "FIPS 204 (ML-DSA)",
}

# NIST SP 800-53 Rev 5 controls each finding bears on. SC-13 (Cryptographic
# Protection) applies to every cryptographic finding; the rest are what make
# the reference useful to an assessor rather than boilerplate.
_NIST_80053_BY_CATEGORY = {
    "Asymmetric Encryption (RSA)":          "SC-12, SC-13",
    "Asymmetric Digital Signature (DSA)":   "SC-13, SC-17, IA-7",
    "Key Exchange (Diffie-Hellman)":        "SC-12, SC-13",
    "Key Exchange (Elliptic Curve)":        "SC-12, SC-13",
    "Elliptic Curve Cryptography (ECC)":    "SC-12, SC-13, SC-17",
    "Hash Function":                        "SC-13",
    "Symmetric Cipher":                     "SC-13, SC-28",
    "Symmetric Cipher (AEAD)":              "SC-13, SC-28",
    "Cipher Mode":                          "SC-8(1), SC-13",
    "Protocol Version":                     "SC-8, SC-8(1), SC-13",
    "Database TLS Configuration":           "SC-8, SC-8(1), SC-12, SC-13",
    "Application TLS Configuration":        "SC-8, SC-8(1), SC-12, SC-13",
    "Container / Cloud TLS Configuration":  "SC-8, SC-8(1), SC-12, SC-13",
}
_NIST_80053_DEFAULT = "SC-13"

# A PQC finding cites no CVE (the owner: "kep cvss remove cve"). Being quantum-vulnerable has none, and the
# classical breaks' CVEs (SWEET32, POODLE ...) are about a product's flaw, which VAPT reports.


def _fips_impacted(rule_id: str, crypto_category: str) -> str:
    """The PQC standard that replaces THIS primitive, or '' when none does."""
    return _FIPS_BY_RULE.get(rule_id) or _FIPS_BY_CATEGORY.get(crypto_category, "")


def _nist_80053_for(crypto_category: str) -> str:
    return _NIST_80053_BY_CATEGORY.get(crypto_category, _NIST_80053_DEFAULT)


def _resolve(value, m):
    if value is None:
        return m.group(0)
    if callable(value):
        return value(m)
    return value


# ══════════════════════════════════════════════════════════════════════════════
# TARGET / ASSET CONTEXT EXTRACTION (best-effort)
# ══════════════════════════════════════════════════════════════════════════════

_ASSET_HEADING_RE = re.compile(
    r'(?im)^\s*(?:host|target|system|asset|server|hostname|device|node|ip\s*address)\s*[:=]\s*(.+)$'
)


def _find_asset_context(content: str, match_start: int, filename: str) -> str:
    """Best-effort surrounding asset/heading context for a match -- looks
    backward up to ~800 chars for the nearest 'Host:'/'Target:'/'System:'-style
    line. Falls back to the filename when no such heading is found.

    The window starts at the beginning of a line. Cut mid-line, the rest of a
    comment ("# Asset: payments-api ...") read as a heading of its own, and the
    same algorithm on the same asset came out twice."""
    window_start = max(0, match_start - 800)
    window_start = content.rfind("\n", 0, window_start) + 1        # whole lines only
    window = content[window_start:match_start]
    hits = list(_ASSET_HEADING_RE.finditer(window))
    if hits:
        return hits[-1].group(0).strip()
    return filename


# Comment markers across the config formats this parser sees: nginx/apache/yaml/
# shell use '#', ini/php use ';', json5/js/java use '//', SQL uses '--', XML uses
# '<!--'. Only a marker at the START of the line makes the whole line a comment.
_COMMENT_MARKERS = ("#", "//", ";", "--", "<!--", "!")


def _is_comment_line(line: str) -> bool:
    """True when the line is entirely commented out.

    A trailing comment on a live directive ("ssl_ciphers ...;  # legacy") is NOT a
    comment line -- the directive is still in force and must still be assessed.
    """
    stripped = (line or "").strip()
    return bool(stripped) and stripped.startswith(_COMMENT_MARKERS)


def _line_containing(content: str, start: int, end: int) -> str:
    """Returns the full line(s) containing [start:end), guaranteed to be a real
    substring of `content` (grounding requirement) -- never paraphrased."""
    line_start = content.rfind("\n", 0, start) + 1
    line_end = content.find("\n", end)
    if line_end == -1:
        line_end = len(content)
    return content[line_start:line_end].strip() or content[start:end]


# ══════════════════════════════════════════════════════════════════════════════
# EXPOSURE CONTEXT CLASSIFICATION (best-effort, Enhancement 2)
# ══════════════════════════════════════════════════════════════════════════════

_EXTERNAL_SIGNALS = (
    # Not bare "public": every certificate dump says "Public Key Algorithm".
    "external", "internet-facing", "internet facing", "public-facing", "public facing",
    "publicly accessible", "public ip", "public internet", "dmz",
    "wan-facing", "external-facing", "perimeter",
)
_INTERNAL_SIGNALS = (
    "internal", "internal-only", "lan", "intranet", "private network", "on-prem",
)
# Word-boundary compiled versions of the above -- bare `sig in search_text`
# containment let short signals like "lan" false-match inside unrelated words
# (e.g. "Load Balancer" contains "lan" inside "baLANcer"), wrongly flipping a
# genuinely EXTERNAL-exposed asset to unclassified/INTERNAL and silently
# depressing its HNDL risk factor. Same class of bug already guarded against
# elsewhere in this codebase (see get_actionable_remediation()'s word-boundary
# note in this file). Phrases with spaces (e.g. "internet facing") still match
# correctly since \b anchors on the whole phrase's start/end.
_EXTERNAL_SIGNAL_RE = re.compile(
    r'\b(?:' + '|'.join(re.escape(s) for s in _EXTERNAL_SIGNALS) + r')\b', re.IGNORECASE
)
_INTERNAL_SIGNAL_RE = re.compile(
    r'\b(?:' + '|'.join(re.escape(s) for s in _INTERNAL_SIGNALS) + r')\b', re.IGNORECASE
)


def _classify_exposure(content: str, match_start: int, asset_ctx: str, filename: str) -> str:
    """Best-effort EXTERNAL/INTERNAL exposure classification for a match, based
    on nearby context (asset context line + a ~300-char window around the
    match + filename). Returns "" if both/neither found."""
    window_start = max(0, match_start - 300)
    window_end = min(len(content), match_start + 300)
    search_text = (
        (asset_ctx or "") + " " + content[window_start:window_end] + " " + (filename or "")
    ).lower()

    has_external = bool(_EXTERNAL_SIGNAL_RE.search(search_text))
    has_internal = bool(_INTERNAL_SIGNAL_RE.search(search_text))

    if has_external and not has_internal:
        return "EXTERNAL"
    if has_internal and not has_external:
        return "INTERNAL"
    return ""


# ══════════════════════════════════════════════════════════════════════════════
# PORT EXTRACTION (best-effort, Enhancement 3)
# ══════════════════════════════════════════════════════════════════════════════

_PORT_LABEL_RE = re.compile(r'\bport\s*[:=]?\s*(\d{1,5})\b', re.IGNORECASE)
_PORT_SUFFIX_RE = re.compile(r':(\d{1,5})\b')


def _find_port(content: str, match_start: int, match_end: int) -> str:
    """Best-effort nearby port number for a match -- searches the containing
    line plus a ~200-char window before/after for a 'Port: NNN' style label or
    a ':NNN' suffix immediately following a hostname/IP-looking token. Returns
    "" if no such reference is nearby -- never a fabricated/default port."""
    window_start = max(0, match_start - 200)
    window_end = min(len(content), match_end + 200)
    line = _line_containing(content, match_start, match_end)
    window = content[window_start:window_end]

    for text in (line, window):
        m = _PORT_LABEL_RE.search(text)
        if m:
            return m.group(1)

    for text in (line, window):
        m = _PORT_SUFFIX_RE.search(text)
        if m:
            return m.group(1)

    return ""


# ══════════════════════════════════════════════════════════════════════════════
# ENVIRONMENT CLASSIFICATION (best-effort, Enhancement 4)
# ══════════════════════════════════════════════════════════════════════════════

_PROD_RE = re.compile(r'\b(?:prod|production)\b', re.IGNORECASE)
_NON_PROD_RE = re.compile(
    r'\b(?:dev|development|test|testing|staging|uat|qa|sandbox)\b', re.IGNORECASE
)


def _classify_environment(content: str, match_start: int, asset_ctx: str, filename: str) -> str:
    """Best-effort PROD/NON_PROD environment classification for a match, based
    on asset context + filename + a nearby content window. Word-boundary
    matched to avoid false positives (e.g. "product" must not match "prod").
    Returns "" if both/neither found."""
    window_start = max(0, match_start - 300)
    window_end = min(len(content), match_start + 300)
    search_text = (
        (asset_ctx or "") + " " + content[window_start:window_end] + " " + (filename or "")
    )

    has_prod = bool(_PROD_RE.search(search_text))
    has_non_prod = bool(_NON_PROD_RE.search(search_text))

    if has_prod and not has_non_prod:
        return "PROD"
    if has_non_prod and not has_prod:
        return "NON_PROD"
    return ""


# ── Asset Category keyword maps (Whiteboard / RFP schema) ────────────────────
# Order matters: more specific categories are checked first so that e.g.
# "palo alto firewall" matches "Firewall" before the generic "Server" catch.
_ASSET_CATEGORY_RULES = [
    # Category label        Keyword signals (any match -> this category)
    # ORDER MATTERS: more specific/less ambiguous categories first.
    ("Firewall",            ("firewall", "palo alto", "pan-os", "fortigate", "fortinet",
                             "checkpoint", "check point", "cisco asa", "cisco firepower",
                             "firepower", "sophos", "pfsense", "iptables")),
    ("VPN",                 ("vpn", "ipsec", "globalprotect", "anyconnect", "pulse secure",
                             "fortivpn", "ssl vpn", "ikev2", "ikev1", "ike ", "strongswan",
                             "openvpn", "wireguard", "l2tp", "pptp", "isakmp")),
    # Cloud BEFORE PKI/HSM: AWS/Azure/GCP configs contain x.509/certificate
    # so PKI/HSM would fire wrongly if checked before Cloud.
    ("Cloud",               ("aws", "amazon", "aws kms", "aws iam",
                             "azure", "azure key vault", "azure blob", "azure ad",
                             "gcp", "google cloud", "gcp kms", "cloud hsm",
                             "cloudfront", "s3 bucket", "ec2", "eks", "aks", "gke",
                             "lambda", "key management service")),
    ("PKI / HSM",           ("pki", "certificate authority", "ca certificate", "root ca",
                             "intermediate ca", "hsm", "safenet", "thales", "luna",
                             "venafi", "entrust", "digicert", "microsoft ca", "adcs",
                             "x.509", "x509", "crl", "ocsp", "est protocol")),
    ("Database",            ("oracle", "oracle db", "mysql", "postgresql", "postgres",
                             "ms sql", "mssql", "sql server", "mongodb", "tde",
                             "transparent data encryption", "database encryption",
                             "sqlnet", "wallet_root", "tde_configuration",
                             "db2", "mariadb", "sybase")),
    ("Load Balancer",       ("nginx", "f5", "big-ip", "citrix adc", "netscaler",
                             "haproxy", "load balancer", "load-balancer", "reverse proxy",
                             "api gateway")),
    ("Web / App",           ("web application", "web app", "webapp", "apache", "tomcat",
                             "iis", "jetty", "django", "flask", "spring",
                             "rest api", "graphql", "oauth", "jwt",
                             "ssl_ciphers", "sslengine")),
    ("SSH / Remote Access", ("sshd", "ssh", "openssh", "putty", "rdp", "remote desktop",
                             "telnet", "jump server", "bastion")),
    # 'host'/'vm'/'server' removed: match inside server_name/ssh_host_rsa_key/vmware_tools
    ("Server",              ("linux", "ubuntu", "centos", "rhel", "debian",
                             "windows server", "linux server",
                             "virtual machine", "esxi", "vmware",
                             "hypervisor", "bare metal")),
]


def _classify_asset_category(asset_ctx: str, filename: str, content_window: str) -> str:
    """
    Deterministic asset category classifier.
    Maps the finding's asset_name, filename and a nearby content window
    to one of the Whiteboard/RFP-defined asset categories.
    100% offline keyword matching — never infers or guesses.
    Returns "Unknown" when no category signal is found.
    """
    combined = f"{asset_ctx or ''} {filename or ''} {content_window or ''}".lower()
    for category, rx in _ASSET_CATEGORY_RES:
        if rx.search(combined):
            return category
    return "Unknown"


# Whole-word keyword matching for the categories above ("eks" must not match
# "weeks", nor "aks" "leaks").
_ASSET_CATEGORY_RES = [
    (category, re.compile(r'(?<![a-z0-9])(?:' + '|'.join(re.escape(k.strip()) for k in keywords)
                          + r')(?![a-z0-9])'))
    for category, keywords in _ASSET_CATEGORY_RULES
]


# ══════════════════════════════════════════════════════════════════════════════
# OEM / VENDOR PQC READINESS MATRIX  (best-effort, Enhancement C)
# ══════════════════════════════════════════════════════════════════════════════
# Static, manually-curated reference table (src/backend/knowledge/pqc_oem_readiness.json)
# mapping vendor/product names to their known PQC readiness status. Loaded once
# at module level from the knowledge folder src/backend/shared/paths.py
# names. Missing/invalid file is non-fatal:
# OEM matching just yields no results, same "fail open, never crash" contract
# as _merge_knowledge_base().

_OEM_READINESS_PATH = os.path.join(_paths.KNOWLEDGE_DIR, "pqc_oem_readiness.json")


def _load_oem_readiness_table() -> dict:
    """Products only: keys starting with "_" are the file's own notes."""
    try:
        with open(_OEM_READINESS_PATH, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return {}
    return {k: v for k, v in data.items() if not str(k).startswith("_") and isinstance(v, dict)}


_OEM_READINESS_TABLE = _load_oem_readiness_table()


def _build_oem_matchers() -> List[Tuple["re.Pattern", str, str, str]]:
    """Builds (compiled_regex, product_name, vendor, status) tuples for every
    product-name key and vendor name in the readiness table. Each pattern
    matches its literal name on real word boundaries (custom lookaround, not
    bare substring containment) -- e.g. "F5" must not match inside "UTF5".
    Sorted longest-name-first so a more specific name (e.g. "Palo Alto
    PAN-OS") is tried before a shorter, less specific one (e.g. a bare vendor
    name like "Oracle") that might also appear in the same text."""
    matchers = []
    for product_name, info in _OEM_READINESS_TABLE.items():
        if not isinstance(info, dict):
            continue
        vendor = info.get("vendor", "")
        status = info.get("status", "")
        names = {product_name}
        if vendor:
            names.add(vendor)
        for name in names:
            if not name:
                continue
            pattern = re.compile(
                r'(?<![A-Za-z0-9])' + re.escape(name) + r'(?![A-Za-z0-9])', re.IGNORECASE
            )
            # Sort key is the literal matched name's own length (not the
            # product_name key's length) -- a short vendor name like "Oracle"
            # must not be tried before a longer, more specific product name
            # just because it happens to belong to a long product_name key.
            matchers.append((len(name), pattern, product_name, vendor, status))
    matchers.sort(key=lambda t: -t[0])
    return [(pattern, product_name, vendor, status) for _len, pattern, product_name, vendor, status in matchers]


_OEM_MATCHERS = _build_oem_matchers()


def _match_oem_readiness(content: str, filename: str) -> Tuple[str, str, str]:
    """Best-effort OEM/vendor PQC-readiness lookup against the static
    pqc_oem_readiness.json reference table. Checks both evidence content and
    filename. Returns (product_name, vendor, status), or ("", "", "") if
    nothing matched -- never fabricated."""
    if not _OEM_MATCHERS:
        return "", "", ""
    haystack = f"{content or ''} {filename or ''}"
    for pattern, product_name, vendor, status in _OEM_MATCHERS:
        if pattern.search(haystack):
            return product_name, vendor, status
    return "", "", ""


# ══════════════════════════════════════════════════════════════════════════════
# BLOCK-HEADING CONTEXT  (best-effort, supports Enhancements B & D)
# ══════════════════════════════════════════════════════════════════════════════

_DASH_LINE_RE = re.compile(r'^[-_=]{3,}$')


def _find_block_heading_context(content: str, match_start: int) -> str:
    """Best-effort broader context for a match, used ONLY to enrich
    finding.asset_name as a fallback when the stricter Phase-1
    _find_asset_context() found no 'Host:'/'Target:'-style heading (i.e. fell
    back to the bare filename) -- never overwrites a real Phase-1 match, and
    never touches _find_asset_context() itself.

    Narrative evidence (an architecture diagram's extracted text, a free-form
    device write-up) often labels a block with plain heading lines instead of
    'Label: value' pairs, e.g.:
        Internet Banking App - External Production System
        Palo Alto PAN-OS Firewall Configuration
        IPSec VPN Profile
        -----------------------------
        Certificate : RSA2048
    This walks back from the match to the start of the current blank-line
    delimited paragraph and collects the heading lines at its top -- stopping
    at the first dashed separator or 'label: value' line. Returns "" if
    nothing usable is found.
    """
    para_start = content.rfind("\n\n", 0, match_start)
    para_start = 0 if para_start == -1 else para_start + 2
    para_text = content[para_start:match_start]

    heading_lines = []
    for line in para_text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith(("#", "//", ";", "--", "/*", "*/", "http", "server", "{", "}")):
            break
        if _DASH_LINE_RE.match(stripped):
            break
        if ":" in stripped or "=" in stripped:
            break
        heading_lines.append(stripped)
    return " ".join(heading_lines)


# ══════════════════════════════════════════════════════════════════════════════
# DEPENDENCY CHAIN PARSING  (evidence-stated only, Enhancement D)
# ══════════════════════════════════════════════════════════════════════════════

_CHAIN_LINE_RE = re.compile(r'^.+(?:->|→|\|).+$')
_CHAIN_SPLIT_RE = re.compile(r'->|→|\|')
_VERTICAL_CONNECTOR_TOKENS = ("|", "│", "▼")


def _parse_dependency_chains(content: str) -> List[List[str]]:
    """Best-effort extraction of EXPLICITLY-stated dependency/architecture
    chains from evidence text. Only surfaces a chain when the evidence text
    itself states one -- never infers/guesses topology from nothing.

    Supports two formats:
      1. Single-line arrow/pipe chain: 'A -> B -> C', 'A | B | C', 'A -> B -> C'
         (arrow variants), comma-free simple separator-delimited chains.
      2. A simple vertical chain mirroring an architecture diagram's own
         layout -- one node name per line, delimited by connector-only lines
         ('|', a vertical bar glyph, or a downward-triangle glyph). Requires
         at least one such connector line to be present, so ordinary
         multi-line paragraph text is never mistaken for a chain.

    Returns [] if nothing matches.
    """
    chains: List[List[str]] = []
    lines = content.splitlines()

    # ── Format 1: single-line arrow/pipe chains ──
    for line in lines:
        stripped = line.strip()
        if not stripped or not _CHAIN_LINE_RE.match(stripped):
            continue
        segments = [seg.strip() for seg in _CHAIN_SPLIT_RE.split(stripped)]
        segments = [seg for seg in segments if seg]
        if len(segments) >= 2:
            chains.append(segments)

    # ── Format 2: simple vertical chain (node / connector / node / ...) ──
    current: List[str] = []
    saw_connector = False
    for line in lines + [""]:  # sentinel blank line flushes the last run
        stripped = line.strip()
        if not stripped:
            if saw_connector and len(current) >= 2:
                chains.append(current)
            current, saw_connector = [], False
            continue
        if stripped in _VERTICAL_CONNECTOR_TOKENS:
            saw_connector = True
            continue
        if _CHAIN_LINE_RE.match(stripped):
            # A single-line arrow chain, not a bare vertical node name --
            # already captured by Format 1 above.
            if saw_connector and len(current) >= 2:
                chains.append(current)
            current, saw_connector = [], False
            continue
        current.append(stripped)

    return chains


# ══════════════════════════════════════════════════════════════════════════════
# LEAD-AUDITOR REVIEW (2026-11-04): what an algorithm DOES, whether the evidence
# turns it OFF, and how severe that is.
# ══════════════════════════════════════════════════════════════════════════════
# Findings were rated from the algorithm's name alone. A quantum-vulnerable
# signature (an RSA certificate) was described and scored as "harvest now,
# decrypt later", which only key exchange is exposed to; "!MD5" (MD5 turned
# OFF in nginx's default cipher string) was an MD5 finding; HMAC-SHA1 carried
# the SHA-1 collision CVE; a TLS minimum of 1.2 was "TLSv1.2 VULNERABLE"; and
# almost every finding on a web server was CRITICAL. The scale now:
#   CRITICAL  broken today: SSLv2/v3, RC4, single DES, NULL/export suites,
#             RSA or DH below 2048 bits, MD5 signatures
#   HIGH      quantum-vulnerable key exchange on an internet-facing asset;
#             quantum-vulnerable CA / code-signing keys; 3DES; SHA-1
#             signatures; DSA (no longer approved for signing)
#   MEDIUM    quantum-vulnerable key exchange elsewhere; other quantum-
#             vulnerable signatures; TLS 1.0/1.1; ssh-rsa; MD5/SHA-1 hashes
#   LOW       CBC suites, HMAC-SHA1, a classical group offered after a hybrid
#             one, "post-quantum key exchange not evidenced" on an internal
#             service
#   INFO      quantum-safe

_KEX_RULES = frozenset({"dh-group", "ssh-dh", "dhe", "dh-generic", "ecdhe", "ecdh", "ecc-x25519", "ecc-x448",
                        "ipsec-modp", "haproxy-dh-param", "ffdhe", "dh-sized", "rsa-kx", "pqc-hybrid-kem", "kyber"})
_SIG_RULES = frozenset({"dsa", "ecdsa", "ecc-ed25519", "ecc-ed448", "dilithium", "sphincs", "falcon", "ssh-rsa"})
_PK_RULES = frozenset({"rsa-sized", "rsa-generic", "ecc-p256", "ecc-p384", "ecc-p521", "ecc-secp256k1",
                       "ecc-brainpool", "ecc-sm2", "ecc-generic"})
_CURVE_RULES = frozenset({"ecc-x25519", "ecc-x448", "ecc-p256", "ecc-p384", "ecc-p521", "ecc-secp256k1",
                          "ecc-brainpool"})
# Offered beside a hybrid group on the same line, these are for clients that cannot use it yet.
_FALLBACK_KEX = frozenset({"ecc-x25519", "ecc-x448", "ecdhe", "ecdh", "ssh-dh", "dh-group", "ffdhe", "ipsec-modp"})
_NON_CLAIMING_RULES = frozenset({"rsa-kx", "ssh-rsa"})

# Rules that show TLS is configured, not an algorithm: they feed one "PQC
# readiness" finding per asset (post-pass), named after the service.
_TLS_SIGNAL_RULES = {
    "db-ssl-cert": "Database TLS", "db-ssl-key": "Database TLS", "db-tls12": "Database TLS",
    "db-tls13-no-pqc": "Database TLS", "springboot-ssl-enabled": "Application TLS",
    "java-keystore-pkcs12": "Application TLS", "k8s-tls-secret": "Kubernetes TLS",
    "k8s-ingress-tls": "Kubernetes TLS", "tls12-env-var": "Application TLS", "tls-min-version": "Application TLS",
    "kafka-ssl-keystore": "Kafka TLS", "kafka-ssl-keystore-type": "Kafka TLS", "kafka-ssl-protocol": "Kafka TLS",
    "kafka-ssl-enabled-protocols": "Kafka TLS", "gnutls-tls12": "GnuTLS", "gnutls-no-pqc": "GnuTLS",
    "jvm-https-protocols": "Java TLS", "jvm-disabled-algorithms": "Java TLS", "jvm-tls-version": "Java TLS",
    "winreg-schannel-tls12": "Windows Schannel TLS", "web-tls": "Web server TLS", "haproxy-tls": "HAProxy TLS",
}
# Not a finding at all: a CNG RSA provider is registered on every Windows host.
_SIGNAL_ONLY_RULES = frozenset({"winreg-cng-rsa"})

_KEX_MARKERS = re.compile(
    r'(?:ecdh[_-]?curves?|\bcurves?\b|\bgroups?\b|kexalgorithms|key[\s_-]?exchange|keyshares?|key_share|'
    r'supported[_-]groups|named[\s_-]?groups?|\bike\s*=|\besp\s*=|proposals?\s*=|\bpfs\b|\bkex\b|'
    r'\bdh[\s_-]?group|encrypt_decrypt|key[\s_-]?agreement|ssl_dhparam|key[\s_-]?transport)', re.IGNORECASE)
_SIG_MARKERS = re.compile(
    r'(?:certificate|\bcert\b|\bcrt\b|\.crt\b|\.pem\b|signature|signing|\bsign\b|sign_verify|hostkey|'
    r'host[\s_-]?key|x\.?509|public[\s_-]key|asn1 oid|keyalg|key[\s_-]?algorithm|-----begin|\bcsr\b|'
    r'default_bits|code[\s_-]?sign|authenticode|jarsigner|signtool|keyspec|\bissuer\b|\bsubject\b|leftcert|'
    r'rightcert|authby|\bwith(?:rsa|dsa|ecdsa)|ssh-|rsa-sha2|sha\d*rsa|ecdsa-with|'
    r'\b(?:rsa|ecdsa|dsa|dss)-sig(?:natures?)?\b)', re.IGNORECASE)
# An IPsec proposal names its parts with "-" as a TLS suite does: "aes128-sha1" there is HMAC-SHA1.
_IPSEC_PROPOSAL = re.compile(r'\b(?:ike|esp|ah)\s*=|proposals?\s*=|^\s*set\s+proposal\b', re.IGNORECASE)
_MAC_MARKERS = re.compile(r'(?:\bmacs?\b|\bhmac|integrity|\b(?:ike|esp|ah)\s*=|proposals?\s*=|\bprf|^\s*set\s+proposal\b|'
                          r'\bauthentication-algorithm\b|\besp authentication\b|ike-crypto-profiles\b.*\bhash\b|'
                          r'<(?:hash|authentication)>\s*<member>|ssh-mac-algo)', re.IGNORECASE)
_PASSWORD_MARKERS = re.compile(
    r'(?:password_encryption|^\s*host(?:ssl|nossl|gssenc)?\s+\S+\s+\S+|^\s*local\s+\S+\s+\S+|pg_hba|'
    r'auth[_-]?method|\bpasswd\b|password)', re.IGNORECASE | re.MULTILINE)
_HYBRID_RE = re.compile(
    r'(?:X25519|X448|SecP256r1|SecP384r1|P256|P384)[\s_-]?(?:MLKEM|ML[\s-]KEM|Kyber)[\s_-]?\d{3,4}'
    r'|mlkem\d{3,4}(?:x25519|nistp\d{3})|sntrup761x25519|ke\d_mlkem\d{3,4}', re.IGNORECASE)
# One IKE proposal with ML-KEM in it: its classical group is the other half of the same key exchange.
_IKE_HYBRID_PROPOSAL = re.compile(r'(?:^|-)ke\d_mlkem\d{3,4}(?:-|$)', re.IGNORECASE)
_SIGN_TOKEN = re.compile(r'(?:^|_)SIGN(?:_|$)')
_SUITE_CIPHERS = re.compile(r'(?:AES|CHACHA20|CAMELLIA|3DES|DES|RC4|RC2|SEED|ARIA|IDEA|NULL|GCM|CBC)',
                            re.IGNORECASE)
_SUITE_KEX_PREFIX = ("ECDHE", "DHE", "ECDH", "DH", "RSA", "PSK", "SRP", "EDH", "AECDH", "ADH", "KRB5", "EXP",
                     "TLS", "SSL")
_OPENSSH_REMOVE = re.compile(
    r'^\s*(?:Ciphers|MACs|KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|'
    r'CASignatureAlgorithms|HostbasedAcceptedAlgorithms|HostbasedAcceptedKeyTypes)\s+-', re.IGNORECASE)
# MongoDB's net.tls.disabledProtocols / --tlsDisabledProtocols lists what is turned OFF.
_DISABLE_WORDS = re.compile(r'disabled(?:algorithms|protocols|ciphers)|\bdisabled?\b|\bdeny\b|\bdenied\b|\bblacklist', re.IGNORECASE)


def _combined_with_pqc(text: str, start: int) -> str:
    """A firewall's or router's Diffie-Hellman group whose tunnel also does ML-KEM: "required" (both keys are always
    used together, RFC 9370), "optional" (a peer without ML-KEM still gets the classical group alone), or ""."""
    ls = text.rfind("\n", 0, start) + 1
    line = text[ls:text.find("\n", start) if text.find("\n", start) != -1 else len(text)]
    if re.match(r'\s*set\s+dhgrp\b', line, re.IGNORECASE):                              # FortiGate: edit ... next
        s = max(text.rfind("\n    edit ", 0, start), text.rfind("edit ", 0, start))
        e = re.compile(r'^\s*(?:next|end)\s*$', re.IGNORECASE | re.MULTILINE).search(text, start)
        block = text[max(s, 0):e.start() if e else len(text)]
        rounds = re.findall(r'^\s*set\s+addke[1-7]\s+([\d \t]+)$', block, re.IGNORECASE | re.MULTILINE)
        rounds = [r.split() for r in rounds if r.split() != ["0"]]
        return "" if not rounds else ("required" if any("0" not in r for r in rounds) else "optional")
    if re.match(r'[ \t]+group\s', line, re.IGNORECASE):                                  # Cisco: an indented block
        head = [m.start() for m in re.finditer(r'^\S', text[:start], re.MULTILINE)]
        nxt = re.compile(r'^\S', re.MULTILINE).search(text, start)
        block = text[head[-1] if head else 0:nxt.start() if nxt else len(text)]
        m = re.search(r'^\s+pqc\s+mlkem\d+(?:\s+(optional|required))?', block, re.IGNORECASE | re.MULTILINE)
        return "" if not m else ("required" if (m.group(1) or "").lower() == "required" else "optional")
    return ""


def _cisco_block(text: str, start: int) -> str:
    """The unindented line heading the indented block `start` is in ("crypto isakmp policy 10"), or ""."""
    ls = text.rfind("\n", 0, start) + 1
    if text[ls:ls + 1] not in (" ", "\t"):
        return ""
    head = None
    for head in re.finditer(r'^\S[^\n]*', text[:ls], re.MULTILINE):
        pass
    return head.group(0) if head else ""


def _token_at(text: str, start: int, end: int) -> str:
    s, e = start, end
    while s > 0 and (text[s - 1].isalnum() or text[s - 1] in "-_"):
        s -= 1
    while e < len(text) and (text[e].isalnum() or text[e] in "-_"):
        e += 1
    return text[s:e]


def _is_suite_token(tok: str) -> bool:
    """A TLS cipher-suite name ("ECDHE-RSA-AES128-SHA", "TLS-RSA-WITH-...")."""
    t = (tok or "").upper().replace("_", "-")
    if "-WITH-" in t:
        return True
    parts = t.split("-")
    return len(parts) >= 3 and parts[0] in _SUITE_KEX_PREFIX and bool(_SUITE_CIPHERS.search(t))


def _is_tls_suite(tok: str) -> bool:
    """A TLS cipher-suite name, and not an X.509 signature algorithm ("ecdsa-with-SHA256")."""
    t = (tok or "").upper().replace("_", "-")
    if "-WITH-" in t:
        return t.startswith(("TLS-", "SSL-"))
    return _is_suite_token(tok)


def _code_part(line: str) -> str:
    """The line without a trailing comment."""
    for mark in (" #", "\t#", " //"):
        i = line.find(mark)
        if i > 0:
            line = line[:i]
    return line


def _logical_line(text: str, start: int) -> str:
    """The line holding `start`, joined to the lines it continues (a Java
    properties value runs on over lines ending in a backslash)."""
    ls = text.rfind("\n", 0, start) + 1
    le = text.find("\n", start)
    le = len(text) if le == -1 else le
    line = text[ls:le]
    prev_end = ls - 1
    while prev_end > 0:
        ps = text.rfind("\n", 0, prev_end) + 1
        prev = text[ps:prev_end]
        if not prev.rstrip().endswith("\\"):
            break
        line = prev + "\n" + line
        prev_end = ps - 1
    return line


def _schannel_disabled(text: str, start: int) -> bool:
    """A Schannel protocol key whose values turn it off."""
    end = text.find("\n[", start)
    block = text[start:end if end != -1 else len(text)]
    return bool(re.search(r'"Enabled"\s*=\s*dword:0+\s*$', block, re.IGNORECASE | re.MULTILINE)
                or re.search(r'"DisabledByDefault"\s*=\s*dword:0*1\s*$', block, re.IGNORECASE | re.MULTILINE))


def _is_negated(rule_id: str, text: str, start: int, line: str) -> bool:
    """The evidence turns the algorithm OFF: "!MD5" and "-RC4" in a cipher
    string, "-TLSv1" in Apache's SSLProtocol, "-VERS-TLS1.0" in a GnuTLS
    priority string, "no-sslv3" in HAProxy, a "-" list in sshd_config, Java's
    disabledAlgorithms, MongoDB's disabledProtocols, a Schannel key set to Enabled=0."""
    if rule_id == "no-tls":
        return False                                        # the setting is about turning TLS off
    before = text[max(0, start - 3):start]
    if before.endswith("!"):
        return True
    if before.endswith("-") and (len(before) < 2 or before[-2] in " \t:,;'\"=(+|"):
        return True
    if before.lower().endswith(("no-", "no_")):
        return True
    # A "-" or "!" that starts the whole token: GnuTLS "NORMAL:-VERS-TLS1.0".
    ts = start
    while ts > 0 and (text[ts - 1].isalnum() or text[ts - 1] in "_-."):
        ts -= 1
    if text[ts:start].startswith(("-", "!")) and (ts == 0 or text[ts - 1] in " 	:,;'\"=(+|"):
        return True
    # ... or just before it: "!EXP-RC4-MD5" leaves out the suite, so its RC4 too.
    if ts > 0 and text[ts - 1] == "!":
        return True
    logical = _logical_line(text, start)
    if _OPENSSH_REMOVE.match(logical):
        return True
    if _DISABLE_WORDS.search(_code_part(logical)):
        return True
    if "SCHANNEL" in line.upper() and _schannel_disabled(text, start):
        return True
    return False


# ── Discovery's own files (src/backend/inventory) ─────────────────────────────
# Real-time discovery knows what a config file has to be read for: what kind of
# asset this is, and where each statement was found. It says so in two comment
# forms only its files carry, so every other file is read exactly as before:
#   # @asset category=Source Code; platform=source-code; exposure=unknown; name=...
#   # @ jwt/algorithms.py:156  "RS256": RSAAlgorithm(...)      (above a statement)
# `service` (tls, ssh, ipsec) says which protocol a network test spoke: it decides the control.
# A "# @ " line says WHERE, so it reaches the finding's evidence and never its
# judgement: a path like src/sign/Hash.java must not make an MD5 hash a signature.
_DECLARED_ASSET_RE = re.compile(r'^# @asset (.+)$', re.MULTILINE)
_PROVENANCE = "# @ "


def _declared_asset(content: str) -> Dict[str, str]:
    m = _DECLARED_ASSET_RE.search(content[:2000])
    if not m:
        return {}
    parts = (p.partition("=") for p in m.group(1).split(";"))
    return {k.strip(): v.strip() for k, _, v in parts if k.strip()}


def _asset_sections(content: str) -> List[str]:
    """The content split by its "# @asset" lines, sections of the same asset joined; [content] for one asset."""
    marks = list(_DECLARED_ASSET_RE.finditer(content))
    if len({m.group(0) for m in marks}) < 2:
        return [content]
    by: Dict[str, List[str]] = {}
    for n, m in enumerate(marks):
        end = marks[n + 1].start() if n + 1 < len(marks) else len(content)
        by.setdefault(m.group(0), []).append(content[m.start():end])
    return ["\n\n\n".join(parts) for parts in by.values()]


def _provenance(content: str, start: int) -> str:
    """The "# @ " line heading the paragraph a match is in, without its marker."""
    para = content.rfind("\n\n", 0, start)
    para = 0 if para == -1 else para + 2
    end = content.find("\n", para)
    first = content[para:end if end != -1 else len(content)]
    return first[len(_PROVENANCE):].strip() if first.startswith(_PROVENANCE) else ""


def _context(text: str, start: int, lines_around: int = 2) -> str:
    """The match's line with up to `lines_around` lines either side."""
    ls = text.rfind("\n", 0, start) + 1
    s = ls
    for _ in range(lines_around):
        p = text.rfind("\n", 0, max(0, s - 1))
        s = p + 1 if p != -1 else 0
    e = text.find("\n", start)
    e = len(text) if e == -1 else e
    for _ in range(lines_around):
        n = text.find("\n", e + 1)
        e = len(text) if n == -1 else n
    around = text[s:e]
    if _PROVENANCE in around:
        around = "\n".join(ln for ln in around.split("\n") if not ln.startswith(_PROVENANCE))
    return around


_KEY_SPEC = re.compile(r'key_?spec', re.IGNORECASE)
_KEY_USAGE = re.compile(r'key_?usage["\']?\s*[:=]\s*["\']?(SIGN_VERIFY|ENCRYPT_DECRYPT|KEY_AGREEMENT)', re.IGNORECASE)


def _stated_key_usage(text: str, start: int, code: str) -> str:
    """sig / kex as an AWS KMS export says it: the KeyUsage nearest a KeySpec, within the same few lines."""
    if not _KEY_SPEC.search(code):
        return ""
    lo, hi = start, start
    for _ in range(6):
        lo = max(0, text.rfind("\n", 0, lo))
        nxt = text.find("\n", hi + 1)
        hi = len(text) if nxt == -1 else nxt
    near = [(abs(m.start() - start), m.group(1).upper()) for m in _KEY_USAGE.finditer(text, lo, hi)]
    if not near:
        return ""
    return "sig" if min(near)[1] == "SIGN_VERIFY" else "kex"


def _role_of(rule_id: str, text: str, start: int, end: int, line: str) -> str:
    """kex | sig | pk | fallback | suite-mac | mac | password | hash | cipher | mode | protocol | safe-*"""
    if rule_id in _KEX_RULES:
        if rule_id in ("pqc-hybrid-kem", "kyber"):
            return "kex"
        if _IKE_HYBRID_PROPOSAL.search(_token_at(text, start, end)):
            return "hybrid-half"
        if rule_id == "dh-group":
            beside = _combined_with_pqc(text, start)
            if beside:
                return "hybrid-half" if beside == "required" else "fallback"
        return "fallback" if _HYBRID_RE.search(line) and rule_id in _FALLBACK_KEX else "kex"
    if rule_id in _SIG_RULES:
        return "sig"
    if rule_id in _PK_RULES:
        tok = _token_at(text, start, end)
        if _is_suite_token(tok):
            return "sig"            # the suite's authentication: the certificate's key
        if _IKE_HYBRID_PROPOSAL.search(tok):
            return "hybrid-half"
        if _SIGN_TOKEN.search(tok):
            return "sig"            # EC_SIGN_P256_SHA256: the name says what the key is for
        if tok.startswith("RSA_DECRYPT"):
            return "kex"
        code = _code_part(line)
        usage = _stated_key_usage(text, start, code)
        if usage:
            return usage
        k, s = bool(_KEX_MARKERS.search(code)), bool(_SIG_MARKERS.search(code))
        if k and s:
            # Both on one line ("bind ... crt site.pem curves X25519:P-256"):
            # the nearer label before the match says what it is.
            col = start - (text.rfind("\n", 0, start) + 1)
            kp = max((mm.start() for mm in _KEX_MARKERS.finditer(code) if mm.start() < col), default=-1)
            sp = max((mm.start() for mm in _SIG_MARKERS.finditer(code) if mm.start() < col), default=-1)
            if kp != sp:
                k, s = kp > sp, sp > kp
        if not (k or s):
            ctx = _context(text, start)
            k, s = bool(_KEX_MARKERS.search(ctx)), bool(_SIG_MARKERS.search(ctx))
        if k and not s:
            return "fallback" if (_HYBRID_RE.search(line) and rule_id in _CURVE_RULES) else "kex"
        if s and not k:
            return "sig"
        return "pk"
    if rule_id in ("md5", "sha1"):
        tok = _token_at(text, start, end)
        code = _code_part(line)
        if _IPSEC_PROPOSAL.search(code) or re.match(r'crypto (?:isakmp|ikev[12]|ipsec)\b', _cisco_block(text, start),
                                                    re.IGNORECASE):
            return "mac"
        if _SUITE_CIPHERS.search(tok) and re.search(r'(?:MD5|SHA1?)$', tok, re.IGNORECASE) and "-" in tok:
            return "suite-mac"      # "RC4-MD5": the suite's MAC; its cipher has the finding
        before = text[max(0, start - 5):start].lower()
        if before.endswith(("hmac-", "hmac_")) or _MAC_MARKERS.search(code):
            return "mac"
        if rule_id == "md5" and _PASSWORD_MARKERS.search(code):
            return "password"
        if _SIG_MARKERS.search(code) or _SIG_MARKERS.search(_context(text, start, 1)):
            return "sig"
        return "hash"
    if rule_id == "hmac-sha1":
        return "mac"
    if rule_id in ("sha256", "sha384", "sha512", "sha3"):
        return "hash"
    if rule_id in ("cbc-mode", "ecb-mode"):
        return "mode"
    if rule_id in ("sslv2", "sslv3", "tls10", "tls11", "gnutls-tls10", "winreg-schannel-tls10", "no-tls", "ikev1"):
        return "protocol"
    return "cipher"


_DH_GROUP_BITS = {"1": 768, "2": 1024, "5": 1536, "14": 2048, "15": 3072, "16": 4096, "17": 6144, "18": 8192,
                  "22": 1024, "23": 2048, "24": 2048}
_SSH_DH_BITS = {"1": 1024, "14": 2048, "15": 3072, "16": 4096, "17": 6144, "18": 8192}
_KEYSIZE_ON_LINE = re.compile(r'(?:key[\s_-]?size|keysize|key[\s_-]?length|\bbits?\b)\D{0,4}(\d{3,5})|'
                              r'(\d{3,5})[\s-]?bits?\b', re.IGNORECASE)


def _bits_of(rule_id: str, m: "re.Match", line: str) -> Optional[int]:
    g = m.group(0)
    try:
        if rule_id == "rsa-sized":
            d = re.search(r'(\d{3,5})', g)
            return int(d.group(1)) if d else None
        if rule_id == "rsa-generic":
            k = _KEYSIZE_ON_LINE.search(_code_part(line))
            if k:
                v = int(k.group(1) or k.group(2))
                return v if 512 <= v <= 16384 else None
            return None
        if rule_id == "dh-group":
            d = re.search(r'(\d{1,2})', g)
            return _DH_GROUP_BITS.get(d.group(1)) if d else None
        if rule_id == "ssh-dh":
            return _SSH_DH_BITS.get(m.group(1) or "")
        if rule_id in ("ipsec-modp", "haproxy-dh-param", "ffdhe"):
            return int(m.group(1))
        if rule_id == "dh-sized":
            return int(re.findall(r'[0-9]{3,5}', g)[-1])
    except (ValueError, IndexError, TypeError):
        return None
    return None


def _ssh_dh_namer(m: "re.Match") -> str:
    grp = m.group(1)
    if not grp:
        return "Diffie-Hellman group exchange (SSH; server-chosen group)"
    return f"Diffie-Hellman group{grp} ({_SSH_DH_BITS.get(grp, '?')}-bit MODP, SSH)"


def _severity_for(rule_id: str, role: str, quantum_status: str, bits: Optional[int], external: bool,
                  long_lived_signer: bool) -> str:
    if quantum_status == "SAFE":
        return _SEV_INFO
    if rule_id in ("sslv2", "sslv3", "rc4", "des", "tls-null", "tls-export", "tls-anon"):
        return "CRITICAL"
    if bits and bits < 2048:
        return "CRITICAL"
    if rule_id == "md5":
        return {"sig": "CRITICAL", "password": "MEDIUM", "hash": "MEDIUM"}.get(role, "LOW")
    if rule_id == "sha1":
        return {"sig": "HIGH", "password": "MEDIUM", "hash": "MEDIUM"}.get(role, "LOW")
    if rule_id == "no-tls":
        return "CRITICAL" if external else "HIGH"
    if rule_id in ("3des", "block64"):
        return "HIGH"
    if rule_id in ("tls10", "tls11", "gnutls-tls10", "winreg-schannel-tls10", "ssh-rsa"):
        return "MEDIUM"
    if rule_id in ("cbc-mode", "hmac-sha1"):
        return "LOW"
    if rule_id == "dsa":
        return "HIGH"
    if quantum_status == "WEAK":
        return "MEDIUM"
    if role == "fallback":
        return "LOW"
    if role == "sig":
        return "HIGH" if long_lived_signer else "MEDIUM"
    return "HIGH" if external else "MEDIUM"          # kex, pk, static RSA


# A certificate's block: from its "Certificate:" (or PEM) header to the next.
_CERT_HEADER_RE = re.compile(r'^\s*(?:Certificate:|-----BEGIN CERTIFICATE-----)', re.MULTILINE)
_CA_RE = re.compile(r'CA:\s*TRUE|\bcertificate authority\b|\broot ca\b|\bissuing ca\b|\bintermediate ca\b',
                    re.IGNORECASE)
_CODESIGN_RE = re.compile(r'code[\s_-]?sign|authenticode|jarsigner|signtool|firmware[\s_-]?sign|codesign',
                          re.IGNORECASE)


def _long_lived_signer(text: str, start: int) -> Tuple[bool, bool]:
    """(is a CA key, is a code/firmware-signing key) for a signature match."""
    heads = [h.start() for h in _CERT_HEADER_RE.finditer(text)]
    if heads:
        # A certificate dump says it outright: "CA:TRUE" (basic constraints)
        # or "Certificate Sign" (key usage). An issuer named "... Issuing CA"
        # is the certificate's signer, not this key.
        s = max([h for h in heads if h <= start] or [0])
        nxt = [h for h in heads if h > start]
        block = text[s:nxt[0] if nxt else len(text)]
        is_ca = bool(re.search(r'CA:\s*TRUE|Certificate Sign', block, re.IGNORECASE))
    else:
        block = _context(text, start, 4)
        is_ca = bool(_CA_RE.search(block))
    return is_ca, bool(_CODESIGN_RE.search(block) or _CODESIGN_RE.search(text[:2000]))


# ── TLS versions an asset enables ─────────────────────────────────────────────
_TLS_SETTING_RE = re.compile(
    r'^[ \t]*(?:ip[ \t]+http[ \t]+|set[ \t]+(?:[^\n]*?\bprotocol-settings[ \t]+)?)?'
    r'(?P<key>admin-https-ssl-versions|ssl-(?:min|max)-proto-ver|ssl_protocols|SSLProtocol|tls_version|tls-version|server\.ssl\.enabled-protocols|'
    r'ssl\.enabled\.protocols|-?D?https?\.protocols|ssl-protocols|ssl-max-ver|ssl-min-ver|'
    r'ssl_max_protocol_version|ssl_min_protocol_version|MaxProtocol|MinProtocol|TLS_VERSION|tls_versions?|'
    r'min[_-]?(?:tls[_-]?)?version|max[_-]?(?:tls[_-]?)?version|ssl-default-bind-options|bind)\b'
    r'["\']?\s*[:=]?\s*(?P<val>.*)$', re.IGNORECASE | re.MULTILINE)
_VERSION_TOKEN_RE = re.compile(r'([+\-!]?)\b(?:TLS\s?v?|VERS-TLS)(1[-_][0-3](?!\d)|1(?:\.[0-3])?)(?![\d.])|'
                               r'([+\-!]?)\ball\b', re.IGNORECASE)


def _norm_version(v: str) -> str:
    v = v.replace("_", ".").replace("-", ".")
    return {"1": "TLSv1.0", "1.0": "TLSv1.0", "1.1": "TLSv1.1", "1.2": "TLSv1.2", "1.3": "TLSv1.3"}.get(v, "")


def _tls_state(text: str) -> Tuple[Optional[bool], List[str]]:
    """(TLS 1.3 enabled?, the versions enabled). True when a setting enables
    TLS 1.3; False when versions are set and none is 1.3 (a list without it,
    or a maximum below it); None when nothing says (a minimum alone does not
    rule 1.3 out)."""
    states, enabled = [], []
    for m in _TLS_SETTING_RE.finditer(text or ""):
        key, val = m.group("key").lower(), _code_part(m.group("val") or "")
        if _is_comment_line(m.group(0)):
            continue
        if key in ("bind", "ssl-default-bind-options"):
            mx = re.search(r'ssl-max-ver\s+TLSv?(1\.[0-3])', val, re.IGNORECASE)
            if mx:
                states.append(mx.group(1) == "1.3")
            continue
        if re.search(r'(?<!ad)min', key):                   # a minimum; FortiGate's "admin-https-..." is a list
            continue
        toks = [(t.group(1) or t.group(3) or "", t.group(2) or "all") for t in _VERSION_TOKEN_RE.finditer(val)]
        if not toks:
            continue
        if "max" in key:
            states.append(any(_norm_version(v) == "TLSv1.3" for _p, v in toks if v != "all"))
            continue
        on = set()
        for prefix, v in toks:
            name = "all" if v == "all" else _norm_version(v)
            if prefix in ("-", "!"):
                if name == "all":
                    on.clear()
                else:
                    on.discard(name)
            elif name == "all":
                on.update({"TLSv1.2", "TLSv1.3"})
            elif name:
                on.add(name)
        if on:
            enabled.extend(v for v in sorted(on) if v not in enabled)
            states.append("TLSv1.3" in on)
    if not states and re.search(r'^(?![ \t]*[#!;]).*\bno-tlsv?1\.?3\b', text or "", re.IGNORECASE | re.MULTILINE):
        states.append(False)                                # F5 "options { no-tlsv1.3 }", HAProxy "no-tlsv13"
    if any(states):
        return True, enabled
    if states:
        return False, enabled
    return None, enabled


# ── Ports ─────────────────────────────────────────────────────────────────────
_PORT_DIRECTIVE_RE = re.compile(
    r'^\s*(?:listen\s+(?:[\w.\-]*:|\[[0-9a-f:]+\]:)?(\d{2,5})\b|Port\s+(\d{2,5})\b|port\s*[:=]\s*(\d{2,5})\b|'
    r'server\.port\s*[:=]\s*(\d{2,5})\b|bind\s+[^\n]*?:(\d{2,5})\b|<VirtualHost\s+[^>]*:(\d{2,5})>)',
    re.IGNORECASE | re.MULTILINE)


def _asset_port(text: str) -> str:
    m = _PORT_DIRECTIVE_RE.search(text or "")
    if not m:
        return ""
    p = next((g for g in m.groups() if g), "")
    return p if p and 0 < int(p) < 65536 else ""


# ── Descriptions ──────────────────────────────────────────────────────────────
_MARKER = "The applicable post-quantum replacement standard is"


def _describe(rule_id: str, role: str, qs: str, algo: str, category: str, filename: str, bits: Optional[int],
              fips: str, long_lived: Tuple[bool, bool], extra: str = "", suite: bool = False) -> str:
    where = f"Evidence in '{filename}' shows {algo}"
    if category == "Asymmetric Encryption (RSA)":
        category = "RSA public-key algorithm"
    if qs == "SAFE":
        return (f"{where} ({category}). This algorithm is considered quantum-resistant against currently known "
                f"quantum attacks (Grover's algorithm only gives a quadratic speed-up against symmetric and hash "
                f"primitives of this size, and NIST-selected post-quantum algorithms are designed to resist "
                f"Shor's algorithm).")
    if qs == "WEAK":
        why = {
            "sslv2": "SSL 2.0 is broken (DROWN) and must not be enabled.",
            "sslv3": "SSL 3.0 is broken (POODLE) and must not be enabled.",
            "tls10": "TLS 1.0 is deprecated (RFC 8996).", "tls11": "TLS 1.1 is deprecated (RFC 8996).",
            "gnutls-tls10": "TLS 1.0 is deprecated (RFC 8996).",
            "winreg-schannel-tls10": "TLS 1.0 is deprecated (RFC 8996).",
            "rc4": "RC4 is a broken stream cipher.", "des": "Single DES (56-bit) is broken by brute force.",
            "3des": "3DES is a 64-bit block cipher open to the SWEET32 birthday attack; NIST disallows it for "
                    "encryption after 2023.",
            "hmac-sha1": "HMAC-SHA1 is not broken (SHA-1 collisions do not affect HMAC) but is deprecated; "
                         "HMAC-SHA2 is the current choice.",
            "ssh-rsa": "The ssh-rsa algorithm signs with SHA-1; OpenSSH turned it off by default in 8.8.",
            "no-tls": "Whoever can see this traffic reads it today, without any quantum computer.",
            "ikev1": "IKEv1 is deprecated (RFC 9395) and cannot carry ML-KEM: only IKEv2 has the post-quantum key exchange.",
            "tls-null": "These suites authenticate the traffic but send it unencrypted.",
            "tls-export": "These suites were limited to 40 or 56-bit keys in the 1990s and are broken by brute force.",
            "tls-anon": "The server proves no identity, so anyone on the path can stand in for it and read the traffic.",
            "block64": "A cipher with 64-bit blocks leaks plaintext over long sessions (the SWEET32 birthday attack), "
                       "and NIST never approved this one.",
            "ecb-mode": "ECB encrypts equal blocks of data to equal blocks of ciphertext, so patterns in the data show.",
        }.get(rule_id, "")
        if rule_id == "cbc-mode":
            why = ("SSH's CBC ciphers allow plaintext recovery; OpenSSH no longer enables them "
                   "by default." if extra == "ssh" else
                   "CBC-mode suites (not AEAD) have a history of padding-oracle and timing attacks (Lucky "
                   "Thirteen); TLS 1.3 removed them."
                   + (" These suites also authenticate records with HMAC-SHA1." if extra == "tls-sha" else ""))
        if rule_id in ("md5", "sha1"):
            h = "MD5" if rule_id == "md5" else "SHA-1"
            why = {"sig": f"{h} signatures can be forged with collision attacks.",
                   "password": f"{h} is a fast hash, unsuited to storing or exchanging passwords.",
                   "mac": f"HMAC-{h.replace('-', '')} is not broken by collisions but is deprecated.",
                   }.get(role, f"{h} is deprecated: collision attacks against it are practical.")
        return (f"{where} ({category}). This is classically weak or deprecated, not a quantum-computing concern: "
                f"{why} It should be retired regardless of the PQC migration timeline.")
    # quantum-vulnerable
    short = (f" At {bits} bits it is also breakable today, before any quantum computer (below 112 bits of "
             f"security; NIST SP 800-131A Rev. 2 disallows it)." if bits and bits < 2048 else "")
    if role == "fallback":
        where = where.replace(" (classical fallback)", "")      # the title's tag; the sentence says it
        return (f"{where} ({category}) offered as a classical fallback after a hybrid post-quantum group on the "
                f"same line, for clients that cannot negotiate the hybrid yet. Sessions with up-to-date clients "
                f"use the hybrid group; sessions that fall back are exposed to 'harvest now, decrypt later'. "
                f"{_MARKER} FIPS 203 (ML-KEM).")
    if rule_id == "rsa-kx":
        return (f"{where} in the enabled cipher suites ({category}): the client encrypts the session key to the "
                f"server's RSA key, so there is no forward secrecy. Whoever obtains that one private key -- or a "
                f"quantum computer that recovers it -- can decrypt every recorded session: the worst case of "
                f"'harvest now, decrypt later'. {_MARKER} {fips}.")
    if role == "kex":
        return (f"{where} used for key exchange ({category}). Key exchange is what a 'harvest now, decrypt later' "
                f"attacker targets: traffic recorded today can be decrypted once a large enough quantum computer "
                f"runs Shor's algorithm.{short} {_MARKER} {fips}.")
    if role == "sig":
        ca, codesign = long_lived
        if suite and not (ca or codesign):
            # Named only by the cipher suites ("ECDHE-RSA-..."): what the server accepts, not a certificate
            # anyone has seen (the owner's Mozilla config, 2026-11-06: "/path/to/signed_cert_plus_intermediates").
            base = re.sub(r"\s*\((?:key size not shown|unspecified key size)\)", "", algo).strip()
            return (f"{where} in the enabled cipher suites ({category}): the server accepts {base} certificates to "
                    f"authenticate itself, and which certificate is installed is not in this evidence. A large "
                    f"enough quantum computer running Shor's algorithm could forge these signatures and impersonate "
                    f"the server; traffic recorded today is not exposed by this (that depends on the key exchange)."
                    f"{short} {_MARKER} {fips}.")
        lead = ("A CA key signs for years, so its replacement has to start early. " if ca else
                "Code and firmware signatures must stay valid for years, so this key's replacement has to start "
                "early. " if codesign else "")
        return (f"{where} used for signatures or authentication ({category}). A large enough quantum computer "
                f"running Shor's algorithm could forge these signatures and impersonate the signer; traffic "
                f"recorded today is not exposed by this (that depends on the key exchange).{short} {lead}"
                f"{_MARKER} {fips}.")
    if extra == "wrap":
        return (f"{where} protecting stored keys in the database ({category}). Anyone holding a copy of the database "
                f"or a backup could use a large enough quantum computer running Shor's algorithm to recover the keys "
                f"it protects, so what is stored today is exposed later.{short} {_MARKER} {fips}.")
    return (f"{where} ({category}). The evidence does not show whether this key establishes session keys or "
            f"signs. Either way it is quantum-vulnerable: a large enough quantum computer running Shor's "
            f"algorithm can break it, and if it establishes keys, traffic recorded today can be decrypted then "
            f"('harvest now, decrypt later').{short} {_MARKER} {fips}.")


def _fips_for(rule_id: str, role: str, crypto_category: str) -> str:
    if role in ("kex", "fallback") or rule_id == "rsa-kx":
        return "FIPS 203 (ML-KEM)"
    if role == "sig":
        return "FIPS 204 (ML-DSA), with FIPS 205 (SLH-DSA) as the hash-based alternative"
    return _fips_impacted(rule_id, crypto_category) or (
        "FIPS 203 (ML-KEM) where it establishes keys, and FIPS 204 (ML-DSA) where it signs")


def _nist_80053_role(crypto_category: str, role: str) -> str:
    if role in ("kex", "fallback") and crypto_category in (
            "Asymmetric Encryption (RSA)", "Elliptic Curve Cryptography (ECC)", "Key Exchange (Elliptic Curve)",
            "Key Exchange (Diffie-Hellman)", "Key Exchange (RSA key transport)"):
        return "SC-12, SC-13"
    if role == "sig" and crypto_category in ("Asymmetric Encryption (RSA)", "Elliptic Curve Cryptography (ECC)"):
        return "SC-13, SC-17"
    if crypto_category == "Key Exchange (RSA key transport)":
        return "SC-12, SC-13"
    if crypto_category in ("Message Authentication (MAC)", "Digital Signature (RSA with SHA-1)"):
        return "SC-13"
    return _nist_80053_for(crypto_category)


def _classify_environment_text(text: str) -> str:
    """PROD / NON_PROD for a whole asset, "" when it says neither or both."""
    has_prod, has_non = bool(_PROD_RE.search(text or "")), bool(_NON_PROD_RE.search(text or ""))
    if has_prod and not has_non:
        return "PROD"
    if has_non and not has_prod:
        return "NON_PROD"
    return ""


_LINE_PORT_RES = (
    re.compile(r'\bport\s*[:=]?\s*(\d{2,5})\b', re.IGNORECASE),
    re.compile(r'\blisten\s+(?:[\w.\-]*:|\[[0-9a-fA-F:]+\]:)?(\d{2,5})\b', re.IGNORECASE),
    re.compile(r'(?<![\w:.])(?:\*|(?:\d{1,3}\.){3}\d{1,3}|[A-Za-z][\w.-]*\.[A-Za-z]{2,}|localhost|'
               r'\[[0-9a-fA-F:]+\]):(\d{2,5})\b(?!:)'),
)


def _find_port_strict(content: str, start: int, end: int) -> str:
    """A port on the match's own line ("Port 22", "listen 443", "host:8443") --
    never a time of day or a stray ':NN'."""
    line = _line_containing(content, start, end)
    for rx in _LINE_PORT_RES:
        m = rx.search(line)
        if m and 0 < int(m.group(1)) < 65536:
            return m.group(1)
    return ""


def _set_layers(finding: Finding, role: str, name: str, category: str, info: dict, meta: Optional[dict] = None):
    """CA / key / protocol columns by what the algorithm does: a signature
    algorithm is the CA (signature) algorithm, a key exchange the key
    algorithm, a key whose use the evidence does not show both."""
    if meta and (meta.get("kex") or meta.get("auth")):
        kex, auth = meta.get("kex", ""), meta.get("auth", "")
        if kex and kex not in ("N/A", "UNKNOWN"):
            finding.key_algorithm = kex
        if auth and auth not in ("N/A", "UNKNOWN"):
            finding.ca_algorithm = auth
        if meta.get("tls_version") and meta["tls_version"] not in ("N/A", "UNKNOWN", "EXPORT"):
            finding.protocol_version = meta["tls_version"]
    elif role in ("kex", "fallback"):
        finding.key_algorithm = name
    elif role == "sig":
        finding.ca_algorithm = name
    elif role == "pk":
        finding.ca_algorithm = finding.key_algorithm = name
    elif role == "protocol":
        finding.protocol_version = name
    if not finding.protocol_version and info.get("versions"):
        finding.protocol_version = " / ".join(sorted(info["versions"], reverse=True))


# ══════════════════════════════════════════════════════════════════════════════
# PARSER
# ══════════════════════════════════════════════════════════════════════════════

class PQCParser(BaseParser):
    """Deterministic Post-Quantum Cryptography readiness scanner. Parses plain
    text / HTML / XML / PDF-extracted evidence (TLS, SSH, IPSec, PKI, DB
    encryption, HSM/KMS, code-signing config exports) and flags cryptographic
    algorithms as Quantum-Vulnerable, Classically-Weak, or Quantum-Safe.
    """

    def can_parse(self, filename: str, content: str) -> bool:
        # ── Binary document formats (PDF, DOCX, images) ─────────────────────
        # These require text extraction before keyword matching. We accept them
        # by extension alone -- text will be extracted inside parse().
        ext_lower = os.path.splitext(filename.lower())[1]
        if ext_lower in _PQC_BINARY_EXTENSIONS:
            # Binary formats need text extraction before keywords can be checked,
            # so an unextracted binary is accepted for parse() to OCR/extract.
            # But claiming EVERY pdf/docx/image on extension alone contradicts the
            # rule every other parser follows -- dispatch is by content signature,
            # never by filename -- and would let any ISO policy PDF be answered by
            # the PQC parser. When the caller has already extracted text, gate on
            # it exactly as the plain-text path below does.
            if content and content.strip():
                return _count_pqc_signals(content.lower()) >= 2
            return True

        # ── Plain-text / config formats ──────────────────────────────────────
        if not content:
            return False
        # Guard: reject image files that somehow slipped through (content garbage)
        if is_image_file(filename):
            return False

        sample = content.lower()
        weak_signal_count = _count_pqc_signals(sample)
        if weak_signal_count >= 2:
            return True

        # Recognizable config-export extension -- still content-gated (a lower
        # bar of 1 keyword hit, not filename-only), since the extension alone
        # is already meaningful signal for this file type.
        if filename.lower().endswith(_PQC_CONFIG_EXTENSIONS) and weak_signal_count >= 1:
            return True

        return False

    def parse(self, filename: str, content: str) -> Tuple[List[Finding], List[Finding]]:
        # ── Binary document: extract text first ──────────────────────────────
        ext_lower = os.path.splitext(filename.lower())[1]
        if ext_lower in _PQC_BINARY_EXTENSIONS:
            raw_bytes: Optional[bytes] = None
            if isinstance(content, (bytes, bytearray)):
                raw_bytes = bytes(content)
            elif not content or len(content.strip()) < 20:
                print(
                    f"[PQC PARSER] '{filename}' is a binary document but no usable "
                    f"text was supplied. Call pqc_extract_text(filename, raw_bytes) "
                    f"before passing to parse().",
                    flush=True,
                )
                return [], []
            elif content and content.strip().startswith("-----BEGIN"):
                raw_bytes = content.encode("utf-8", errors="ignore")
            if raw_bytes is not None:
                content = pqc_extract_text(filename, raw_bytes)
            if not content or not content.strip():
                print(f"[PQC PARSER] Could not extract text from '{filename}' (empty after extraction). "
                      f"No PQC findings generated.", flush=True)
                return [], []
            print(f"[BINARY TEXT EXTRACTOR] Extracted {len(content)} chars from binary '{filename}' "
                  f"(ext: {ext_lower}).", flush=True)

        if not content:
            return [], []

        # A file that declares several assets (a scanner report of many hosts, made into
        # evidence by vapt/pqc_evidence.py) is read one asset at a time: only the first
        # "# @asset" line is read below, so every host became the first. Sections that
        # declare the same asset are read together (one finding per algorithm per asset).
        groups = _asset_sections(content)
        if len(groups) > 1:
            found, info = [], []
            for section in groups:
                f, i = self.parse(filename, section)
                found += f
                info += i
            return found, info

        from src.backend.vapt import pqc_fixes

        findings: List[Finding] = []
        accepted_spans: List[Tuple[int, int]] = []
        rsa_kx_spans: List[Tuple[int, int]] = []
        # One finding per algorithm per asset, in the role it plays: a cipher
        # list names the same primitive many times, and an asset's directives
        # repeat it (a certificate's RSA key is again the "RSA" in ECDHE-RSA-*).
        by_key: Dict[Tuple[str, str, str], Finding] = {}
        tls_signals: Dict[str, List[Tuple[str, str]]] = {}
        assets: Dict[str, dict] = {}

        declared = _declared_asset(content)

        def _overlaps(start: int, end: int) -> bool:
            return any(start < e and end > s for s, e in accepted_spans)

        # IANA cipher-suite names ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA") are read
        # with "-" for "_" ("_" is a word character, so "\bRSA\b" found nothing in
        # them). Same length: every position and quoted line is the original's.
        _scan = re.sub(r'\b(?:TLS|SSL)_(?:[A-Z0-9_]|anon)*?_WITH_[A-Z0-9_]+|\bTLS_(?:AES|CHACHA20|SM4)_[A-Z0-9_]+',
                       lambda mm: mm.group(0).replace("_", "-"), content)

        def _asset(asset_ctx: str, start: int) -> dict:
            """What is true of the whole asset (file, or a 'Host:' block)."""
            if asset_ctx in assets:
                return assets[asset_ctx]
            if asset_ctx == filename:
                text = content
            else:
                hs = content.rfind(asset_ctx, 0, start + 1)
                nxt = _ASSET_HEADING_RE.search(content, (hs if hs != -1 else start) + len(asset_ctx))
                text = content[max(hs, 0): nxt.start() if nxt else len(content)]
            category = _classify_asset_category(asset_ctx, filename, "")
            if category == "Unknown":
                category = _classify_asset_category("", "", text)
            category = declared.get("category") or category
            exposure = _classify_exposure(text, 0, asset_ctx, filename) if len(text) <= 600 else ""
            if not exposure:
                ext_hit = _EXTERNAL_SIGNAL_RE.search(f"{asset_ctx} {filename} {text}")
                int_hit = _INTERNAL_SIGNAL_RE.search(f"{asset_ctx} {filename} {text}")
                exposure = "EXTERNAL" if ext_hit and not int_hit else ("INTERNAL" if int_hit and not ext_hit else "")
            exposure_basis = "stated"
            if not exposure:
                low = text.lower()
                if category in ("Load Balancer", "Firewall", "VPN", "Web / App", "Cloud", "PKI / HSM") or \
                        "listen 443" in low or "ssl_certificate" in low or "server_name" in low:
                    exposure, exposure_basis = "EXTERNAL", "inferred"
                elif category in ("Database", "Server", "SSH / Remote Access"):
                    exposure, exposure_basis = "INTERNAL", "inferred"
            if declared.get("exposure") in ("external", "internal"):
                exposure, exposure_basis = declared["exposure"].upper(), "stated"      # said in the inventory
            elif declared.get("exposure") == "unknown":
                exposure, exposure_basis = "", "stated"     # source code: where it runs is not in the evidence
            tls13, versions = _tls_state(text)
            info = {
                "text": text, "category": category, "exposure": exposure, "exposure_basis": exposure_basis,
                "environment": _classify_environment(text, 0, asset_ctx, filename) if len(text) <= 600 else
                _classify_environment_text(f"{asset_ctx} {filename} {text}"),
                "tls13": tls13, "versions": versions, "port": declared.get("port") or _asset_port(text),
                "platform": declared.get("platform") or pqc_fixes.platform_of(text, filename),
                "oem": _match_oem_readiness(text, filename),
            }
            assets[asset_ctx] = info
            return info

        _rsa_kx = next(r[1] for r in ALGORITHM_RULES if r[0] == "rsa-kx")
        rsa_kx_spans = [(mm.start(), mm.end()) for mm in _rsa_kx.finditer(_scan)]
        for rule_id, pattern, namer, quantum_status, crypto_category, _sev_rule in ALGORITHM_RULES:
            for m in pattern.finditer(_scan):
                start, end = m.start(), m.end()
                # Signal rules (TLS is configured) and the two that only add a fact
                # about a suite or host key neither claim nor yield text.
                free = rule_id in _NON_CLAIMING_RULES or rule_id in _TLS_SIGNAL_RULES
                if not free and _overlaps(start, end):
                    continue
                if rule_id == "rsa-generic" and any(s <= start < e for s, e in rsa_kx_spans):
                    continue        # the RSA of a TLS_RSA_WITH_* suite: the static-RSA finding says it
                line = _line_containing(content, start, end)
                # A commented-out directive is not deployed. Only a line that
                # BEGINS with a comment marker is skipped: "ssl_ciphers ...;  #
                # legacy" is still in force.
                if _is_comment_line(line):
                    continue
                if _is_negated(rule_id, _scan, start, line):
                    if not free:
                        accepted_spans.append((start, end))
                    continue
                if not free:
                    accepted_spans.append((start, end))
                if rule_id in _SIGNAL_ONLY_RULES:
                    continue

                asset_ctx = _find_asset_context(content, start, filename)
                info = _asset(asset_ctx, start)

                if rule_id in _TLS_SIGNAL_RULES:
                    tls_signals.setdefault(asset_ctx, []).append((_TLS_SIGNAL_RULES[rule_id], line))
                    continue

                role = _role_of(rule_id, _scan, start, end, line)
                if role in ("suite-mac", "hybrid-half"):
                    continue
                algo_name = _resolve(namer, m)
                bits = _bits_of(rule_id, m, line)
                if rule_id == "rsa-generic" and bits:
                    algo_name = f"RSA{bits}"
                if rule_id in ("md5", "sha1") and role == "mac":
                    algo_name = "HMAC-MD5" if rule_id == "md5" else "HMAC-SHA1"
                if rule_id == "dh-group" and bits:
                    algo_name = f"{algo_name} ({bits}-bit)"
                if role == "fallback":
                    algo_name = f"{algo_name} (classical fallback)"

                key = (asset_ctx, algo_name, role)
                where = _provenance(content, start) if declared else ""
                if key in by_key:
                    f0 = by_key[key]
                    f0._pqc_count += 1
                    if f0._pqc_suite and not _is_tls_suite(_token_at(_scan, start, end)):
                        f0._pqc_suite = False       # a certificate or key names it too: its wording, below
                    if where:
                        if where != f0._pqc_where and where not in f0._pqc_more and len(f0._pqc_more) < 8:
                            f0._pqc_more.append(where)
                    elif line != f0.evidence and line not in f0._pqc_more and len(f0._pqc_more) < 3:
                        f0._pqc_more.append(line)
                    continue

                external = info["exposure"] == "EXTERNAL"
                ca, codesign = _long_lived_signer(content, start) if role == "sig" else (False, False)
                if role == "sig" and info["platform"] == "codesign":
                    codesign = True
                severity = _severity_for(rule_id, role, quantum_status, bits, external, ca or codesign)
                fips = _fips_for(rule_id, role, crypto_category) if quantum_status == "VULNERABLE" else ""
                extra = ""
                if rule_id == "cbc-mode":
                    tok = _token_at(_scan, start, end)
                    extra = "ssh" if info["platform"] == "openssh" or re.search(r'-cbc\b', line, re.I) else (
                        "tls-sha" if re.search(r'-SHA\b', line) else "tls")
                elif info["platform"] == "mssql" and role == "pk":
                    extra = "wrap"
                # A signature named only by a cipher suite is what the server accepts, not a certificate seen.
                suite = role == "sig" and not (ca or codesign) and _is_tls_suite(_token_at(_scan, start, end))
                description = _describe(rule_id, role, quantum_status, algo_name, crypto_category, filename, bits,
                                        fips, (ca, codesign), extra, suite=suite)
                if quantum_status == "SAFE":
                    title = f"Quantum-Safe Algorithm Confirmed: {algo_name}"
                elif quantum_status == "WEAK":
                    title = f"Classically Weak / Deprecated Algorithm Detected: {algo_name}"
                else:
                    title = f"Quantum-Vulnerable Algorithm Detected: {algo_name}"
                facts = {"bits": bits, "tls13": info["tls13"], "ca": ca, "codesign": codesign, "line": line}
                rec, steps = pqc_fixes.advise(rule_id, role, quantum_status, algo_name, info["platform"],
                                              dict(facts, suite=suite))
                finding = Finding(
                    title=title, severity=severity, target=asset_ctx, description=description,
                    remediation=rec, evidence=f"Found at: {where}\n{line}" if where else line,
                    plugin_id=f"PQC-{rule_id}", source_tool="PQC-Scan",
                )
                finding._pqc_where = where
                finding._pqc_declared_asset = bool(declared.get("category"))
                finding._pqc_service = declared.get("service") or ""
                finding.remediation_actionable = steps
                finding._pqc_suite = suite
                if suite:
                    # Should a certificate or key name it later in the file, its own wording replaces this.
                    finding._pqc_cert_texts = (
                        _describe(rule_id, role, quantum_status, algo_name, crypto_category, filename, bits,
                                  fips, (ca, codesign), extra),
                    ) + tuple(pqc_fixes.advise(rule_id, role, quantum_status, algo_name, info["platform"], facts))
                finding.pqc_role = role
                finding.nist_80053_controls = _nist_80053_role(crypto_category, role)
                finding.asset_name = asset_ctx
                finding.asset_category = info["category"]
                finding.quantum_status = quantum_status
                finding.exposure_context = info["exposure"]
                finding.environment = info["environment"]
                finding.port = _find_port_strict(content, start, end) or info["port"]
                finding.oem_product, finding.oem_readiness_status = info["oem"][0], info["oem"][2]
                _set_layers(finding, role, algo_name, crypto_category, info)
                finding._pqc_rule_id = rule_id
                finding._pqc_line = line
                finding._pqc_count = 1
                finding._pqc_more = []
                finding._pqc_bits = bits
                finding._pqc_exposure_basis = info["exposure_basis"]
                if asset_ctx == filename:
                    # A narrative's heading ("Internet Banking App - External
                    # Production System") names the asset; a config's section
                    # keyword ("global", "conn branch" ...) does not.
                    heading = _find_block_heading_context(content, start)
                    if heading and len(heading.split()) >= 3 and not info["platform"]:
                        finding.asset_name = heading
                by_key[key] = finding
                findings.append(finding)

        # A signature first met in a cipher suite, then on a certificate or key: the certificate's wording.
        for f in findings:
            if getattr(f, "_pqc_cert_texts", None) and not f._pqc_suite:
                f.description, f.remediation, f.remediation_actionable = f._pqc_cert_texts

        # ── Same fact, one finding ────────────────────────────────────────────
        def _rules_in(asset, rules, roles=None):
            return [f for f in findings if f.target == asset and f._pqc_rule_id in rules
                    and (roles is None or f.pqc_role in roles)]

        drop = set()
        for asset in {f.target for f in findings}:
            # A key whose size is shown makes the unsized mention of it redundant
            # (the certificate's RSA-2048 is the "RSA" of ECDHE-RSA-*).
            if _rules_in(asset, {"rsa-sized"}) or any(f.title.endswith(tuple(f"RSA{b}" for b in (512, 1024, 2048, 3072, 4096, 8192)))
                                                       for f in _rules_in(asset, {"rsa-generic"})):
                for f in _rules_in(asset, {"rsa-generic"}):
                    if not re.search(r'RSA\d{3,4}$', f.title):
                        drop.add(id(f))
            # A handshake showed the certificate itself: the ECDSA its cipher suites name is that certificate's key.
            if declared.get("service") == "tls":
                shown = [f for f in _rules_in(asset, _CURVE_RULES, {"sig"}) if "ECDSA" in f._pqc_line]
                for f in _rules_in(asset, {"ecdsa"}) if shown else ():
                    drop.add(id(f))
                for f in shown:
                    name = f"ECDSA {f.title.split(': ', 1)[1].split(' / ')[0].replace('ECC ', '')}"
                    f.title = f"{f.title.split(': ', 1)[0]}: {name}"
                    f.ca_algorithm = name
            if _rules_in(asset, _CURVE_RULES | {"ecdsa", "ecdh", "ecdhe", "ecc-ed25519"}):
                for f in _rules_in(asset, {"ecc-generic"}):
                    drop.add(id(f))
            if _rules_in(asset, {"dh-group", "ssh-dh", "ipsec-modp", "haproxy-dh-param", "ffdhe", "dh-sized"}):
                for f in _rules_in(asset, {"dh-generic"}):
                    drop.add(id(f))
            if _rules_in(asset, {"haproxy-dh-param", "dh-sized"}):
                for f in _rules_in(asset, {"dhe"}):
                    drop.add(id(f))
            # ECDHE / ECDH are the mechanism; the named curves are the groups it
            # uses. When the groups are listed, they are the findings.
            if _rules_in(asset, _CURVE_RULES, {"kex", "fallback"}):
                for f in _rules_in(asset, {"ecdhe", "ecdh"}):
                    drop.add(id(f))
            # "ECDSA P-256" on one line is one signature algorithm, not two.
            for sig in _rules_in(asset, {"ecdsa"}):
                for curve in _rules_in(asset, _CURVE_RULES, {"sig", "pk"}):
                    if curve._pqc_line == sig._pqc_line and id(curve) not in drop:
                        drop.add(id(curve))
                        _curve = curve.title.split(": ", 1)[1].split(" / ")[0].replace("ECC ", "")
                        sig.title = f"{sig.title} {_curve}"
                        sig.ca_algorithm = f"{sig.ca_algorithm} {_curve}".strip()
        findings = [f for f in findings if id(f) not in drop]

        # Repeats and further lines, stated on the finding they belong to.
        for f in findings:
            if f._pqc_more and f._pqc_where:
                rest = f._pqc_count - 1 - len(f._pqc_more)
                f.description += (" Also found at: " + "; ".join(l[:120] for l in f._pqc_more)
                                  + (f"; and {rest} more." if rest > 0 else "."))
            elif f._pqc_more:
                f.description += (f" Also configured on: " + "; ".join(f"'{l[:120]}'" for l in f._pqc_more) + ".")
            if f._pqc_rule_id == "cbc-mode":
                pass

        # ── EXTENDED SCAN: OID / IANA cipher-suite code / liboqs name ────────
        def _make_db_finding(name: str, meta: dict, evidence_hint: str, source_tag: str, at: int) -> Finding:
            qs = meta.get("quantum_status", "VULNERABLE")
            category = meta.get("category", "Cryptographic Algorithm")
            role = meta.get("role") or ("kex" if source_tag in ("iana", "oqs") and "KEM" in str(meta.get("type", "KEM"))
                                        else "pk")
            if source_tag == "oqs":
                role = "kex" if str(meta.get("type", "")).upper() == "KEM" else "sig"
            asset_ctx = _find_asset_context(content, at, filename)
            info = _asset(asset_ctx, at)
            ext = info["exposure"] == "EXTERNAL"
            if qs == "WEAK":
                sev = meta.get("severity") or "MEDIUM"
            else:
                sev = _severity_for("", role, qs, None, ext, False)
            nist_ref, cwe, kex = meta.get("nist_ref", ""), meta.get("cwe", ""), meta.get("kex", "")
            fips = _fips_for("", role, category) if qs == "VULNERABLE" else ""
            desc = _describe("", role if qs == "VULNERABLE" else "", qs, name, category, filename, None, fips,
                             (False, False))
            if qs == "WEAK":
                desc = (f"Evidence in '{filename}' shows {name} ({category}). This is classically weak or "
                        f"deprecated and should be retired regardless of the PQC migration timeline.")
            desc += (f" Key exchange: {kex}." if kex and kex not in ("N/A", "", "UNKNOWN") else "")
            desc += (f" NIST reference: {nist_ref}." if nist_ref else "") + (f" CWE: {cwe}." if cwe else "")
            if qs == "SAFE":
                title = f"Quantum-Safe Algorithm Confirmed: {name}"
            elif qs == "WEAK":
                title = f"Classically Weak / Deprecated Algorithm Detected: {name}"
            else:
                title = f"Quantum-Vulnerable Algorithm Detected: {name}"
            rec, steps = pqc_fixes.advise(source_tag, role, qs, name, info["platform"], {"tls13": info["tls13"]})
            f = Finding(title=title, severity=sev, target=asset_ctx, description=desc, remediation=rec,
                        evidence=evidence_hint, plugin_id=f"PQC-db-{source_tag}-{name[:20].replace(' ', '_')}",
                        source_tool="PQC-Scan")
            f.remediation_actionable = steps
            f.pqc_role = role
            f.quantum_status = qs
            # A post-quantum algorithm named only by OID, suite code or liboqs
            # name still proves PQC is present (readiness-gap post-pass below).
            f._pqc_rule_id = ("pqc-extended-scan" if qs == "SAFE" and (source_tag == "oqs" or "PQC" in category.upper())
                              else "")
            f._pqc_line = evidence_hint
            f._pqc_service = declared.get("service") or ""
            f.asset_name = asset_ctx
            f.asset_category = info["category"]
            f.exposure_context = info["exposure"]
            f.environment = info["environment"]
            f.port = info["port"]
            f.nist_80053_controls = _nist_80053_role(category, role)
            _set_layers(f, role, name, category, info, meta)
            f.oem_product, f.oem_readiness_status = info["oem"][0], info["oem"][2]
            return f

        def _covered(word: str) -> bool:
            w = (word or "").upper()
            return bool(w) and any(w in (f.title or "").upper() for f in findings)

        for oid_str, meta in scan_oids_in_text(content):
            if _covered(meta["name"].split()[0]):
                continue
            at = content.find(oid_str)
            if _is_comment_line(_line_containing(content, at, at + len(oid_str))):
                continue
            findings.append(_make_db_finding(meta["name"], meta, f"OID detected in text: {oid_str} = {meta['name']}",
                                             "oid", at))
        for hex_code, meta in scan_iana_hex_in_text(content):
            if _covered(meta["name"]):
                continue
            hint = f"IANA cipher suite 0x{hex_code} = {meta['name']} (key exchange: {meta.get('kex', '')})"
            findings.append(_make_db_finding(meta["name"], meta, hint, "iana", 0))
        for kw, meta in scan_liboqs_in_text(content):
            if _covered(kw):
                continue
            at = content.lower().find(kw.lower())
            if at >= 0 and _is_comment_line(_line_containing(content, at, at + len(kw))):
                continue
            db_f = _make_db_finding(meta["name"], meta, f"liboqs/OQS algorithm keyword detected: {kw} = {meta['name']}",
                                    "oqs", max(at, 0))
            # The named parameter set ("ML-DSA-65 (Dilithium3)") replaces the
            # family finding the rules made of the same words.
            _family = next((fam for fam in ("ML-DSA", "ML-KEM", "SLH-DSA", "FN-DSA")
                            if fam in kw.upper().replace("_", "-")), None)
            if _family:
                findings = [f for f in findings
                            if not (f.title.endswith(f" / {_family}") and kw.lower() in (f.evidence or "").lower())]
            findings.append(db_f)

        if not findings and not tls_signals:
            return [], []

        # ── PQC readiness of each asset whose TLS has no algorithm finding ───
        # Config-presence rules (a certificate path, "ssl.enabled=true", a TLS
        # version) are not algorithms: they say TLS is configured. One finding
        # per asset says what that means for post-quantum key exchange -- none
        # when the asset shows a post-quantum algorithm (the gap is disproved)
        # or names its classical groups (those findings already say it).
        pqc_assets = {f.target for f in findings
                      if getattr(f, "_pqc_rule_id", "") in _PQC_ALGORITHM_RULES and f.pqc_role == "kex"}
        classical_kex_assets = {f.target for f in findings
                                if f.quantum_status == "VULNERABLE" and f.pqc_role in ("kex", "fallback")}
        for asset_ctx, sigs in tls_signals.items():
            if asset_ctx in pqc_assets or asset_ctx in classical_kex_assets:
                continue
            info = assets.get(asset_ctx) or _asset(asset_ctx, 0)
            service = sigs[0][0]
            if info["oem"][0] and service in ("Database TLS", "Application TLS", "Web server TLS"):
                service = f"{info['oem'][0]} TLS"
            off = info["tls13"] is False
            ext = info["exposure"] == "EXTERNAL"
            kind = "tls13-off" if off else "not-evidenced"
            if off:
                title = f"PQC Readiness Gap: {service} - TLS 1.3 not enabled"
                sev = "HIGH" if ext else "MEDIUM"
                desc = (f"Evidence in '{filename}' configures {service} with TLS versions "
                        f"{', '.join(info['versions']) or 'below 1.3'} and not TLS 1.3. Post-quantum (hybrid ML-KEM) "
                        f"key exchange exists only in TLS 1.3, so every session relies on classical key exchange "
                        f"and is exposed to 'harvest now, decrypt later'. {_MARKER} FIPS 203 (ML-KEM).")
            else:
                title = f"PQC Readiness Gap: {service} - post-quantum key exchange not evidenced"
                sev = "MEDIUM" if ext else "LOW"
                desc = (f"Evidence in '{filename}' configures {service} but names no key-exchange group, so the "
                        f"evidence does not show whether a post-quantum (hybrid ML-KEM) group is negotiated: that "
                        f"depends on the TLS library (OpenSSL 3.5 and later offer X25519MLKEM768 by default; older "
                        f"libraries do not). Until a handshake test shows it, treat this service's sessions as "
                        f"exposed to 'harvest now, decrypt later'. {_MARKER} FIPS 203 (ML-KEM).")
            lines = []
            for _svc, l in sigs:
                if l not in lines:
                    lines.append(l)
            if len(lines) > 1:
                desc += " TLS settings seen: " + "; ".join(f"'{l[:100]}'" for l in lines[:4]) + "."
            rec, steps = pqc_fixes.advise("tls-gap", "kex", "VULNERABLE", service, info["platform"],
                                          {"gap": kind, "tls13": info["tls13"]})
            f = Finding(title=title, severity=sev, target=asset_ctx, description=desc, remediation=rec,
                        evidence=lines[0], plugin_id="PQC-tls-gap", source_tool="PQC-Scan")
            f.remediation_actionable = steps
            f.pqc_role = "kex"
            f.quantum_status = "VULNERABLE"
            f.asset_name = asset_ctx
            f.asset_category = info["category"]
            f.exposure_context = info["exposure"]
            f.environment = info["environment"]
            f.port = info["port"]
            f.nist_80053_controls = "SC-8, SC-8(1), SC-12, SC-13"
            f.protocol_version = " / ".join(sorted(info["versions"], reverse=True))
            f.oem_product, f.oem_readiness_status = info["oem"][0], info["oem"][2]
            f._pqc_rule_id = "tls-gap"
            f._pqc_line = lines[0]
            f._pqc_service = declared.get("service") or ""
            findings.append(f)

        # Enhancement D: dependency-chain mapping (evidence-stated only).
        chains = _parse_dependency_chains(content)
        if chains:
            vulnerable_findings = [f for f in findings if f.quantum_status == "VULNERABLE"]
            for f in vulnerable_findings:
                asset_lower = (f.asset_name or "").lower()
                if not asset_lower:
                    continue
                matched_chain, matched_index = None, -1
                for chain in chains:
                    for idx, node in enumerate(chain):
                        node_lower = node.lower()
                        if node_lower in asset_lower or asset_lower in node_lower:
                            matched_chain, matched_index = chain, idx
                            break
                    if matched_chain:
                        break
                if matched_chain is None:
                    continue
                f.dependency_chain = " -> ".join(matched_chain)
                for other_idx, other_node in enumerate(matched_chain):
                    if other_idx == matched_index:
                        continue
                    other_node_lower = other_node.lower()
                    for other_f in vulnerable_findings:
                        if other_f is f:
                            continue
                        other_asset_lower = (other_f.asset_name or "").lower()
                        if other_asset_lower and (other_node_lower in other_asset_lower
                                                  or other_asset_lower in other_node_lower):
                            f.migration_dependency_flag = True
                            break
                    if f.migration_dependency_flag:
                        break

        # Severity basis, stated where it depends on exposure.
        for f in findings:
            if f.quantum_status == "VULNERABLE" and f.pqc_role in ("kex", "pk") and f.severity == "HIGH" \
                    and getattr(f, "_pqc_exposure_basis", "") == "inferred":
                f.description += (" Rated as internet-facing because the configuration serves TLS for a web or "
                                  "network service; confirm the exposure.")

        if declared.get("name"):
            for f in findings:
                f.asset_name = declared["name"]
                f._pqc_declared_asset = bool(declared.get("category"))
                f.pqc_platform = declared.get("platform") or ""

        actionable = [f for f in findings if f.severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW")]
        info_findings = [f for f in findings if f.severity not in ("CRITICAL", "HIGH", "MEDIUM", "LOW")]
        map_pqc_findings_list(actionable)
        map_pqc_findings_list(info_findings)
        print(f"[PQC PARSER] Extracted {len(actionable)} actionable + {len(info_findings)} informational "
              f"finding(s) from '{filename}'.", flush=True)
        return actionable, info_findings
