"""Crypto calls in source code, each stated with its algorithm's standard name.

The PQC scanner reads configuration text; code names algorithms its own way
("SHA256withRSA", "DESede", hashlib.md5, tls.VersionTLS10), and many of those
names are invisible to it. So each recognised call becomes two lines:

    # src/pay/TokenSigner.java:42  Signature.getInstance("SHA256withRSA")
    uses RSA signature with SHA-256

The comment line (skipped by the scanner) quotes the code for the auditor; the
statement line is what the scanner judges. Only calls in this module's tables
are recorded -- a line that merely mentions an algorithm in passing, a comment,
a test or vendored code is not -- because a wrong inventory line becomes a
wrong finding.
"""
import re
from typing import List, Set, Tuple

from src.backend.inventory.records import Item

CODE_EXTS = {
    ".java": "c", ".kt": "c", ".kts": "c", ".scala": "c", ".groovy": "c", ".js": "c", ".mjs": "c",
    ".cjs": "c", ".jsx": "c", ".ts": "c", ".tsx": "c", ".go": "c", ".cs": "c", ".c": "c", ".cc": "c",
    ".cpp": "c", ".cxx": "c", ".h": "c", ".hpp": "c", ".rs": "c", ".swift": "c", ".php": "php",
    ".py": "py", ".rb": "rb",
}
SKIP_DIRS = {
    ".git", "node_modules", "vendor", "third_party", "third-party", "thirdparty", "dist", "build", "target",
    "out", "bin", "obj", ".venv", "venv", "site-packages", "__pycache__", "test", "tests", "__tests__",
    "spec", "specs", "testdata", "test-data", "testing", "fixtures", "mocks", "__mocks__", "examples",
    "example", "samples", "sample", "docs", "doc", ".github", "bower_components", "pods", "generated",
    ".idea", ".vscode", "coverage",
}
_TEST_FILE = re.compile(r"(?:^test_.*\.py$|_test\.(?:py|go)$|(?:Test|Tests|IT|Spec)\.(?:java|kt|scala|groovy|cs)$|"
                        r"\.(?:test|spec)\.[jt]sx?$|\.min\.js$)", re.I)


def skipped_path(path: str) -> bool:
    parts = [p.lower() for p in path.replace("\\", "/").split("/")]
    return any(p in SKIP_DIRS for p in parts[:-1]) or bool(_TEST_FILE.search(parts[-1]))


# ── Comments ──────────────────────────────────────────────────────────────────

def _strip_trailing(line: str, marker: str) -> str:
    """The line without a trailing comment that starts outside quotes."""
    quote = None
    i = 0
    while i < len(line):
        ch = line[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in ("'", '"', "`"):
            quote = ch
        elif line.startswith(marker, i):
            return line[:i]
        i += 1
    return line


def code_lines(text: str, style: str) -> List[Tuple[int, str]]:
    """(line number, code) for every line that is code, comments removed."""
    out = []
    in_block = False
    triple = None
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw
        if style in ("c", "php"):
            if in_block:
                end = line.find("*/")
                if end == -1:
                    continue
                line = line[end + 2:]
                in_block = False
            while "/*" in line:
                start = line.find("/*")
                end = line.find("*/", start + 2)
                if end == -1:
                    line = line[:start]
                    in_block = True
                    break
                line = line[:start] + " " + line[end + 2:]
            line = _strip_trailing(line, "//")
            if style == "php":
                line = _strip_trailing(line, "#")
        elif style == "py":
            stripped = line.strip()
            if triple:
                if triple in stripped:
                    triple = None
                continue
            for q in ('"""', "'''"):
                if stripped.startswith(q) or stripped.startswith(("r" + q, "b" + q, "f" + q)):
                    if stripped.count(q) == 1:
                        triple = q
                    line = ""
                    break
            line = _strip_trailing(line, "#")
        elif style == "rb":
            stripped = line.strip()
            if stripped.startswith("=begin"):
                in_block = True
                continue
            if in_block:
                if stripped.startswith("=end"):
                    in_block = False
                continue
            line = _strip_trailing(line, "#")
        if line.strip().startswith("*"):
            continue
        if line.strip():
            out.append((no, line.rstrip()))
    return out


# ── What counts as a crypto call ───────────────────────────────────────────────
# Quoted algorithm names count only on a line that is about crypto (_CONTEXT);
# API forms (hashlib.md5, des.NewTripleDESCipher) count on their own.
Q = r"['\"`]"
_CONTEXT = re.compile(
    r"getInstance|Cipher|Signature|MessageDigest|KeyPairGenerator|KeyAgreement|KeyGenerator|SecretKeyFactory|"
    r"\bMac\b|SSLContext|setEnabledProtocols|setEnabledCipherSuites|SSLParameters|createHash|createHmac|"
    r"create(?:De)?[Cc]ipher|createSign|createVerify|generateKeyPair|subtle|hashlib|hmac|\bjwt\b|\bjose|jws|"
    r"algorithms?\b|\balg\b|digest|\bhash|encrypt|decrypt|\bsign|verify|protocol|\btls|\bssl|crypto|openssl|"
    r"curve|keystore|PBKDF2|secureProtocol|minVersion|maxVersion", re.I)

# (pattern, statement, needs crypto context). {1}/{2} are the pattern's groups.
_CALLS: List[Tuple[re.Pattern, str, bool]] = [(re.compile(p, f), s, c) for p, s, c, f in [
    # signatures
    (rf"{Q}MD5with(?:RSA)(?:Encryption)?{Q}", "RSA signature with MD5", True, re.I),
    (rf"{Q}SHA-?1with(?:RSA)(?:Encryption)?{Q}", "RSA signature with SHA-1", True, re.I),
    (rf"{Q}SHA-?(224|256|384|512)with(?:RSA)(?:/PSS|andMGF1)?(?:Encryption)?{Q}", "RSA signature with SHA-{1}", True, re.I),
    (rf"{Q}SHA-?1withECDSA{Q}", "ECDSA signature with SHA-1", True, re.I),
    (rf"{Q}SHA-?(224|256|384|512)withECDSA{Q}", "ECDSA signature with SHA-{1}", True, re.I),
    (rf"{Q}SHA-?1withDSA{Q}", "DSA signature with SHA-1", True, re.I),
    (rf"{Q}SHA-?(224|256)withDSA{Q}", "DSA signature with SHA-{1}", True, re.I),
    (rf"{Q}RSASSA-PSS{Q}", "RSA-PSS signature", True, re.I),
    (rf"{Q}(?:Ed25519|EdDSA){Q}", "Ed25519 signature", True, 0),
    (rf"{Q}ML-?DSA(?:-(?:44|65|87))?{Q}", "ML-DSA signature", True, re.I),
    (rf"{Q}SLH-?DSA[\w-]*{Q}", "SLH-DSA signature", True, re.I),
    (rf"{Q}(RS|PS)(256|384|512){Q}", "RSA signature with SHA-{2} (JWT {1}{2})", True, 0),
    (rf"{Q}ES256{Q}", "ECDSA signature on P-256 (JWT ES256)", True, 0),
    (rf"{Q}ES384{Q}", "ECDSA signature on P-384 (JWT ES384)", True, 0),
    (rf"{Q}ES512{Q}", "ECDSA signature on P-521 (JWT ES512)", True, 0),
    (rf"{Q}ES256K{Q}", "ECDSA signature on secp256k1 (JWT ES256K)", True, 0),
    (rf"{Q}HS(256|384|512){Q}", "HMAC-SHA{1} MAC (JWT HS{1})", True, 0),
    # key exchange
    (r"X25519MLKEM768|X25519Kyber768|SecP256r1MLKEM768|SecP384r1MLKEM1024", "X25519MLKEM768 hybrid key exchange", False, re.I),
    (rf"{Q}ML-?KEM(?:-(?:512|768|1024))?{Q}|\bmlkem\.(?:Generate|New)|\bMLKEM(?:512|768|1024)\b", "ML-KEM key encapsulation", False, re.I),
    (rf"KeyAgreement\.getInstance\(\s*{Q}(?:ECDH|ECDHE){Q}|createECDH\s*\(|ECDiffieHellman|\becdh\.P(?:256|384|521)\(\)|ec\.ECDH\(\)", "ECDH key exchange", False, 0),
    (rf"KeyAgreement\.getInstance\(\s*{Q}(?:X25519|XDH){Q}|ecdh\.X25519\(\)|X25519PrivateKey\.generate|\bx25519\.(?:X25519|ScalarMult)", "X25519 key exchange", False, 0),
    (rf"KeyAgreement\.getInstance\(\s*{Q}(?:DH|DiffieHellman){Q}|createDiffieHellman(?:Group)?\s*\(|\bdh\.generate_parameters", "Diffie-Hellman key exchange", False, 0),
    # key pairs (size / curve read nearby)
    (rf"KeyPairGenerator\.getInstance\(\s*{Q}RSA{Q}|\brsa\.generate_private_key|\brsa\.GenerateKey|\bRSA\.Create\(|new\s+RSACryptoServiceProvider|generateKeyPair(?:Sync)?\(\s*{Q}rsa{Q}|OpenSSL::PKey::RSA\.(?:new|generate)|\bRSA\.generate\(|RSAKey\.generate|\bRSA_generate_key|EVP_PKEY_RSA\b", "@RSA", False, 0),
    (rf"KeyPairGenerator\.getInstance\(\s*{Q}EC{Q}|\bec\.generate_private_key|\becdsa\.GenerateKey|\bECDsa\.Create\(|generateKeyPair(?:Sync)?\(\s*{Q}ec{Q}|OpenSSL::PKey::EC\.generate", "@EC", False, 0),
    (rf"KeyPairGenerator\.getInstance\(\s*{Q}DSA{Q}|\bdsa\.generate_private_key|\bdsa\.GenerateKey|generateKeyPair(?:Sync)?\(\s*{Q}dsa{Q}", "@DSA", False, 0),
    (rf"KeyPairGenerator\.getInstance\(\s*{Q}(?:Ed25519|EdDSA){Q}|\bed25519\.GenerateKey|Ed25519PrivateKey\.generate|generateKeyPair(?:Sync)?\(\s*{Q}ed25519{Q}", "Ed25519 key pair for signatures", False, 0),
    # ciphers: the quoted name (on a crypto line), then the API forms (anywhere)
    (rf"{Q}(?:DESede|TripleDES|3DES|DES3|des-ede3(?:-cbc)?|des-ede(?:-cbc)?)(?:/[A-Za-z0-9]+/[A-Za-z0-9]+)?{Q}", "3DES encryption", True, re.I),
    (r"\bDES3\.new\(|algorithms\.TripleDES|\bTripleDES\.Create|des\.NewTripleDESCipher|EVP_des_ede3", "3DES encryption", False, 0),
    (rf"{Q}(?:DES|des-cbc|des-ecb)(?:/[A-Za-z0-9]+/[A-Za-z0-9]+)?{Q}", "DES encryption", True, 0),
    (r"\bDES\.new\(|\bDES\.Create\(|\bdes\.NewCipher|EVP_des_(?:cbc|ecb)", "DES encryption", False, 0),
    (rf"{Q}(?:RC4|ARCFOUR|rc4){Q}", "RC4 encryption", True, 0),
    (r"\bARC4\.new|\brc4\.NewCipher|EVP_rc4|algorithms\.ARC4", "RC4 encryption", False, 0),
    (rf"{Q}aes-?(128|192|256)-?gcm{Q}|{Q}AES_(128|256)_GCM{Q}", "AES{1}-GCM encryption", True, re.I),
    (rf"{Q}AES/GCM/", "AES-GCM encryption (key size not shown)", True, 0),
    (r"\bAESGCM\(|\bmodes\.GCM\(|\bAesGcm\b|\bcipher\.NewGCM", "AES-GCM encryption (key size not shown)", False, 0),
    (rf"{Q}AES/CBC/|{Q}aes-?(?:128|192|256)-?cbc{Q}", "AES encryption in CBC mode", True, re.I),
    (r"\bmodes\.CBC\(|CipherMode\.CBC|AES\.MODE_CBC|\bcipher\.NewCBC(?:En|De)crypter", "AES encryption in CBC mode", False, 0),
    (rf"{Q}AES/ECB/|{Q}aes-?(?:128|192|256)-?ecb{Q}|Cipher\.getInstance\(\s*{Q}AES{Q}\s*\)", "AES encryption in ECB mode (no IV, patterns leak)", True, re.I),
    (r"\bmodes\.ECB\(|CipherMode\.ECB|AES\.MODE_ECB", "AES encryption in ECB mode (no IV, patterns leak)", False, 0),
    (rf"{Q}(?:ChaCha20-Poly1305|chacha20-poly1305){Q}", "ChaCha20-Poly1305 encryption", True, 0),
    (r"ChaCha20Poly1305|\bchacha20poly1305\.New", "ChaCha20-Poly1305 encryption", False, 0),
    (rf"{Q}RSA/(?:ECB|NONE)/(?:PKCS1Padding|OAEP[\w-]*){Q}", "RSA encryption for key transport", True, 0),
    (r"PKCS1_OAEP|\bpadding\.OAEP|RSA_PKCS1_OAEP|RSAEncryptionPadding|\brsa\.EncryptOAEP|\brsa\.EncryptPKCS1v15",
     "RSA encryption for key transport", False, 0),
    # hashes and MACs
    (rf"{Q}(?:Hmac-?SHA1|hmac-sha1){Q}|createHmac\(\s*{Q}sha1{Q}", "HMAC-SHA1 MAC", True, re.I),
    (r"hmac\.new\([^)]*sha1|\bHMACSHA1\b|PBKDF2WithHmacSHA1|hmac\.New\(\s*sha1\.New", "HMAC-SHA1 MAC", False, 0),
    (rf"{Q}(?:MD5|md5){Q}", "MD5 hash", True, 0),
    (r"hashlib\.md5|\bMD5\.Create|MD5CryptoServiceProvider|EVP_md5|Digest::MD5|\bmd5\.(?:New|Sum)\b|DigestUtils\.md5",
     "MD5 hash", False, 0),
    (rf"{Q}(?:SHA-?1|sha1){Q}", "SHA-1 hash", True, 0),
    (r"hashlib\.sha1|\bSHA1\.Create|SHA1Managed|SHA1CryptoServiceProvider|EVP_sha1|Digest::SHA1|\bsha1\.(?:New|Sum)\b|"
     r"DigestUtils\.sha1", "SHA-1 hash", False, 0),
    # protocols
    (rf"{Q}SSLv2(?:Hello)?{Q}|PROTOCOL_SSLv2|SslProtocols\.Ssl2", "SSL 2.0 protocol", False, 0),
    (rf"{Q}SSLv3{Q}|PROTOCOL_SSLv3|SslProtocols\.Ssl3|\bSSL3_VERSION|SSLv3_method", "SSL 3.0 protocol", False, 0),
    (rf"{Q}TLSv1{Q}|PROTOCOL_TLSv1\b|VersionTLS10\b|SslProtocols\.Tls\b|\bTLS1_VERSION\b|TLSv1_method|TLSVersion\.TLSv1\b", "TLS 1.0 protocol", False, 0),
    (rf"{Q}TLSv1\.1{Q}|PROTOCOL_TLSv1_1|VersionTLS11\b|SslProtocols\.Tls11|\bTLS1_1_VERSION|TLSv1_1_method|TLSVersion\.TLSv1_1", "TLS 1.1 protocol", False, 0),
    # Front-end JavaScript. WebCrypto names its algorithm in an object ({ name: "RSA-OAEP", ... },
    # often on its own line, so no crypto word beside it) or as a string (importKey(..., "AES-CBC", ...)).
    (rf"\bname\s*:\s*{Q}RSA-OAEP{Q}", "@RSAENC", False, 0),
    (rf"{Q}RSA-OAEP{Q}", "@RSAENC", True, 0),
    (rf"\bname\s*:\s*{Q}RSASSA-PKCS1-v1_5{Q}|{Q}RSASSA-PKCS1-v1_5{Q}", "@RSASIG", False, 0),
    (rf"\bname\s*:\s*{Q}RSA-PSS{Q}|{Q}RSA-PSS{Q}", "@RSAPSS", False, 0),
    (rf"\bname\s*:\s*{Q}ECDSA{Q}", "@ECDSA", False, 0),
    (rf"{Q}ECDSA{Q}", "@ECDSA", True, 0),
    (rf"\bname\s*:\s*{Q}ECDH{Q}", "@ECDH", False, 0),
    (rf"{Q}ECDH{Q}", "@ECDH", True, 0),
    (rf"\bname\s*:\s*{Q}X25519{Q}", "X25519 key exchange", False, 0),
    (rf"\bname\s*:\s*{Q}AES-CBC{Q}", "AES encryption in CBC mode", False, 0),
    (rf"{Q}AES-CBC{Q}", "AES encryption in CBC mode", True, re.I),
    (rf"{Q}AES-ECB{Q}", "AES encryption in ECB mode (no IV, patterns leak)", True, re.I),
    (rf"\bname\s*:\s*{Q}AES-GCM{Q}", "AES-GCM encryption (key size not shown)", False, 0),
    (rf"\bhash\s*:\s*{Q}SHA-1{Q}", "SHA-1 hash", False, 0),
    # crypto-js (CryptoJS.AES: CBC unless a mode is named nearby, see scan())
    (r"\bCryptoJS\.MD5\b", "MD5 hash", False, 0),
    (r"\bCryptoJS\.SHA1\b", "SHA-1 hash", False, 0),
    (r"\bCryptoJS\.HmacMD5\b", "MD5 hash", False, 0),
    (r"\bCryptoJS\.HmacSHA1\b", "HMAC-SHA1 MAC", False, 0),
    (r"\bCryptoJS\.TripleDES\b", "3DES encryption", False, 0),
    (r"\bCryptoJS\.DES\b", "DES encryption", False, 0),
    (r"\bCryptoJS\.RC4(?:Drop)?\b", "RC4 encryption", False, 0),
    (r"\bCryptoJS\.AES\.(?:en|de)crypt\b", "@CJSAES", False, 0),
    # node-forge, JSEncrypt, elliptic
    (r"\bforge\.md\.md5\b", "MD5 hash", False, 0),
    (r"\bforge\.md\.sha1\b", "SHA-1 hash", False, 0),
    (r"\bforge\.pki\.rsa\.generateKeyPair\b|\bpki\.rsa\.generateKeyPair\b", "@RSA", False, 0),
    (rf"{Q}3DES-(?:CBC|ECB){Q}", "3DES encryption", True, re.I),
    (rf"{Q}DES-(?:CBC|ECB){Q}", "DES encryption", True, 0),
    (r"\bnew\s+JSEncrypt\s*\(", "@RSAENC", False, 0),
    (r"\bnew\s+(?:elliptic\.)?ec\s*\(\s*['\"]", "@EC", False, re.I),
    # a plain md5(...) / sha1(...) call (PHP, JS libraries) names its hash itself
    (r"(?<![\w.$])md5\s*\(", "MD5 hash", False, 0),
    (r"(?<![\w.$])sha1\s*\(", "SHA-1 hash", False, 0),
]]

_SIZE = re.compile(r"(?:initialize\(|key_size\s*=|keySize\s*[:=]|modulusLength\s*:|GenerateKey\([^,()]*,\s*|"
                   r"RSA\.Create\(|RSACryptoServiceProvider\(|RSA\.new\(|\.generate\(|private_key_bits['\"]?\s*=>\s*|"
                   r"KeySize\s*=\s*|set_rsa_keygen_bits\([^,()]*,\s*|RSA_generate_key(?:_ex)?\([^,()]*,?\s*|"
                   r"\bbits\s*:\s*|generateKeyPair\(\s*|default_key_size\s*:\s*['\"]?)\s*(\d{3,5})\b")
_CURVE = re.compile(r"secp256r1|prime256v1|\bP-?256\b|SECP256R1|nistP256|elliptic\.P256|secp384r1|\bP-?384\b|"
                    r"SECP384R1|nistP384|elliptic\.P384|secp521r1|\bP-?521\b|SECP521R1|nistP521|elliptic\.P521|"
                    r"secp256k1|SECP256K1", re.I)


def _curve_name(token: str) -> str:
    t = token.lower()
    if "256k1" in t:
        return "secp256k1"
    if "384" in t:
        return "P-384"
    if "521" in t:
        return "P-521"
    return "P-256"


_LITERAL = re.compile(r"""\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|`[^`]*`""")


def _quote_safely(code: str, spans: List[Tuple[int, int]]) -> str:
    """The line for the comment: a string the call was recognised by stays, any other is
    emptied. jwt.encode(p, "my-key", algorithm="HS256") must not carry "my-key" off the asset."""
    def repl(m):
        keep = any(m.start() < e and s < m.end() for s, e in spans) or _CURVE.search(m.group(0))
        return m.group(0) if keep else m.group(0)[0] + "…" + m.group(0)[-1]
    return _LITERAL.sub(repl, code)


_JS_KINDS = {"RSAENC", "RSASIG", "RSAPSS", "ECDSA", "ECDH", "CJSAES"}
_CJS_MODE = re.compile(r"CryptoJS\.mode\.(ECB|CBC|CTR|CFB|OFB)\b")


def _call_text(lines, idx: int, start: int) -> str:
    """The call that starts at `start` on line idx, up to its closing bracket (at most 6 lines):
    the options of CryptoJS.AES.encrypt(t, k, { mode: ... }) and not the next call's."""
    out, depth, opened = [], 0, False
    for n, (_no, code) in enumerate(lines[idx: idx + 6]):
        seg = code[start:] if n == 0 else code
        for i, ch in enumerate(seg):
            if ch == "(":
                depth, opened = depth + 1, True
            elif ch == ")":
                depth -= 1
                if opened and depth == 0:
                    out.append(seg[: i + 1])
                    return " ".join(out)
        out.append(seg)
    return " ".join(out)


def _js_statement(kind: str, window: str) -> str:
    """A WebCrypto / JavaScript-library algorithm with the key size or curve stated nearby."""
    if kind == "CJSAES":
        mode = _CJS_MODE.search(window)
        mode = mode.group(1) if mode else "CBC"           # crypto-js's default mode
        if mode == "ECB":
            return "AES encryption in ECB mode (no IV, patterns leak)"
        return "AES encryption in CBC mode" if mode == "CBC" else f"AES encryption in {mode} mode (key size not shown)"
    if kind in ("ECDSA", "ECDH"):
        cm = _CURVE.search(window)
        curve = _curve_name(cm.group(0)) if cm else ""
        if kind == "ECDSA":
            return f"ECDSA signature on {curve}" if curve else "ECDSA signature (curve not shown in the code)"
        return f"ECDH key exchange on {curve}" if curve else "ECDH key exchange"
    sm = _SIZE.search(window)
    size = f" {sm.group(1)}" if sm else ""
    if kind == "RSAENC":
        return f"RSA{size} encryption for key transport" if size else "RSA encryption for key transport"
    if kind == "RSAPSS":
        return f"RSA{size} RSA-PSS signature" if size else "RSA-PSS signature"
    return f"RSA{size} signature" if size else "RSA signature (key size not shown in the code)"


def _fill(statement: str, m: re.Match) -> str:
    """The statement with the pattern's matched groups put in, in order."""
    values = [g for g in (m.groups() or ()) if g]
    for i, value in enumerate(values, 1):
        statement = statement.replace("{%d}" % i, value)
    statement = re.sub(r"\{\d\}", "", statement)            # an alternative without that group
    return re.sub(r"\bAES(128|192|256)", r"AES-\1", statement)


def scan(path: str, text: str, limit: int = 2000) -> List[Item]:
    """The crypto calls in one source file, as items."""
    ext = "." + path.rsplit(".", 1)[-1].lower() if "." in path else ""
    style = CODE_EXTS.get(ext)
    if not style or skipped_path(path):
        return []
    lines = code_lines(text, style)
    items: List[Item] = []
    seen: Set[Tuple[int, str]] = set()
    for idx, (no, code) in enumerate(lines):
        has_context = bool(_CONTEXT.search(code))
        found = []
        for rx, statement, needs_context in _CALLS:
            if needs_context and not has_context:
                continue
            for m in rx.finditer(code):
                found.append((m.start(), statement, m))
        if not found:
            continue
        window = " ".join(c for _, c in lines[idx: idx + 4])
        quoted = _quote_safely(code, [m.span() for _, _, m in found]).strip()[:180]
        resolved = []
        for _pos, statement, m in sorted(found, key=lambda x: x[0]):
            if statement.startswith("@"):
                kind = statement[1:]
                if kind in _JS_KINDS:
                    statement = _js_statement(kind, _call_text(lines, idx, m.start()) if kind == "CJSAES" else window)
                elif kind == "EC":
                    cm = _CURVE.search(window)
                    statement = f"ECC {_curve_name(cm.group(0))} key pair" if cm else \
                        "ECC key pair (curve not shown in the code)"
                else:
                    sm = _SIZE.search(window)
                    statement = (f"{kind} {sm.group(1)} key pair" if sm else
                                 f"{kind} key pair (key size not shown in the code)")
            else:
                statement = _fill(statement, m)
            resolved.append(statement)
        if any(s.startswith("HMAC-SHA1") for s in resolved):
            resolved = [s for s in resolved if s != "SHA-1 hash"]   # the SHA-1 of an HMAC is the HMAC finding
        for statement in resolved:
            key = (no, statement)
            if key in seen:
                continue
            seen.add(key)
            items.append(Item("algorithm" if "protocol" not in statement else "protocol",
                              statement[0].upper() + statement[1:], f"{path}:{no}", f"uses {statement}",
                              comment=f"{path}:{no}  {quoted}"))
            if len(items) >= limit:
                return items
    return items
