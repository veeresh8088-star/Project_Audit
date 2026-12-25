"""GitHub (github.com or GitHub Enterprise Server), PQC profile. Read-only.

The branch is downloaded once as a zip (GET /repos/{owner}/{repo}/zipball/{commit})
and read in memory -- nothing is unpacked to disk. From it:
  - configuration files (nginx, sshd, haproxy, java.security, Spring, k8s ...):
    each kept AS IT IS as its own evidence file, so the PQC scanner judges it
    exactly as it judges the same file uploaded; only files it finds something in
    are kept. A config is found by its name -- also inside a template or a copy
    (nginx.conf.j2, ssl.conf.bak) or saved as text (nginx_intermediate.conf.txt) --
    or, for any other text file, by a line that sets a cryptographic option
    (a vhost in sites-enabled/, "tls-settings.txt"). Prose that only mentions RSA
    is not a config, and documentation (.md, .html ...) is never read as one.
  - certificates and keys: certificates written in openssl's text layout; a
    private key is read for its algorithm and size only -- the key itself is
    never copied off the asset
  - source code: crypto calls (code_scan.py)
  - dependency manifests: crypto libraries and versions (recorded, not judged)

Files in test, example, sample and documentation folders are not what the system
runs: they are not read, and the discovery's note names the configs, keys and
certificates left out that way, so the auditor can upload one that matters.

A token needs only read access: Contents and Metadata (read) for a fine-grained
token. A public repository can be read without one.
"""
import os
import re
import tempfile
import threading
import zipfile
from typing import List, Tuple
from urllib.parse import urlparse

from src.backend.inventory import records as rec
from src.backend.inventory.records import Doc, Item
from . import code_scan
from .base import Collected, CollectorError, header

MAX_ZIP_BYTES = int(os.environ.get("INVENTORY_GITHUB_MAX_MB", "300")) * 1024 * 1024
MAX_FILE_BYTES = 512 * 1024
CA_FILE = os.path.join("data", "inventory_ca.pem")
MAX_RATIO = 100
TIMEOUT = 30

CONFIG_NAMES = {
    "nginx.conf", "httpd.conf", "apache2.conf", "ssl.conf", "sshd_config", "ssh_config", "haproxy.cfg",
    "java.security", "my.cnf", "mysqld.cnf", "postgresql.conf", "pg_hba.conf", "openssl.cnf", "ipsec.conf",
    "swanctl.conf", "strongswan.conf", "stunnel.conf", "envoy.yaml", "server.xml", "web.config",
    "application.properties", "application.yml", "application.yaml", "bootstrap.yml", "server.properties",
    "kafka.properties", "redis.conf", "mongod.conf", "caddyfile", "dockerfile", "krb5.conf",
}
CONFIG_EXTS = {".conf", ".cnf", ".cfg", ".properties", ".yml", ".yaml", ".toml", ".ini", ".config", ".sh",
               ".xml", ".json", ".tf", ".hcl", ".reg"}
# A config under another name: a template (nginx.conf.j2), a copy (ssl.conf.bak), a config
# saved as text (nginx_intermediate.conf.txt). The name inside says what it configures.
WRAPPER_EXTS = {".j2", ".jinja", ".jinja2", ".tmpl", ".tpl", ".template", ".erb", ".mustache", ".sample",
                ".example", ".dist", ".default", ".orig", ".bak", ".old", ".in", ".txt", ".text"}
# Documentation describes; it configures nothing, and read as a config its prose would be findings.
DOC_EXTS = {".md", ".markdown", ".rst", ".adoc", ".asciidoc", ".html", ".htm", ".tex", ".pdf", ".doc", ".docx",
            ".odt", ".rtf"}
# Files nginx and Apache include whatever their name ("sites-enabled/shop.example.com").
_INCLUDE_DIR = re.compile(r"(?:^|/)(?:sites-available|sites-enabled|conf\.d|conf-available|conf-enabled|"
                          r"vhosts?\.d|streams-enabled)/")
LOCK_FILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "pipfile.lock", "go.sum",
              "cargo.lock", "composer.lock", "gemfile.lock", "package.json", "tsconfig.json", "composer.json"}
_JSON_XML_SIGNAL = re.compile(r"KeySpec|SigningAlgorithm|EncryptionAlgorithm|sslProtocol|SSLEnabled|ciphers?\b|"
                              r"\btls\b|\bssl\b|keystore|certificate", re.I)
CERT_EXTS = {".pem", ".crt", ".cer", ".der", ".key", ".pub", ".p12", ".pfx", ".jks", ".keystore", ".p7b"}
MANIFESTS = {"pom.xml", "build.gradle", "build.gradle.kts", "requirements.txt", "pyproject.toml", "pipfile",
             "setup.py", "package.json", "go.mod", "cargo.toml", "gemfile", "composer.json"}
_CRYPTO_LIB = re.compile(
    r"(djangorestframework-simplejwt|jsencrypt|sjcl|@peculiar/webcrypto|asmcrypto(?:\.js)?|js-md5|blueimp-md5|"
    r"crypto-browserify|bcprov[\w-]*|bcpkix[\w-]*|bc-fips|bcfips|bouncycastle[\w.-]*|cryptography|pycryptodomex?|pyopenssl|"
    r"pyjwt|python-jose|paramiko|liboqs[\w-]*|pqcrypto|oqs|node-forge|jsrsasign|crypto-js|jsonwebtoken|"
    r"\bjose\b|tweetnacl|@noble/[\w-]+|node-rsa|elliptic|golang\.org/x/crypto|cloudflare/circl|"
    r"open-quantum-safe/[\w-]+|\bring\b|rustls|openssl(?:-sys)?|phpseclib/[\w-]+|firebase/php-jwt|"
    r"spring-security-crypto|tink[\w-]*|conscrypt[\w-]*|wolfssl|mbedtls|libsodium[\w-]*)", re.I)


# ── Where the repository is ────────────────────────────────────────────────────

def parse_repo_url(url: str) -> Tuple[str, str, str]:
    """(api base, owner, repo) for a repository URL on github.com or a GitHub Enterprise Server."""
    u = urlparse((url or "").strip())
    if u.scheme not in ("https", "http") or not u.netloc:
        raise CollectorError("Enter the repository's URL, e.g. https://github.example.com/team/repo", "address",
                             "Copy the URL from the repository's page in the browser, starting with https://")
    parts = [p for p in u.path.split("/") if p]
    if len(parts) < 2:
        raise CollectorError("The URL must name the owner and the repository: https://<host>/<owner>/<repo>",
                             "target", "Add the owner and the repository name to the URL.")
    owner, repo = parts[0], re.sub(r"\.git$", "", parts[1])
    host = u.netloc.lower()
    api = "https://api.github.com" if host in ("github.com", "www.github.com") else f"{u.scheme}://{u.netloc}/api/v3"
    return api, owner, repo


def _trust_bundle() -> str:
    """The public roots and the internal CA, as one file (requests takes one file).

    Given the CA file alone, it replaced the public roots: with a GitHub Enterprise
    configured, github.com stopped being trusted on the same appliance. Rewritten
    only when its content changes, and swapped in whole: discoveries run in parallel.
    """
    import certifi
    with open(certifi.where(), "rb") as f:
        roots = f.read()
    with open(CA_FILE, "rb") as f:
        blob = roots + b"\n" + f.read()
    target = CA_FILE + ".bundle"
    try:
        with open(target, "rb") as f:
            if f.read() == blob:
                return target
    except OSError:
        pass
    tmp = f"{target}.{os.getpid()}.{threading.get_ident()}"
    with open(tmp, "wb") as f:
        f.write(blob)
    os.replace(tmp, target)
    return target


def _session(token: str, api: str = ""):
    import requests
    if token and api.startswith("http://"):
        raise CollectorError("Use the repository's https:// URL: the appliance does not send a token unencrypted.",
                             "tls", "Change http:// to https:// in the URL.")
    s = requests.Session()
    s.headers.update({"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
                      "User-Agent": "AISecurityAuditOps-inventory"})
    if token:
        s.headers["Authorization"] = f"Bearer {token}"
    # A GitHub Enterprise behind an internal CA: its certificate goes here (data/ survives
    # updates). Checking is never switched off: an unchecked server would receive the token.
    if os.path.exists(CA_FILE):
        s.verify = _trust_bundle()
    return s


def _get(s, url: str, what: str, **kw):
    import requests
    host = urlparse(url).netloc
    try:
        r = s.get(url, timeout=TIMEOUT, **kw)
    except requests.exceptions.SSLError as exc:
        raise CollectorError(
            f"The GitHub server's certificate is not trusted by this appliance.", "tls",
            f"If it comes from an internal CA, put that CA's certificate (PEM) at {CA_FILE}. If a proxy inspects "
            f"TLS, add the proxy's CA there.") from exc
    except requests.exceptions.ProxyError as exc:
        raise CollectorError(f"The proxy refused the connection to {host}.", "network",
                             "Check the proxy setting (HTTPS_PROXY) and that the proxy allows this host.") from exc
    except requests.exceptions.ConnectTimeout as exc:
        raise CollectorError(
            f"No answer from {host} on port 443 within {TIMEOUT} seconds.", "network",
            f"A firewall is probably blocking it: allow this appliance to reach {host} on port 443 (HTTPS), "
            f"directly or through the proxy.") from exc
    except requests.exceptions.ConnectionError as exc:
        text = str(exc).lower()
        if any(w in text for w in ("name or service not known", "getaddrinfo failed", "nodename nor servname",
                                   "failed to resolve", "name resolution", "no address associated")):
            raise CollectorError(
                f"The server name '{host}' was not found (DNS).", "address",
                "Check the repository URL's host. If it is right, this appliance's DNS server does not know it: "
                "add it to the appliance's DNS, or set a proxy.") from exc
        if "refused" in text:
            raise CollectorError(f"{host} refused the connection on port 443.", "network",
                                 "Check the URL; a GitHub Enterprise Server must accept HTTPS on port 443.") from exc
        raise CollectorError(f"Cannot reach {host} from the appliance.", "network",
                             f"Check that this appliance can reach {host} on port 443 (firewall, proxy).") from exc
    except requests.exceptions.RequestException as exc:
        raise CollectorError(f"Cannot reach the GitHub server from the appliance: {type(exc).__name__}.",
                             "network") from exc
    if r.status_code == 401:
        raise CollectorError(
            "GitHub rejected the token (401): it is wrong or has expired.", "login",
            "Create a new token (fine-grained: Contents and Metadata, read-only) and paste it in Token. For a "
            "public repository you can also leave Token empty.")
    if r.status_code in (403, 429):
        if r.headers.get("X-RateLimit-Remaining") == "0":
            import time as _t
            try:
                mins = max(1, int((int(r.headers.get("X-RateLimit-Reset", "0")) - _t.time()) // 60) + 1)
                when = f" (it resets in about {mins} min)"
            except ValueError:
                when = ""
            raise CollectorError(
                f"GitHub's limit of requests without a token is used up for this appliance's address{when}.",
                "access", "Add a token (any read-only token raises the limit to 5,000 an hour), or try again later.")
        if r.status_code == 429:
            raise CollectorError(
                f"GitHub is throttling requests without a token (429) for {what}.", "access",
                "Add a read-only token to the asset, or try again in a few minutes.")
        if r.headers.get("X-GitHub-SSO"):
            raise CollectorError(
                f"The token is not authorised for this organisation's single sign-on (403).", "access",
                "In GitHub, Settings > Developer settings > the token > Configure SSO > Authorize the organisation.")
        raise CollectorError(
            f"The token may not read {what} (403).", "access",
            "Give the token read access to this repository: fine-grained, Contents and Metadata (read); "
            "classic, the 'repo' scope for a private repository.")
    if r.status_code == 404:
        if what == "the repository":
            raise CollectorError(
                "The repository was not found, or the token cannot see it (404).", "target",
                "Check the owner and repository name in the URL. GitHub answers 404 for a private repository "
                "when no token, or a token without access to it, is given: add one that can read it.")
        raise CollectorError(f"{what[0].upper() + what[1:]} was not found (404).", "target",
                             "Check the name (it is case-sensitive), or leave Branch empty for the default branch.")
    if r.status_code >= 400:
        raise CollectorError(f"GitHub answered {r.status_code} for {what}.", None,
                             "Try again; if it persists, the GitHub server has a problem.")
    return r


def _repo(s, api, owner, repo) -> dict:
    return _get(s, f"{api}/repos/{owner}/{repo}", "the repository").json()


def test_connection(asset: dict, secret: str) -> str:
    api, owner, repo = parse_repo_url(asset.get("url"))
    s = _session(secret, api)
    info = _repo(s, api, owner, repo)
    branch = asset.get("branch") or info.get("default_branch") or "main"
    try:
        _get(s, f"{api}/repos/{owner}/{repo}/branches/{branch}", f"branch '{branch}'")
    except CollectorError as exc:
        if exc.step == "target" and info.get("default_branch"):
            exc.fix = (f"Check the branch name (it is case-sensitive). This repository's default branch is "
                       f"'{info['default_branch']}'; leave Branch empty to use it.")
        raise
    folder = (asset.get("path") or "").strip().strip("/")
    if folder:
        from urllib.parse import quote
        try:
            _get(s, f"{api}/repos/{owner}/{repo}/contents/{quote(folder)}?ref={quote(branch)}", f"folder '{folder}'")
        except CollectorError as exc:
            if exc.step == "target":
                raise CollectorError(f"The folder '{folder}' is not in branch {branch}.", "target",
                                     "Check the folder path (case-sensitive, from the repository's top, e.g. "
                                     "services/payments), or leave it empty to read the whole repository.") from exc
            raise
    vis = "private" if info.get("private") else "public"
    return f"Connected · {info.get('full_name', owner + '/' + repo)} ({vis}) · branch {branch}" + (f" · folder {folder}" if folder else "") + " · read access confirmed"


def _download(s, url: str, progress) -> str:
    r = _get(s, url, "the repository archive", stream=True)
    fd, path = tempfile.mkstemp(prefix="inventory_", suffix=".zip")
    size = 0
    try:
        with os.fdopen(fd, "wb") as f:
            for chunk in r.iter_content(1024 * 256):
                size += len(chunk)
                if size > MAX_ZIP_BYTES:
                    raise CollectorError(f"The repository archive is larger than {MAX_ZIP_BYTES // 1024 // 1024} MB; "
                                         f"set INVENTORY_GITHUB_MAX_MB to read it.")
                f.write(chunk)
                progress(min(30, 15 + size // (8 * 1024 * 1024)), f"Downloading ({size // 1024 // 1024} MB)")
        return path
    except Exception:
        os.unlink(path)
        raise


# ── Certificates and keys ─────────────────────────────────────────────────────

def _key_items(path: str, data: bytes) -> List[Item]:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    items: List[Item] = []
    low = path.lower()
    text = data.decode("latin-1")

    def cert_item(cert):
        items.append(Item("certificate", rec.cert_what(cert), path, rec.cert_dump(cert),
                          comment=f"{path}: certificate, {rec.cert_names(cert)}"))

    def pub_line(pub) -> str:
        return _key_desc(pub)

    if "-----BEGIN CERTIFICATE-----" in text:
        try:
            for cert in x509.load_pem_x509_certificates(data):
                cert_item(cert)
        except Exception:
            pass
    if "-----BEGIN CERTIFICATE REQUEST-----" in text or "-----BEGIN NEW CERTIFICATE REQUEST-----" in text \
            or (low.endswith(".csr") and "-----BEGIN" not in text):
        try:
            csr = (x509.load_pem_x509_csr(data) if "-----BEGIN" in text else x509.load_der_x509_csr(data))
            sig_oid = csr.signature_algorithm_oid.dotted_string
            sig = rec.KEY_OIDS.get(sig_oid) or rec._SIG_OIDS.get(sig_oid) or sig_oid
            try:
                key = _key_desc(csr.public_key())
            except Exception:
                key = "key not readable"
            items.append(Item("related-crypto-material", f"Certificate request: public key {key}, signed {sig}", path,
                              f"certificate request\npublic key: {key}\nSignature Algorithm: {sig}",
                              comment=f"{path}: certificate signing request (CSR)"))
        except Exception:
            pass
    if "PRIVATE KEY-----" in text:
        if "ENCRYPTED PRIVATE KEY" in text or "Proc-Type: 4,ENCRYPTED" in text:
            items.append(Item("related-crypto-material", "Encrypted private key committed to the repository "
                              "(algorithm not readable without its password)", path,
                              "# encrypted private key, algorithm not readable",
                              comment=f"{path}: encrypted private key (not decrypted, not copied)"))
        else:
            try:
                key = serialization.load_pem_private_key(data, password=None)
                desc = _key_desc(key)
                items.append(Item("related-crypto-material", f"Private key committed to the repository: {desc}",
                                  path, f"private key: {desc}",
                                  comment=f"{path}: private key (its algorithm and size read; the key itself not copied)"))
            except Exception:
                found = rec.key_algorithm_from_pem(text)
                if found:
                    items.append(Item("related-crypto-material", f"Private key committed to the repository: {found[0]}",
                                      path, f"private key: {found[0]}",
                                      comment=f"{path}: private key (its algorithm read; the key itself not copied)"))
                else:
                    items.append(Item("related-crypto-material", "Private key committed to the repository "
                                      "(format not readable)", path, "# private key, format not readable",
                                      comment=f"{path}: private key (not copied)"))
    if "-----BEGIN PUBLIC KEY-----" in text or "-----BEGIN RSA PUBLIC KEY-----" in text:
        try:
            desc = pub_line(serialization.load_pem_public_key(data))
        except Exception:
            found = rec.key_algorithm_from_pem(text)       # ML-KEM, ML-DSA, SLH-DSA: the library cannot load them
            desc = found[0] if found else ""
        if desc:
            items.append(Item("related-crypto-material", f"Public key: {desc}", path,
                              f"public key: {desc}", comment=f"{path}: public key"))
    if low.endswith(".pub") and re.match(r"\s*(ssh-|ecdsa-sha2-)", text):
        try:
            pub = serialization.load_ssh_public_key(text.strip().encode())
            items.append(Item("related-crypto-material", f"SSH public key: {pub_line(pub)}", path,
                              f"public key: {pub_line(pub)}", comment=f"{path}: SSH public key"))
        except Exception:
            pass
    if not items and low.endswith((".der", ".cer", ".crt")):
        try:
            cert_item(x509.load_der_x509_certificate(data))
        except Exception:
            pass
    if not items and low.endswith((".der", ".key", ".pub")) and "-----BEGIN" not in text:
        items += _der_key_items(path, data)
    if not items and low.endswith((".p12", ".pfx")):
        try:
            from cryptography.hazmat.primitives.serialization import pkcs12
            key, cert, extra = pkcs12.load_key_and_certificates(data, None)
            for c in ([cert] if cert else []) + list(extra or []):
                cert_item(c)
            if key is not None:
                desc = _key_desc(key)
                items.append(Item("related-crypto-material", f"Private key in a PKCS#12 keystore: {desc}", path,
                                  f"private key: {desc}", comment=f"{path}: PKCS#12 private key (not copied)"))
        except Exception as exc:
            if "password" in str(exc).lower():
                items.append(Item("related-crypto-material", "PKCS#12 keystore protected by a password "
                                  "(contents not read)", path, "# PKCS12 keystore, password protected",
                                  comment=f"{path}: PKCS#12 keystore (not opened)"))
            else:                                   # e.g. an ML-DSA key: the library refuses the whole file
                try:
                    p12_certs, p12_keys = _p12_contents(data)
                except Exception:
                    p12_certs, p12_keys = [], []
                for der in p12_certs:
                    try:
                        cert_item(x509.load_der_x509_certificate(der))
                    except Exception:
                        pass
                for alg in p12_keys:
                    items.append(Item("related-crypto-material", f"Private key in a PKCS#12 keystore: {alg}", path,
                                      f"private key: {alg}", comment=f"{path}: PKCS#12 private key (not copied)"))
                if not items:
                    items.append(Item("related-crypto-material", "PKCS#12 keystore holding a key type this reader "
                                      "cannot open (contents not read)", path,
                                      "# PKCS12 keystore, key type not readable",
                                      comment=f"{path}: PKCS#12 keystore (not opened: key type not supported)"))
    if not items and low.endswith((".jks", ".keystore")):
        items.append(Item("related-crypto-material", "Java keystore (contents not read: it needs its password)",
                          path, "# Java keystore, not opened", comment=f"{path}: Java keystore (not opened)"))
    return items


def _der_children(b: bytes) -> List[Tuple[int, bytes]]:
    """(tag, value) of each DER element in b, in order."""
    out, i = [], 0
    while i < len(b):
        tag, s, e = rec._der_tlv(b, i)
        out.append((tag, b[s:e]))
        i = e
    return out


def _pbes2_decrypt(alg: bytes, blob: bytes, password: bytes) -> bytes:
    """PKCS#5 PBES2 (PBKDF2 + AES-CBC), what OpenSSL 3 writes into a .p12."""
    from cryptography.hazmat.primitives import hashes, padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    oid, params = _der_children(alg)[:2]
    if rec._der_oid(oid[1]) != "1.2.840.113549.1.5.13":
        raise ValueError("not PBES2")
    kdf, enc = _der_children(params[1])[:2]
    kdf_oid, kdf_params = _der_children(kdf[1])[:2]
    p = _der_children(kdf_params[1])
    salt, iters = p[0][1], int.from_bytes(p[1][1], "big")
    prf = hashes.SHA1()
    for tag, v in p[2:]:
        if tag == 0x30:
            prf = {"1.2.840.113549.2.9": hashes.SHA256(), "1.2.840.113549.2.10": hashes.SHA384(),
                   "1.2.840.113549.2.11": hashes.SHA512()}.get(rec._der_oid(_der_children(v)[0][1]), hashes.SHA1())
    enc_oid, iv = _der_children(enc[1])[:2]
    size = {"2.16.840.1.101.3.4.1.2": 16, "2.16.840.1.101.3.4.1.22": 24,
            "2.16.840.1.101.3.4.1.42": 32}[rec._der_oid(enc_oid[1])]
    key = PBKDF2HMAC(algorithm=prf, length=size, salt=salt, iterations=iters).derive(password)
    d = Cipher(algorithms.AES(key), modes.CBC(iv[1])).decryptor()
    raw = d.update(blob) + d.finalize()
    u = padding.PKCS7(128).unpadder()
    return u.update(raw) + u.finalize()


def _p12_contents(data: bytes, password: bytes = b""):
    """(certificate DERs, private key algorithm names) of a PKCS#12 file, opened by hand
    for what the cryptography library refuses (a key type it cannot load, such as
    ML-DSA, makes it refuse the whole file). PBES2 only, the given password only.
    The private key is decrypted in memory to read its algorithm identifier, and
    nothing of it is kept."""
    certs, keys = [], []
    pfx = _der_children(_der_children(data)[0][1])
    auth = _der_children(_der_children(pfx[1][1])[1][1])[0][1]      # ContentInfo [0] -> OCTET STRING
    for tag, ci in _der_children(_der_children(auth)[0][1]):
        oid, body = _der_children(ci)[:2]
        kind = rec._der_oid(oid[1])
        if kind == "1.2.840.113549.1.7.1":                              # data
            safe = _der_children(body[1])[0][1]
        elif kind == "1.2.840.113549.1.7.6":                            # encryptedData
            eci = _der_children(_der_children(_der_children(body[1])[0][1])[1][1])
            blob = eci[2][1] if eci[2][0] == 0x80 else b"".join(v for _, v in _der_children(eci[2][1]))
            safe = _pbes2_decrypt(eci[1][1], blob, password)
        else:
            continue
        for _, bag in _der_children(_der_children(safe)[0][1]):
            parts = _der_children(bag)
            bag_id, value = rec._der_oid(parts[0][1]), _der_children(parts[1][1])[0][1]
            if bag_id == "1.2.840.113549.1.12.10.1.3":                  # certBag
                certs.append(_der_children(_der_children(value)[1][1])[0][1])
            elif bag_id == "1.2.840.113549.1.12.10.1.2":                # pkcs8ShroudedKeyBag
                alg, blob = _der_children(value)[:2]
                found = rec.key_algorithm_from_der(_pbes2_decrypt(alg[1], blob[1], password))
                if found:
                    keys.append(found[0])
            elif bag_id == "1.2.840.113549.1.12.10.1.1":                # keyBag
                found = rec.key_algorithm_from_der(_first_der(parts[1][1]))
                if found:
                    keys.append(found[0])
    return certs, keys


def _first_der(explicit_body: bytes) -> bytes:
    """The whole first DER element inside an [0] EXPLICIT wrapper (its tag and length too)."""
    tag, s, e = rec._der_tlv(explicit_body, 0)
    return explicit_body[:e]


def _der_key_items(path: str, data: bytes) -> List[Item]:
    """A key saved in binary (DER) form: its algorithm, read without keeping the key."""
    from cryptography.hazmat.primitives import serialization
    desc, kind = "", ""
    try:
        desc, kind = _key_desc(serialization.load_der_public_key(data)), "public"
    except Exception:
        try:
            desc, kind = _key_desc(serialization.load_der_private_key(data, password=None)), "private"
        except Exception:
            found = rec.key_algorithm_from_der(data)
            if found:
                desc, kind = found
    if not desc:
        return []
    if kind == "private":
        return [Item("related-crypto-material", f"Private key committed to the repository: {desc}", path,
                     f"private key: {desc}",
                     comment=f"{path}: private key (its algorithm read; the key itself not copied)")]
    return [Item("related-crypto-material", f"Public key: {desc}", path, f"public key: {desc}",
                 comment=f"{path}: public key")]


def _key_desc(key) -> str:
    """'RSA 2048', 'ECC P-256', 'Ed25519' ... for a private or public key: one line the
    scanner reads (openssl's two-line RSA form only reads inside a certificate dump)."""
    from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448, dsa
    if isinstance(key, (rsa.RSAPrivateKey, rsa.RSAPublicKey)):
        return f"RSA {key.key_size}"
    if isinstance(key, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey)):
        return f"ECC {rec._CURVES.get(key.curve.name, key.curve.name)}"
    if isinstance(key, (ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey)):
        return "Ed25519"
    if isinstance(key, (ed448.Ed448PrivateKey, ed448.Ed448PublicKey)):
        return "Ed448"
    if isinstance(key, (dsa.DSAPrivateKey, dsa.DSAPublicKey)):
        return f"DSA {key.key_size}"
    from cryptography.hazmat.primitives.asymmetric import x25519, x448
    if isinstance(key, (x25519.X25519PrivateKey, x25519.X25519PublicKey)):
        return "X25519"
    if isinstance(key, (x448.X448PrivateKey, x448.X448PublicKey)):
        return "X448"
    return rec.key_name(key) or type(key).__name__


# ── Configuration files ───────────────────────────────────────────────────────

def _ext(name: str) -> str:
    """".conf" for nginx.conf; "" for sshd_config, LICENSE or .gitignore."""
    return "." + name.rsplit(".", 1)[-1] if "." in name.lstrip(".") else ""


def _inner_name(name: str) -> str:
    """nginx.conf.j2 -> nginx.conf; nginx_intermediate.conf.txt -> nginx_intermediate.conf."""
    while _ext(name) in WRAPPER_EXTS:
        name = name[:-len(_ext(name))]
    return name


def _config_by_name(name: str) -> bool:
    inner = _inner_name(name)
    return inner in CONFIG_NAMES or inner.startswith("dockerfile") or _ext(inner) in CONFIG_EXTS


def _candidate(path: str, name: str) -> bool:
    """Read to see whether it configures cryptography: a config by its name, or a text file that
    may be one -- a .txt, a template, a file without an extension, a file in an include folder."""
    if name in LOCK_FILES or _ext(name) in DOC_EXTS:
        return False
    if _config_by_name(name):
        return True
    return _ext(name) in WRAPPER_EXTS or _ext(name) == "" or bool(_INCLUDE_DIR.search(path.lower()))


# A line that sets a cryptographic option: a name about TLS, SSH, IPsec, ciphers, keys or
# signatures, then a value naming an algorithm or a protocol version ("ssl_ciphers ECDHE-...",
# "KexAlgorithms curve25519-sha256", "ike=aes256-sha256-modp2048"). Prose is not one.
_SETTING_LINE = re.compile(r"""^[ \t]*["']?(?P<key>[A-Za-z][\w.\-]{1,60})["']?[ \t]*(?:[:=]|[ \t])[ \t]*(?P<value>\S.*)$""",
                           re.M)
_SETTING_KEY = re.compile(r"ssl|tls|cipher|kex|curve|ecdh|hostkey|pubkey|^macs$|sigalg|signature|dhparam|^groups$|"
                          r"proposals|^ike$|^esp$|protocol|disabledalgorithms|keyalg|default_md|default_bits|^auth$",
                          re.I)
_ALGO_IN_VALUE = re.compile(r"(?:tls|ssl)v?1(?:[._]?[0-3])?\b|\bsslv?[23]\b|aes|chacha|3des|\bdes\b|des-cbc|rc4|"
                            r"camellia|ecdhe?|\bdhe\b|\brsa|ecdsa|ed25519|ed448|x25519|x448|prime256|secp\d|"
                            r"\bp-?(?:256|384|521)\b|ffdhe|modp|curve25519|diffie|\bsha-?\d|md5|hmac|mlkem|ml-kem|"
                            r"kyber|mldsa|ml-dsa|sntrup|gcm|cbc|poly1305", re.I)


def _sets_crypto(text: str) -> bool:
    for m in _SETTING_LINE.finditer(text):
        if _SETTING_KEY.search(m.group("key")) and _ALGO_IN_VALUE.search(m.group("value")):
            return True
    return False


def _is_config(path: str, text: str) -> bool:
    name = path.rsplit("/", 1)[-1].lower()
    if name in LOCK_FILES or code_scan.skipped_path(path) or _ext(name) in DOC_EXTS:
        return False
    inner = _inner_name(name)
    if inner in CONFIG_NAMES or inner.startswith("dockerfile"):
        return True
    ext = _ext(inner)
    if ext in (".json", ".xml"):
        return bool(_JSON_XML_SIGNAL.search(text))
    if ext in CONFIG_EXTS:
        return True
    # Any other text file is configuration when it sets a cryptographic option as one does.
    return _sets_crypto(text)


# Most YAML in a repository names no cryptography: no need to judge it. The words any
# config the scanner judges uses (an IPsec "ike=aes256-sha256-modp2048" has no "tls").
_CRYPTO_WORDS = re.compile(r"ssl|tls|cipher|rsa|ec[dc]|\bdh|diffie|md5|sha-?\d|\bdes\b|3des|rc4|\baes|chacha|"
                           r"camellia|blowfish|modp|ffdhe|\bike\b|\besp\b|x25519|x448|ed25519|ed448|secp|prime256|"
                           r"brainpool|kex|curve|cert|crypt|hmac|mlkem|ml-kem|kyber|dilithium|ml-dsa|slh-dsa|sphincs|"
                           r"falcon|keyspec", re.I)


def _worth_keeping(verdicts: List[dict]) -> bool:
    """Keep a config the scanner finds anything in -- an algorithm, whatever its verdict, or a TLS
    service without post-quantum key exchange -- as the same file uploaded shows it. Keeping only
    weak or vulnerable ones dropped a config whose one finding is that gap (an ingress, a my.cnf)."""
    return bool(verdicts)


def _flat(path: str, limit: int = 110) -> str:
    """deploy/nginx.conf -> deploy.nginx.conf: dots, so the scanner still sees "nginx" as a word
    in the file's name and treats it as it treats the same file uploaded."""
    flat = re.sub(r"[^\w.\-]+", "_", path.replace("/", "."))
    return flat[-limit:]


# ── Dependency manifests ──────────────────────────────────────────────────────

# A dependency declaration names a version right after the library: "cryptography>=42",
# "cryptography = '^42'", '"jsonwebtoken": "^9.0"', "golang.org/x/crypto v0.31.0",
# or a Maven artifactId with its <version> on a nearby line. A library named in a
# description or a URL is not a dependency.
_VERSION_AFTER = re.compile(r"""^\s*(?:\[[^\]]*\])?\s*["']?\s*(?:[<>=~!^]=?|==|:|=)?\s*["'^~=v]*\s*(\d+(?:\.\d+)+)""")
_POM_VERSION = re.compile(r"<version>\s*([^<\s]+)\s*</version>")


def _libraries(path: str, text: str) -> List[Item]:
    items = []
    seen = set()
    lines = text.splitlines()
    pom = path.lower().endswith("pom.xml")
    for no, line in enumerate(lines, 1):
        for m in _CRYPTO_LIB.finditer(line):
            lib = m.group(1)
            if pom:
                if "<artifactid>" not in line.lower():
                    continue
                ver = _POM_VERSION.search(" ".join(lines[no - 1: no + 3]))
            else:
                ver = _VERSION_AFTER.match(line[m.end():])
            if not ver:
                continue
            label = f"{lib} {ver.group(1)}"
            if lib.lower() in seen:
                continue
            seen.add(lib.lower())
            items.append(Item("library", f"Crypto library {label}", f"{path}:{no}",
                              f"# crypto library {label}", comment=f"{path}:{no}  {line.strip()[:160]}"))
    return items


# ── Discovery ─────────────────────────────────────────────────────────────────

def collect(asset: dict, secret: str, profile: str, progress) -> Collected:
    api, owner, repo = parse_repo_url(asset.get("url"))
    out = Collected()
    s = _session(secret, api)
    progress(5, "Connecting to GitHub (read-only)")
    info = _repo(s, api, owner, repo)
    branch = asset.get("branch") or info.get("default_branch") or "main"
    # The branch's head commit from /branches/{b}: GitHub throttles /commits/{ref} (429) for requests without a token.
    commit = ((_get(s, f"{api}/repos/{owner}/{repo}/branches/{branch}", f"branch '{branch}'").json()
               .get("commit") or {}).get("sha", ""))
    out.meta.update({"branch": branch, "commit": commit[:12], "repository": info.get("full_name", f"{owner}/{repo}")})
    # A folder of the repository, when the asset names one: only files under it are read.
    folder = (asset.get("path") or "").strip().strip("/")
    if folder:
        out.meta["folder"] = folder
    in_folder = 0

    progress(15, f"Downloading branch {branch}")
    zpath = _download(s, f"{api}/repos/{owner}/{repo}/zipball/{commit or branch}", progress)
    code_items: List[Item] = []
    lib_items: List[Item] = []
    key_items: List[Item] = []
    configs: List[Doc] = []
    left_out: List[str] = []          # configs, keys and certificates in test / example / docs folders
    scanned = 0
    try:
        with zipfile.ZipFile(zpath) as zf:
            entries = [i for i in zf.infolist() if not i.is_dir()]
            total = max(1, len(entries))
            for n, info_z in enumerate(entries):
                full = info_z.filename
                path = full.split("/", 1)[1] if "/" in full else full      # drop "<owner>-<repo>-<sha>/"
                if not path:
                    continue
                if folder and not (path == folder or path.startswith(folder + "/")):
                    continue
                in_folder += 1
                if info_z.file_size > MAX_FILE_BYTES:
                    continue
                if info_z.compress_size and info_z.file_size / info_z.compress_size > MAX_RATIO:
                    continue
                low = path.lower()
                name = low.rsplit("/", 1)[-1]
                ext = _ext(name)
                wanted = (ext in code_scan.CODE_EXTS or ext in CERT_EXTS or name in MANIFESTS
                          or _candidate(path, name))
                if not wanted:
                    continue
                if n % 50 == 0:
                    progress(30 + int(55 * n / total), f"Reading {path[:60]}")
                data = zf.read(info_z)
                scanned += 1
                if ext in CERT_EXTS:
                    # A key in tests/, docs/ or vendored code is a fixture, not one the system uses.
                    if not code_scan.skipped_path(path):
                        key_items += _key_items(path, data)
                    elif _key_items(path, data):
                        left_out.append(path)
                    continue
                if b"\x00" in data[:4096]:
                    continue                            # binary: nothing a person or the scanner reads
                text = data.decode("utf-8", errors="replace")
                if name in MANIFESTS:
                    lib_items += _libraries(path, text)
                if ext in code_scan.CODE_EXTS:
                    code_items += code_scan.scan(path, text)
                    continue
                if code_scan.skipped_path(path):
                    if (name not in LOCK_FILES and ext not in DOC_EXTS and _CRYPTO_WORDS.search(text)
                            and (_config_by_name(name) or _sets_crypto(text))):
                        left_out.append(path)
                    continue
                if _is_config(path, text) and _CRYPTO_WORDS.search(text):
                    doc = Doc(filename=f"realtime_a{asset['id']}_{rec.slug(asset.get('name'), 30)}.{_flat(path)}",
                              header=header(asset, "GitHub", f"{out.meta['repository']} {path} "
                                            f"(branch {branch}, commit {commit[:12]})", "", profile),
                              raw=rec.redact_secrets(text), raw_where=path,
                              asset={"name": f"{asset.get('name')}: {path}"})
                    # Judged as the audit will read it: this file name, this text.
                    if _worth_keeping(rec.judge(doc.filename, rec.doc_text(doc), gaps=True)):
                        configs.append(doc)
    except zipfile.BadZipFile as exc:
        raise CollectorError("GitHub returned an archive that is not a valid zip.") from exc
    finally:
        try:
            os.unlink(zpath)
        except OSError:
            pass

    if folder and not in_folder:
        raise CollectorError(f"The folder '{folder}' is not in branch {branch} of {out.meta['repository']}.",
                             "target", "Check the folder path (case-sensitive, from the repository's top, e.g. "
                             "services/payments), or leave it empty to read the whole repository.")
    progress(88, "Writing the evidence")
    where = (f"{out.meta['repository']}" + (f" folder {folder}" if folder else "")
             + f" (branch {branch}, commit {commit[:12]})")
    base = f"realtime_a{asset['id']}_{rec.slug(asset.get('name'))}"
    if code_items or lib_items:
        out.docs.append(Doc(filename=f"{base}_source-code.txt",
                            header=header(asset, "GitHub", where, "", profile) + [
                                "Crypto calls found in the source code (tests, vendored and generated code skipped).",
                                "Each call is quoted in a comment, then stated with its algorithm's standard name."],
                            items=lib_items + code_items,
                            asset={"category": "Source Code", "platform": "source-code", "exposure": "unknown",
                                   "name": f"{asset.get('name')} (source code)"}))
    if key_items:
        out.docs.append(Doc(filename=f"{base}_keys-and-certificates.txt",
                            header=header(asset, "GitHub", where, "", profile) + [
                                "Certificates and keys committed to the repository. Private keys are read for "
                                "their algorithm and size only; the keys are not copied."],
                            items=key_items,
                            asset={"category": "Source Code", "platform": "source-code", "exposure": "unknown",
                                   "name": f"{asset.get('name')} (keys in the repository)"}))
    out.docs.extend(configs)
    out.meta["files_scanned"] = scanned
    if left_out:
        more = len(left_out) - 6
        out.notes.append(f"Not read: {len(left_out)} config, key or certificate file(s) in test, example, sample or "
                         f"documentation folders, which are not what the system runs: {', '.join(left_out[:6])}"
                         + (f" and {more} more" if more > 0 else "")
                         + ". To audit one of them, upload it in Upload Inventory.")
    if not out.docs:
        out.notes.append("Nothing cryptographic was found in the files read.")
    progress(100, "Done")
    return out
