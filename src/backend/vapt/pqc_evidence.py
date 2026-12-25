"""Uploaded files the PQC scanner cannot read as they are, turned into evidence it reads.

A PQC session hands every upload to the scanner as text. Some uploads are not
text it reads well, or are read by a VAPT reader instead:

  certificates and keys  .pem .crt .cer .der .key .pub .p12 .pfx .jks .keystore
                         -> the certificate's key and signature, the key's algorithm
                            and size (a private key itself is never copied)
  TLS / SSH scans        nmap (-oX, ssl-enum-ciphers, ssh2-enum-algos, ssl-cert),
                         testssl.sh (--jsonfile / --csvfile), SSLyze (--json_out),
                         ssh-audit (-j)
                         -> the same lines the appliance writes when it reads the
                            service itself (inventory/collectors/network.py), so an
                            upload and a live reading give the same findings
  container images       "docker save" archives -> their crypto config files, certificates, keys
                         (algorithm and size only) and crypto library packages
  vulnerability scans    Tenable Nessus (.nessus, CSV), Qualys (scan / asset data XML, CSV)
                         -> only their crypto checks, and only what the tool saw on the host
  CBOM                   CycloneDX 1.6 with cryptoProperties (AgileSec, IBM sonar-cryptography,
                         cbomkit ...) -> each algorithm, certificate, key and protocol
  cloud key exports      AWS (kms describe-key, acm describe-certificate,
                         elbv2 describe-ssl-policies), Azure (az keyvault key
                         list/show), GCP (gcloud kms keys list --format=json)

to_evidence() returns the text, or "" when the file is none of these (it is then
read as before). Nothing here judges: the scanner does.
"""
import base64
import csv
import io
import json
import re
from typing import Dict, List, Optional

_KEY_EXT = (".pem", ".crt", ".cer", ".der", ".key", ".pub", ".p12", ".pfx", ".jks", ".keystore", ".p7b", ".csr")
_SSL_VERSIONS = {"SSLv2": "SSLv2", "SSLv3": "SSLv3", "TLS1": "TLSv1.0", "TLS1_1": "TLSv1.1", "TLS1_2": "TLSv1.2",
                 "TLS1_3": "TLSv1.3", "TLSv1.0": "TLSv1.0", "TLSv1.1": "TLSv1.1", "TLSv1.2": "TLSv1.2", "TLSv1.3": "TLSv1.3",
                 "ssl_2_0": "SSLv2", "ssl_3_0": "SSLv3", "tls_1_0": "TLSv1.0", "tls_1_1": "TLSv1.1", "tls_1_2": "TLSv1.2",
                 "tls_1_3": "TLSv1.3"}
_ORDER = ["TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1.0", "SSLv3", "SSLv2"]
_CURVES = {"secp256r1": "P-256", "prime256v1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521", "x25519": "X25519",
           "x448": "X448"}


def _group(name: str) -> str:
    n = (name or "").strip()
    n = re.sub(r"^ecdh_", "", n, flags=re.I)              # nmap's kex_info: "ecdh_x25519"
    return _CURVES.get(n.lower(), n)


def _tls13_name(n: str) -> str:
    return n.replace("TLS_AKE_WITH_", "TLS_")              # nmap's TLS 1.3 names


# ── Building the probe's result shapes from a report ──────────────────────────

def _tls_result(host: str, port) -> "object":
    from src.backend.inventory.probes.tls import TlsResult
    return TlsResult(host=host or "", port=int(port or 0))


def _ssh_result(host: str, port) -> "object":
    from src.backend.inventory.probes.ssh import SshResult
    return SshResult(host=host or "", port=int(port or 0))


def _sort_versions(r) -> None:
    r.versions = sorted(dict.fromkeys(r.versions), key=lambda v: _ORDER.index(v) if v in _ORDER else 9)


def _pem_chain(pems: List[str]) -> List[bytes]:
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding
    out = []
    for p in pems:
        try:
            for c in x509.load_pem_x509_certificates(p.encode()):
                out.append(c.public_bytes(Encoding.DER))
        except Exception:
            continue
    return out


# nmap ------------------------------------------------------------------------

def _from_nmap(text: str) -> List[tuple]:
    import xml.etree.ElementTree as ET
    root = ET.fromstring(text)
    out = []
    for host in root.iter("host"):
        addr = next((a.get("addr") for a in host.iter("address") if a.get("addrtype") in ("ipv4", "ipv6")), "")
        name = next((h.get("name") for h in host.iter("hostname")), "") or addr
        for port in host.iter("port"):
            scripts = {s.get("id"): s.get("output") or "" for s in port.iter("script")}
            out += _nmap_port(name, port.get("portid"), scripts)
    return out


def _from_nmap_text(text: str) -> List[tuple]:
    """nmap's normal output (-oN, or the screen): the same scripts, each line under
    "| " / "|_". Read as the XML's script output, so ecdh_x25519 is X25519 here too
    (the plain-text scanner saw only "ECDHE")."""
    out, name, pid, scripts, current = [], "", "", {}, None

    def flush():
        if pid and scripts:
            out.extend(_nmap_port(name, pid, dict(scripts)))

    for line in text.splitlines():
        m = re.match(r"^Nmap scan report for (\S+)(?: \(([^)]+)\))?", line)
        if m:
            flush()
            name, pid, scripts, current = m.group(1), "", {}, None
            continue
        m = re.match(r"^(\d+)/(?:tcp|udp)\s+open", line)
        if m:
            flush()
            pid, scripts, current = m.group(1), {}, None
            continue
        if line.startswith("|"):
            body = line[2:] if line[1:2] in (" ", "_") else line[1:]
            m = re.match(r"^([\w-]+):\s*(.*)$", body) if not body.startswith(" ") else None
            if m and m.group(1) in ("ssl-enum-ciphers", "ssl-cert", "ssh2-enum-algos", "ssh-hostkey"):
                current = m.group(1)
                scripts[current] = (m.group(2) + "\n") if m.group(2) else ""
            elif current:
                scripts[current] += body + "\n"
        else:
            current = None
    flush()
    return out


def _nmap_port(name: str, pid, scripts: Dict[str, str]) -> List[tuple]:
    out = []
    if "ssl-enum-ciphers" in scripts:
        r = _tls_result(name, pid)
        version = None
        for line in scripts["ssl-enum-ciphers"].splitlines():
            m = re.match(r"^\s{2}(SSLv[23]|TLSv1(?:\.\d)?):\s*$", line)
            if m:
                version = {"TLSv1": "TLSv1.0"}.get(m.group(1), m.group(1))
                r.versions.append(version)
                continue
            m = re.match(r"^\s+((?:TLS|SSL)_\w+)\s+\(([^)]*)\)", line)
            if m and version:
                suite = _tls13_name(m.group(1)) if version == "TLSv1.3" else m.group(1)
                r.suites.setdefault(version, []).append(suite)
                kex = m.group(2).strip()
                dh = re.match(r"dh (\d+)", kex)
                if dh:
                    r.dh_bits.append(int(dh.group(1)))
                elif not kex.startswith("rsa"):
                    (r.groups13 if version == "TLSv1.3" else r.groups12).append(_group(kex))
        r.groups13 = list(dict.fromkeys(r.groups13))
        r.groups12 = list(dict.fromkeys(r.groups12))
        r.dh_bits = sorted(set(r.dh_bits))
        r.notes.append("nmap does not test post-quantum key-exchange groups: a server offering ML-KEM shows only "
                       "its classical groups here. Read the server live, or upload a testssl.sh or SSLyze scan.")
        _sort_versions(r)
        out.append(("tls", r, scripts.get("ssl-cert", "")))
    if "ssh2-enum-algos" in scripts:
        r = _ssh_result(name, pid)
        lists = {"kex_algorithms": r.kex, "server_host_key_algorithms": r.host_key_algorithms,
                 "encryption_algorithms": r.ciphers, "mac_algorithms": r.macs}
        current = None
        for line in scripts["ssh2-enum-algos"].splitlines():
            m = re.match(r"^\s{2}(\w+):\s*\(\d+\)\s*$", line)
            if m:
                current = lists.get(m.group(1))
                continue
            if current is not None and line.strip():
                current.append(line.strip())
        for line in scripts.get("ssh-hostkey", "").splitlines():
            m = re.match(r"^\s*(\d+)\s+(\S+)\s+\((\w+)\)", line)
            if m:
                r.host_keys.append((m.group(3).upper().replace("ED25519", "Ed25519"), int(m.group(1)), m.group(2)))
        out.append(("ssh", r, ""))
    return out


# testssl.sh -------------------------------------------------------------------

def _from_testssl(entries: List[dict]) -> List[tuple]:
    by: Dict[tuple, object] = {}
    certs: Dict[tuple, List[str]] = {}
    certinfo: Dict[tuple, Dict[str, str]] = {}

    def res(e):
        key = (e.get("ip") or "", str(e.get("port") or ""))
        if key not in by:
            host = key[0].split("/")[0]
            by[key] = _tls_result(host, key[1] or 0)
        return key, by[key]

    for e in entries:
        i, f = str(e.get("id") or ""), str(e.get("finding") or "")
        key, r = res(e)
        if i in _SSL_VERSIONS and f.startswith(("offered", "vulnerable")):      # SSLv2: "vulnerable with 4 ciphers"
            r.versions.append(_SSL_VERSIONS[i])
        elif i in _SSL_VERSIONS and "not offered" in f:
            r.refused.append(_SSL_VERSIONS[i])
        m = re.match(r"cipher-(ssl2|ssl3|tls1|tls1_1|tls1_2|tls1_3)_x", i)
        if m:
            v = {"ssl2": "SSLv2", "ssl3": "SSLv3", "tls1": "TLSv1.0", "tls1_1": "TLSv1.1", "tls1_2": "TLSv1.2",
                 "tls1_3": "TLSv1.3"}[m.group(1)]
            iana = re.search(r"\b((?:TLS|SSL)_[A-Z0-9_]+)\s*$", f)
            parts = f.split()
            name = iana.group(1) if iana else (parts[2] if len(parts) > 2 else f)
            r.suites.setdefault(v, []).append(name)
            dh = re.search(r"\bDH (\d+)\b", f)
            if dh:
                r.dh_bits.append(int(dh.group(1)))
        if i == "FS_KEMs" and not f.lower().startswith("no "):
            r.groups13.extend(_group(x) for x in f.split())
        if i == "FS_ECDHE_curves":
            for x in f.split():
                (r.groups13 if "TLSv1.3" in r.versions else r.groups12).append(_group(x))
        if i == "DH_groups":
            dh = re.search(r"(\d{3,5}) bits", f)
            if dh:
                r.dh_bits.append(int(dh.group(1)))
        if i.startswith("cert ") or i == "cert":
            certs.setdefault(key, []).append(f.replace("\\n", "\n"))           # the CSV writes "\n"
        if i == "cert_keySize" and key not in certinfo:
            certinfo[key] = {}
        if i in ("cert_keySize", "cert_signatureAlgorithm"):
            certinfo.setdefault(key, {})[i] = f
        if i.startswith("cipherorder_") or i == "cipher_negotiated":
            v = {"cipherorder_TLSv1_3": "TLSv1.3", "cipherorder_TLSv1.3": "TLSv1.3", "cipherorder_TLSv1_2": "TLSv1.2",
                 "cipherorder_TLSv1.2": "TLSv1.2", "cipherorder_TLSv1_1": "TLSv1.1", "cipherorder_TLSv1": "TLSv1.0",
                 "cipherorder_SSLv3": "SSLv3"}.get(i)
            for name in re.findall(r"\b(?:TLS_[A-Z0-9_]+|[A-Z0-9]+(?:-[A-Z0-9]+)+)\b", f):
                ver = v or ("TLSv1.3" if name.startswith("TLS_") else "TLSv1.2")
                r.suites.setdefault(ver, []).append(name)
            g = re.search(r"\(([A-Za-z0-9_]+)\)\s*$", f)                    # "..., 253 bit ECDH (X25519)"
            if i == "cipher_negotiated" and g:
                r.groups13.append(_group(g.group(1)))
    out = []
    for key, r in by.items():
        if not (r.versions or r.suites):
            continue
        r.groups13 = list(dict.fromkeys(r.groups13))
        r.groups12 = [g for g in dict.fromkeys(r.groups12)]
        r.dh_bits = sorted(set(r.dh_bits))
        for v in r.versions:
            r.suites.setdefault(v, [])
        for v in list(r.suites):
            r.suites[v] = list(dict.fromkeys(r.suites[v]))
        r.chains = [[d] for d in _pem_chain(certs.get(key, []))]
        _sort_versions(r)
        out.append(("tls", r, _cert_lines(certinfo.get(key) or {})))
    return out


def _cert_lines(info: Dict[str, str]) -> str:
    """testssl's "Server key size" / "Signature Algorithm" as the lines _doc_for reads
    when the report does not carry the certificate itself."""
    size, sig = info.get("cert_keySize", ""), info.get("cert_signatureAlgorithm", "")
    out = []
    m = re.match(r"\s*(RSA|EC|ECDSA|DSA)\D*(\d+)\s*bits", size, re.I)
    if m:
        out += [f"Public Key type: {'rsa' if m.group(1).upper() == 'RSA' else 'ec' if m.group(1).upper().startswith('EC') else 'dsa'}",
                f"Public Key bits: {m.group(2)}"]
    elif size.strip():
        out.append(f"Public Key type: {size.split()[0]}")
    if sig.strip():
        m = re.match(r"\s*SHA(\d+)\s+with\s+RSA(-PSS)?", sig, re.I)
        n = re.match(r"\s*ECDSA\s+with\s+SHA(\d+)", sig, re.I)
        out.append("Signature Algorithm: " + (
            ("rsassaPss (RSA-PSS)" if m.group(2) else f"sha{m.group(1)}WithRSAEncryption") if m else
            f"ecdsa-with-SHA{n.group(1)}" if n else sig.strip()))
    return "\n".join(out)


def _from_testssl_text(text: str) -> List[tuple]:
    """testssl.sh's screen / log output (--logfile, or copied from the terminal). Its lines
    say "SSLv2  not offered (OK)": read word by word, every "not offered" line was a
    finding for the thing it says is NOT there. Turned into the JSON's entries."""
    text = re.sub(r"\x1b\[[0-9;]*m", "", text)                        # colour codes in a raw log
    entries, host, port = [], "", ""
    m = re.search(r"-->>\s*([\w.:\[\]-]+?):(\d+)\s*\(([^)]*)\)\s*<<--", text)
    if m:
        host, port = (m.group(3) or m.group(1)), m.group(2)
    add = lambda i, f: entries.append({"id": i, "ip": host, "port": port, "finding": f})
    names = {"SSLv2": "SSLv2", "SSLv3": "SSLv3", "TLS 1": "TLS1", "TLS 1.1": "TLS1_1", "TLS 1.2": "TLS1_2",
             "TLS 1.3": "TLS1_3"}
    version = None
    for line in text.splitlines():
        m = re.match(r"^\s*(SSLv2|SSLv3|TLS 1(?:\.[123])?)\s{2,}(.*)$", line)
        if m:
            f = m.group(2).strip()
            add(names[m.group(1)], "not offered" if "not offered" in f else
                ("offered" if re.match(r"offered|supported|vulnerable", f) else f))
            continue
        m = re.match(r"^\s*(?:Elliptic curves offered|Supported groups offered|ECDH curves offered):\s*(.+)$", line)
        if m:
            add("FS_ECDHE_curves", m.group(1).strip())
            continue
        m = re.match(r"^\s*(?:KEMs offered|TLS 1\.3 KEMs offered|Post-quantum KEMs offered):?\s*(.+)$", line)
        if m:
            add("FS_KEMs", m.group(1).strip())
            continue
        m = re.match(r"^\s*Finite field group:?\s*(.+)$", line)
        if m:
            add("DH_groups", m.group(1).strip())
            continue
        m = re.match(r"^\s*Server key size\s+(.+)$", line)
        if m:
            add("cert_keySize", m.group(1).strip())
            continue
        m = re.match(r"^\s*Signature Algorithm\s+(.+)$", line)
        if m:
            add("cert_signatureAlgorithm", m.group(1).strip())
            continue
        m = re.match(r"^\s*Negotiated cipher\s+(.+)$", line)
        if m:
            add("cipher_negotiated", m.group(1).strip())
            continue
        m = re.match(r"^\s*FS is offered \(OK\)\s+(.+)$", line)
        if m:
            add("cipher_negotiated", m.group(1).strip())
            continue
        m = re.match(r"^\s*(SSLv[23]|TLSv1(?:\.[123])?)\s*(?:\(.*\))?\s*$", line)   # -E / -e: a version heading
        if m:
            version = {"TLSv1": "tls1", "TLSv1.1": "tls1_1", "TLSv1.2": "tls1_2", "TLSv1.3": "tls1_3",
                       "SSLv3": "ssl3", "SSLv2": "ssl2"}[m.group(1)]
            continue
        m = re.match(r"^\s*x[0-9a-f]{2,6}\s+\S+.*?\s((?:TLS|SSL)_[A-Z0-9_]+)\s*$", line)
        if m and version:
            add(f"cipher-{version}_x", line.strip())
    return _from_testssl(entries)


def _testssl_csv(text: str) -> List[dict]:
    rows = list(csv.DictReader(io.StringIO(text)))
    return [{"id": r.get("id"), "ip": r.get("fqdn/ip") or r.get("ip"), "port": r.get("port"), "finding": r.get("finding")}
            for r in rows]


# SSLyze -----------------------------------------------------------------------

def _from_sslyze(doc: dict) -> List[tuple]:
    out = []
    for s in doc.get("server_scan_results") or []:
        loc = s.get("server_location") or {}
        r = _tls_result(loc.get("hostname"), loc.get("port"))
        sr = s.get("scan_result") or {}
        for key, v in (("ssl_2_0", "SSLv2"), ("ssl_3_0", "SSLv3"), ("tls_1_0", "TLSv1.0"), ("tls_1_1", "TLSv1.1"),
                       ("tls_1_2", "TLSv1.2"), ("tls_1_3", "TLSv1.3")):
            res = ((sr.get(f"{key}_cipher_suites") or {}).get("result")) or {}
            acc = res.get("accepted_cipher_suites") or []
            if acc:
                r.versions.append(v)
                r.suites[v] = [a["cipher_suite"]["name"] for a in acc]
                for a in acc:
                    eph = a.get("ephemeral_key") or {}
                    if eph.get("type_name") == "DH" or eph.get("type") == "DH":
                        r.dh_bits.append(int(eph.get("size") or 0))
            elif res:
                r.refused.append(v)
        g = ((sr.get("supported_groups") or {}).get("result")) or {}
        r.groups13 = [_group(x) for x in (g.get("supported_post_quantum_groups") or [])] + \
                     [_group(x) for x in (g.get("supported_elliptic_curve_groups") or [])] + \
                     list(g.get("supported_finite_field_dh_groups") or [])
        ci = ((sr.get("certificate_info") or {}).get("result")) or {}
        for d in ci.get("certificate_deployments") or []:
            r.chains.append(_pem_chain([c.get("as_pem", "") for c in d.get("received_certificate_chain") or []]))
        r.dh_bits = sorted({b for b in r.dh_bits if b})
        _sort_versions(r)
        if r.versions:
            out.append(("tls", r, ""))
    return out


# ssh-audit --------------------------------------------------------------------

def _from_ssh_audit(doc: dict) -> List[tuple]:
    t = str(doc.get("target") or "")
    host, _, port = t.rpartition(":")
    r = _ssh_result(host or t, port if port.isdigit() else 22)
    r.banner = ((doc.get("banner") or {}).get("raw")) or ""
    r.kex = [k["algorithm"] for k in doc.get("kex") or []]
    r.host_key_algorithms = [k["algorithm"] for k in doc.get("key") or []]
    r.ciphers = [k["algorithm"] for k in doc.get("enc") or []]
    r.macs = [k["algorithm"] for k in doc.get("mac") or []]
    seen = set()
    for k in doc.get("key") or []:
        a, bits = k["algorithm"], k.get("keysize") or 0
        kind = "RSA" if a.startswith(("ssh-rsa", "rsa-")) else ("ECDSA" if "ecdsa" in a else ("Ed25519" if "ed25519" in a else ""))
        if kind and kind not in seen:
            seen.add(kind)
            r.host_keys.append((kind, int(bits), next((f.get("hash", "") for f in doc.get("fingerprints") or []
                                                       if kind.lower() in str(f.get("hostkey", "")).lower()), "")))
    return [("ssh", r, "")]


# ── Cloud key exports ─────────────────────────────────────────────────────────

_AWS_SPEC = re.compile(r"^(RSA|ECC_NIST_P|ECC_SECG_P|SYMMETRIC_DEFAULT|HMAC_|SM2|ML_DSA_|EC_prime|EC_secp)")


def _walk(o, path=""):
    if isinstance(o, dict):
        yield path, o
        for k, v in o.items():
            yield from _walk(v, f"{path}.{k}" if path else k)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from _walk(v, f"{path}[{i}]")


def _cloud_lines(doc) -> List[str]:
    lines: List[str] = []
    for _p, d in _walk(doc):
        name = d.get("KeyId") or d.get("Arn") or d.get("CertificateArn") or d.get("name") or d.get("kid") or d.get("Name") or ""
        name = str(name).rsplit("/", 1)[-1][:60]
        # AWS KMS
        if isinstance(d.get("KeySpec") or d.get("CustomerMasterKeySpec"), str):
            spec = d.get("KeySpec") or d.get("CustomerMasterKeySpec")
            lines.append(f"AWS KMS key {name}: {_spec_words(spec)} (KeySpec {spec}), used for {d.get('KeyUsage', '-')}")
            for alg in d.get("SigningAlgorithms") or []:
                lines.append(f"AWS KMS key {name} signing algorithm: {alg}")
            for alg in d.get("EncryptionAlgorithms") or []:
                lines.append(f"AWS KMS key {name} encryption algorithm: {alg}")
        # AWS ACM
        if isinstance(d.get("KeyAlgorithm"), str) and ("CertificateArn" in d or "DomainName" in d):
            lines.append(f"AWS ACM certificate {d.get('DomainName') or name}: key {_spec_words(d['KeyAlgorithm'])} "
                         f"({d['KeyAlgorithm']}), signed {d.get('SignatureAlgorithm', '-')}")
        # AWS ELB SSL policy
        if isinstance(d.get("SslProtocols"), list) and isinstance(d.get("Ciphers"), list):
            lines.append(f"AWS load balancer TLS policy {d.get('Name', name)}: tls_versions = "
                         + " ".join(v.replace("TLSv1.", "TLSv1.").replace("TLSv1", "TLSv1") for v in d["SslProtocols"]))
            for c in d["Ciphers"]:
                lines.append(f"TLS cipher suite: {c.get('Name') if isinstance(c, dict) else c}")
        # Azure Key Vault (az keyvault key show / list)
        key = d.get("key") if isinstance(d.get("key"), dict) else (d if "kty" in d else None)
        if key and isinstance(key.get("kty"), str):
            kid = str(key.get("kid") or d.get("kid") or name).rstrip("/").split("/keys/")[-1].split("/")[0][:60]
            size = key.get("keySize") or (len(base64.urlsafe_b64decode(key["n"] + "==")) * 8 if key.get("n") else "")
            crv = key.get("crv") or ""
            kty = key["kty"].replace("-HSM", "")
            what = f"RSA {size}-bit" if kty == "RSA" else (f"ECC {crv}" if kty == "EC" else kty)
            lines.append(f"Azure Key Vault key {kid}: {what} (kty {key['kty']})")
        # GCP Cloud KMS
        tmpl = d.get("versionTemplate") or {}
        if isinstance(tmpl, dict) and tmpl.get("algorithm"):
            lines.append(f"GCP Cloud KMS key {name}: {_gcp_words(tmpl['algorithm'])} (algorithm {tmpl['algorithm']}), "
                         f"purpose {d.get('purpose', '-')}")
        elif isinstance(d.get("algorithm"), str) and "cryptoKeyVersions" in str(d.get("name", "")):
            lines.append(f"GCP Cloud KMS key version {name}: {_gcp_words(d['algorithm'])} (algorithm {d['algorithm']})")
    return list(dict.fromkeys(lines))


def _spec_words(spec: str) -> str:
    s = spec.upper()
    m = re.match(r"(?:RSA[_-]?)(\d{4})", s)          # RSA_2048 (API), RSA-2048 (console)
    if m:
        return f"RSA {m.group(1)}-bit"
    m = re.search(r"P_?(\d{3})|PRIME(\d{3})V1|SECP(\d{3})", s)
    if m and ("ECC" in s or s.startswith("EC")):
        return f"ECC P-{next(g for g in m.groups() if g)}"
    if s.startswith("ML_DSA_"):
        return "ML-DSA-" + s.split("_")[-1]
    if s == "SYMMETRIC_DEFAULT":
        return "AES-256-GCM"
    if s.startswith("HMAC_"):
        return "HMAC-SHA-" + s.split("_")[-1]
    return spec


def _gcp_words(alg: str) -> str:
    a = alg.upper()
    m = re.search(r"RSA_(?:SIGN|DECRYPT)_\w*?_(\d{4})", a)
    if m:
        return f"RSA {m.group(1)}-bit"
    m = re.search(r"EC_SIGN_(P\d{3}|SECP256K1)", a)
    if m:
        return "ECC " + m.group(1).replace("P", "P-") if m.group(1).startswith("P") else "ECC secp256k1"
    if "ML_DSA" in a:
        return "ML-DSA-" + re.search(r"ML_DSA_(\d+)", a).group(1)
    if "SLH_DSA" in a:
        return "SLH-DSA"
    if "ML_KEM" in a:
        return "ML-KEM-" + re.search(r"ML_KEM_(\d+)", a).group(1)
    if a == "GOOGLE_SYMMETRIC_ENCRYPTION":
        return "AES-256-GCM"
    return alg


# ── Writing what was read ─────────────────────────────────────────────────────

# ── Vulnerability scanners: Tenable Nessus, Qualys ────────────────────────────
# Only their crypto checks are kept (ciphers, protocol versions, certificates, SSH,
# Diffie-Hellman, IKE), and of those only the scanner's own output: what it saw on
# the host. Its description and advice are about the check, not the host.

_CRYPTO_CHECK = re.compile(r"\b(?:SSL|TLS|SSH|ciphers?|certificates?|Diffie|DHE?|IKE|IPsec|crypt\w*|RC4|3DES|DES|SWEET32|"
                           r"POODLE|Logjam|FREAK|BEAST|DROWN|SLOTH|key exchange|MAC algorithms?|signature|hash\w*|"
                           r"X\.509|HTTPS|STARTTLS|Kerberos|NTLM|RDP)\b", re.I)
# Lines that say something is NOT there, and fingerprints (a hash OF a certificate is not a use of that hash).
_NOT_THERE = re.compile(r"\b(?:not (?:supported|enabled|offered|accepted|allowed|available)|is disabled|are disabled|"
                        r"protocol is disabled)\b|fingerprint|^\s*(?:[0-9A-F]{2}[: ]){8,}", re.I)


def _scanner_output(text: str) -> str:
    out = [ln.rstrip() for ln in (text or "").replace("\r", "").splitlines() if not _NOT_THERE.search(ln)]
    text = "\n".join(ln for ln in out if ln.strip()).strip()
    # The tools' own wording, as the scanner reads it (the scanner itself is not changed for them):
    # Nessus 83875 "Diffie-Hellman MODP size (bits) : 1024"; OpenSSL-internal suite names "TLS1_CK_DHE_..."
    text = re.sub(r"Diffie-Hellman MODP size \(bits\)\s*:\s*(\d{3,5})", r"Diffie-Hellman \1-bit", text)
    text = re.sub(r"\b(?:TLS1|SSL3)_CK_([A-Z0-9_]+)", r"TLS_\1", text)
    # Nessus 10863 "Algorithm: RSA Encryption" + "Key Length: 2048 bits"; Qualys 86002 "RSA Public Key (2048 bit)"
    m = re.search(r"Algorithm\s*:\s*RSA Encryption.*?Key Length\s*:\s*(\d{3,5}) bits", text, re.S | re.I)
    q = re.search(r"RSA Public Key\s*\(?(\d{3,5}) bit", text, re.I)
    bits = (m or q).group(1) if (m or q) else ""
    if bits:
        text += f"\n\nPublic Key Algorithm: rsaEncryption\n    Public-Key: ({bits} bit)"
    return text


def _scanner_doc(tool: str, filename: str, host: str, port: str, checks: List[tuple]) -> str:
    from src.backend.inventory import records as rec
    where = f"{host}:{port}" if port and port != "0" else host
    items = [rec.Item("protocol", title, f"{tool} check {cid}, {where}", output, comment=f"{tool} check {cid}: {title}")
             for cid, title, output in checks if output]
    if not items:
        return ""
    service = "ssh" if any(re.search(r"\bSSH\b", t) for _c, t, _o in checks) and not any(
        re.search(r"\b(?:SSL|TLS)\b", t) for _c, t, _o in checks) else "tls"
    doc = rec.Doc(filename=filename, header=[f"Read from an uploaded {tool} report ({filename}): {where}. Only its "
                                             f"crypto checks, as {tool} saw them on the host."],
                  items=items, asset={"service": service, "port": port or "", "exposure": "unknown", "name": host})
    return rec.doc_text(doc)


def _group_checks(rows) -> Dict[tuple, List[tuple]]:
    by: Dict[tuple, List[tuple]] = {}
    for host, port, cid, title, output in rows:
        if not _CRYPTO_CHECK.search(title or ""):
            continue
        out = _scanner_output(output)
        if out:
            by.setdefault((host, str(port or "")), []).append((cid, title, out))
    return by


def _from_nessus(body: str, filename: str) -> str:
    import xml.etree.ElementTree as ET
    root = ET.fromstring(body)
    rows = []
    for h in root.iter("ReportHost"):
        host = h.get("name") or ""
        for it in h.iter("ReportItem"):
            out = it.findtext("plugin_output") or ""
            rows.append((host, it.get("port"), it.get("pluginID"), it.get("pluginName") or "", out))
    return "\n\n\n".join(t for (host, port), checks in _group_checks(rows).items()
                         if (t := _scanner_doc("Nessus", filename, host, port, checks)))


def _from_qualys_xml(body: str, filename: str) -> str:
    import xml.etree.ElementTree as ET
    root = ET.fromstring(body)
    rows = []
    # Scan report: IP / (VULNS|INFOS|PRACTICES|SERVICES) / CAT port= / (VULN|INFO|PRACTICE) number= TITLE RESULT
    for ip in root.iter("IP"):
        host = ip.get("value") or (ip.text or "").strip()
        for cat in ip.iter("CAT"):
            for v in cat:
                if v.find("TITLE") is not None:
                    rows.append((host, cat.get("port") or "", v.get("number"), v.findtext("TITLE") or "",
                                 v.findtext("RESULT") or ""))
    # Asset data report: GLOSSARY gives each QID's title; HOST / VULN_INFO gives what was seen.
    titles = {d.get("id", "").replace("qid_", ""): d.findtext("TITLE") or "" for d in root.iter("VULN_DETAILS")}
    for h in root.iter("HOST"):
        host = h.findtext("IP") or h.findtext("DNS") or ""
        for v in h.iter("VULN_INFO"):
            q = v.find("QID")
            qid = (q.get("id") if q is not None and q.get("id") else (q.text if q is not None else "")) or ""
            qid = qid.replace("qid_", "")
            rows.append((host, v.findtext("PORT") or "", qid, titles.get(qid, ""), v.findtext("RESULT") or ""))
    return "\n\n\n".join(t for (host, port), checks in _group_checks(rows).items()
                         if (t := _scanner_doc("Qualys", filename, host, port, checks)))


def _from_scanner_csv(body: str, filename: str) -> str:
    """Nessus CSV (Host, Port, Plugin ID, Name, Plugin Output) or Qualys CSV (IP, Port, QID, Title, Results)."""
    start = body.find('"IP"') if body.find('"Host"') < 0 else body.find('"Host"')
    rd = csv.DictReader(io.StringIO(body[max(0, body.rfind("\n", 0, start) + 1 if start > 0 else 0):]))
    rows, tool = [], "Nessus"
    for r in rd:
        r = {(k or "").strip().lower(): v for k, v in r.items()}
        if "qid" in r:
            tool = "Qualys"
        rows.append((r.get("host") or r.get("ip") or "", r.get("port") or "", r.get("plugin id") or r.get("qid") or "",
                     r.get("name") or r.get("title") or "", r.get("plugin output") or r.get("results") or ""))
    return "\n\n\n".join(t for (host, port), checks in _group_checks(rows).items()
                         if (t := _scanner_doc(tool, filename, host, port, checks)))


# ── CycloneDX CBOM (1.6 cryptoProperties): AgileSec, IBM sonar-cryptography, cbomkit ...

def _from_cbom(doc: dict, filename: str) -> str:
    from src.backend.inventory import records as rec
    comps = [c for c in _walk_components(doc.get("components") or [])]
    by_ref = {c.get("bom-ref"): c for c in comps if c.get("bom-ref")}

    def alg(ref):
        c = by_ref.get(ref)
        if not c:
            return str(ref or "not stated")
        rcm = (c.get("cryptoProperties") or {}).get("relatedCryptoMaterialProperties")
        if rcm:                                             # a key: its algorithm, and its size when not in that name
            inner = alg(rcm.get("algorithmRef")) if rcm.get("algorithmRef") else (c.get("name") or "")
            return inner + (f" ({rcm['size']}-bit)" if rcm.get("size") and str(rcm["size"]) not in inner else "")
        a = (c.get("cryptoProperties") or {}).get("algorithmProperties") or {}
        name = c.get("name") or ""
        extra = [str(x) for x in (a.get("parameterSetIdentifier"), a.get("curve")) if x and str(x).lower() not in name.lower()]
        return " ".join([name] + extra)
    items = []
    for c in comps:
        cp = c.get("cryptoProperties") or {}
        kind, name = cp.get("assetType"), c.get("name") or ""
        where = "; ".join(o.get("location", "") for o in ((c.get("evidence") or {}).get("occurrences") or [])[:3]) \
            or "CBOM component " + str(c.get("bom-ref") or name)
        line = ""
        if kind == "algorithm":
            a = cp.get("algorithmProperties") or {}
            extra = " ".join(x for x in (a.get("parameterSetIdentifier"), a.get("curve"), a.get("mode"), a.get("padding"))
                             if x and str(x).lower() not in name.lower() and x != "unknown")
            line = f"CBOM algorithm {name}{(' ' + extra) if extra else ''} ({a.get('primitive') or 'primitive not stated'})"
            cb = "algorithm"
        elif kind == "certificate":
            p = cp.get("certificateProperties") or {}
            line = (f"CBOM certificate {p.get('subjectName') or name}: key {alg(p.get('subjectPublicKeyRef'))}, "
                    f"signed {alg(p.get('signatureAlgorithmRef'))}")
            cb = "certificate"
        elif kind == "related-crypto-material":
            p = cp.get("relatedCryptoMaterialProperties") or {}
            key = alg(p.get("algorithmRef")) if p.get("algorithmRef") else "algorithm not stated"
            size = f" ({p['size']}-bit)" if p.get("size") and str(p["size"]) not in key else ""
            line = f"CBOM {p.get('type') or 'key material'} {name}: {key}{size}"
            cb = "related-crypto-material"
        elif kind == "protocol":
            p = cp.get("protocolProperties") or {}
            t, v = (p.get("type") or name or "").lower(), p.get("version") or ""
            lines = [f"CBOM protocol {name}: " + (f"tls_versions = TLSv{v}" if t == "tls" and v else f"{t} {v}".strip())]
            lines += [f"TLS cipher suite: {s.get('name')}" for s in p.get("cipherSuites") or [] if s.get("name")]
            items.append(rec.Item("protocol", lines[0], where, "\n".join(lines), comment=f"CBOM: {where}"))
            continue
        if line:
            items.append(rec.Item(cb, line, where, line, comment=f"CBOM: {where}"))
    if not items:
        return ""
    return rec.doc_text(rec.Doc(filename=filename, header=[f"Read from an uploaded CycloneDX CBOM ({filename}): "
                                                           f"{len(items)} cryptographic asset(s). Judged here, not by the "
                                                           f"tool that wrote it."], items=items))


def _walk_components(comps):
    for c in comps:
        yield c
        yield from _walk_components(c.get("components") or [])


def _doc_for(kind: str, r, filename: str, tool: str, extra_cert: str = "") -> str:
    from src.backend.inventory import records as rec
    from src.backend.inventory.collectors import network
    items = network.tls_items(r) if kind == "tls" else network.ssh_items(r)
    where = f"{r.host}:{r.port}" if r.host else f"port {r.port}"
    doc = rec.Doc(filename=filename,
                  header=[f"Read from an uploaded {tool} report ({filename}): {where}"] + list(r.notes)
                  + ([f"{'nmap ssl-cert' if tool == 'nmap' else 'certificate in the report'}: "
                      f"{' / '.join(x.strip() for x in extra_cert.splitlines()[:6])}"] if extra_cert else []),
                  items=items, asset={"service": kind, "port": r.port, "exposure": "unknown", "name": where})
    text = rec.doc_text(doc)
    if extra_cert and not r.chains:
        lines = dict(re.findall(r"^(Public Key type|Public Key bits|Signature Algorithm):\s*(.+)$", extra_cert, re.M))
        if lines:
            kt, bits = lines.get("Public Key type", ""), lines.get("Public Key bits", "")
            key = (f"rsaEncryption\n    Public-Key: ({bits} bit)" if kt == "rsa" else
                   f"id-ecPublicKey (ECDSA, {bits} bit)" if kt in ("ec", "ecdsa") else f"{kt} ({bits} bit)" if bits else kt)
            text += (f"\n\n# @ certificate from {'nmap ssl-cert' if tool == 'nmap' else 'the ' + tool + ' report'}, "
                     f"port {r.port}\nCertificate:\n    Signature Algorithm: "
                     f"{lines.get('Signature Algorithm', '')}\n    Public Key Algorithm: {key}\n")
    return text


def _image_text(filename: str, data: bytes) -> str:
    """A container image saved with "docker save": its crypto files as the container sees them."""
    from src.backend.inventory import records as rec
    from src.backend.inventory.collectors.container import files_of_saved_image, image_docs
    image, files = files_of_saved_image(data)
    if files is None:
        return ""
    docs, notes = image_docs(files, image, filename, {"name": image}, "", "PQC")
    head = f"# Read from an uploaded container image ({filename}): {image}." + "".join(f"\n# {n}" for n in notes)
    return head + "\n\n\n" + "\n\n\n".join(rec.doc_text(d) for d in docs) if docs else ""


_SQL_KEY_HEAD = re.compile(r"^\s*\"?name\"?\s*[,\t ]\s*\"?algorithm_desc\"?\s*[,\t ]\s*\"?key_length\"?\s*$", re.I | re.M)


def _sql_key_rows(body: str) -> List[tuple]:
    """(table, name, algorithm_desc, key_length) from SQL Server's sys.symmetric_keys /
    sys.asymmetric_keys as sqlcmd or SSMS prints them: a fixed-width table under a dashed
    line, or comma / tab separated. The table comes from the query above the result
    when it is there, else from the algorithm (RSA_* is asymmetric)."""
    rows, lines, table = [], body.splitlines(), ""
    i = 0
    while i < len(lines):
        ln = lines[i]
        m = re.search(r"sys\.(symmetric|asymmetric)_keys", ln, re.I)
        if m:
            table = m.group(1).lower()
        if not _SQL_KEY_HEAD.match(ln):
            i += 1
            continue
        sep = "," if "," in ln else ("\t" if "\t" in ln else None)
        dash = lines[i + 1] if i + 1 < len(lines) else ""
        spans = [(mm.start(), mm.end()) for mm in re.finditer(r"-+", dash)] if re.fullmatch(r"[\s-]+", dash or "x") else []
        i += 2 if spans else 1
        while i < len(lines):
            row = lines[i]
            if not row.strip() or row.strip().startswith("(") or re.match(r"^\s*\d+>", row) or _SQL_KEY_HEAD.match(row):
                break
            if sep:
                cells = [c.strip().strip('"') for c in next(csv.reader([row], delimiter=sep))]
            elif len(spans) >= 3:
                cells = [row[a:(spans[k + 1][0] if k + 1 < len(spans) else len(row))].strip()
                         for k, (a, _) in enumerate(spans[:3])]
            else:
                cells = row.split()
                cells = [" ".join(cells[:-2]), cells[-2], cells[-1]] if len(cells) >= 3 else []
            if len(cells) >= 3 and cells[1]:
                alg = cells[1].upper()
                kind = table or ("asymmetric" if alg.startswith(("RSA_", "ECC_", "ECDSA")) else "symmetric")
                rows.append((kind, cells[0], alg, cells[2]))
            i += 1
    return rows


def _from_sqlserver_keys(body: str, filename: str) -> str:
    """An uploaded sqlcmd / SSMS listing of SQL Server keys, written as discovery writes
    them (collectors/mssql.py): the judged line says what the key IS, and its name goes
    in the comment only, so a key named "Legacy-DES-Key" is not read as DES."""
    from src.backend.inventory import records as rec
    from src.backend.inventory.collectors.mssql import _sym_name, _asym_name
    from src.backend.inventory.records import Doc, Item
    items = []
    for kind, name, alg, bits in _sql_key_rows(body):
        if kind == "asymmetric":
            items.append(Item("related-crypto-material", f"Asymmetric key {name}: {_asym_name(alg, bits)}",
                              "sys.asymmetric_keys",
                              f"asymmetric key (key hierarchy for encryption at rest): {_asym_name(alg, bits)}",
                              comment=f"sys.asymmetric_keys: {name}"))
        else:
            label = {"##MS_DATABASEMASTERKEY##": "Database master key",
                     "##MS_SERVICEMASTERKEY##": "Service master key"}.get(name.upper())
            kind_word = (label or "Symmetric key").lower()
            items.append(Item("related-crypto-material", f"{label or 'Symmetric key ' + name}: {_sym_name(alg, bits)}",
                              "sys.symmetric_keys", f"{kind_word} (encryption at rest): {_sym_name(alg, bits)}",
                              comment=f"sys.symmetric_keys: {name}"))
    if not items:
        return ""
    return rec.doc_text(Doc(filename=filename, header=[f"Read from an uploaded SQL Server key listing ({filename})."],
                            items=items))


def _key_text(filename: str, data: bytes) -> str:
    from src.backend.inventory import records as rec
    from src.backend.inventory.collectors.github import _key_items
    items = _key_items(filename, data)
    if not items:
        return ""
    return rec.doc_text(rec.Doc(filename=filename, header=[f"Read from an uploaded key or certificate file ({filename}). "
                                                           "A private key's algorithm and size only: the key is not kept."],
                                items=items))


def to_evidence(filename: str, data: bytes, text: str = "") -> str:
    """The upload as text the PQC scanner reads, or "" to read it as it is."""
    low = (filename or "").lower()
    try:
        if low.endswith(_KEY_EXT) or data.lstrip()[:30].startswith(b"-----BEGIN "):
            return _key_text(filename, data)
        if data[257:262] == b"ustar" or low.endswith((".tar", ".tar.gz", ".tgz")):
            return _image_text(filename, data)
        body = text or data.decode("utf-8", errors="ignore")
        head = body.lstrip()[:4000]
        parts: List[tuple] = []
        tool = ""
        if _SQL_KEY_HEAD.search(body[:200000]):
            converted = _from_sqlserver_keys(body, filename)
            if converted:
                return converted
        if "<NessusClientData_v2" in head:
            return _from_nessus(body, filename)
        if re.search(r"<(?:SCAN|ASSET_DATA_REPORT|SCAN_REPORT)\b", head) and ("<IP" in body or "<HOST>" in body):
            return _from_qualys_xml(body, filename)
        if re.search(r'^"?(?:Plugin ID|Host)"?,.*"?Plugin Output"?|^"?IP"?,.*"?QID"?', head, re.M | re.I):
            return _from_scanner_csv(body, filename)
        if head.startswith("{") and '"cryptoProperties"' in body[:2000000] and '"bomFormat"' in head:
            return _from_cbom(json.loads(body), filename)
        if re.search(r"testssl(?:\.sh)?\s+[\d.]+", head) and re.search(r"Testing protocols|-->>.*<<--", body[:20000]):
            parts, tool = _from_testssl_text(body), "testssl.sh"
        elif re.search(r"^Nmap scan report for ", body[:200000], re.M) and "| ssl-enum-ciphers:" in body or \
                re.search(r"^Nmap scan report for ", body[:200000], re.M) and "| ssh2-enum-algos:" in body:
            parts, tool = _from_nmap_text(body), "nmap"
        elif head.startswith("<?xml") and "<nmaprun" in head or head.startswith("<nmaprun"):
            parts, tool = _from_nmap(body), "nmap"
        elif head.startswith("[") and '"id"' in head and '"finding"' in head:
            parts, tool = _from_testssl(json.loads(body)), "testssl.sh"
        elif head.startswith("{") and '"scanResult"' in head and '"finding"' in head:
            doc = json.loads(body)                          # testssl --jsonfile-pretty
            entries = [dict(e, ip=s.get("ip") or s.get("targetHost"), port=s.get("port"))
                       for s in doc.get("scanResult") or [] for sect in s.values() if isinstance(sect, list) for e in sect]
            parts, tool = _from_testssl(entries), "testssl.sh"
        elif head.startswith('"id","fqdn/ip"') or head.startswith("id,fqdn/ip"):
            parts, tool = _from_testssl(_testssl_csv(body)), "testssl.sh"
        elif head.startswith("{") and '"server_scan_results"' in head:
            parts, tool = _from_sslyze(json.loads(body)), "SSLyze"
        elif head.startswith("{") and '"banner"' in body[:20000] and '"kex"' in body and '"enc"' in body:
            parts, tool = _from_ssh_audit(json.loads(body)), "ssh-audit"
        elif head.startswith(("{", "[")) and re.search(r'"(KeySpec|CustomerMasterKeySpec|KeyAlgorithm|SslProtocols|kty|'
                                                       r'versionTemplate|cryptoKeyVersions)"', body[:200000]):
            lines = _cloud_lines(json.loads(body))
            if lines:
                return (f"# Read from an uploaded cloud key or TLS export ({filename}).\n\n\n" + "\n\n\n".join(lines) + "\n")
            return ""
        if not parts:
            return ""
        return "\n\n\n".join(_doc_for(kind, r, filename, tool, extra) for kind, r, extra in parts)
    except Exception as exc:                                # an export the reader did not expect: read as before
        print(f"[PQC] {filename}: not converted ({type(exc).__name__}: {str(exc)[:120]})", flush=True)
        return ""
