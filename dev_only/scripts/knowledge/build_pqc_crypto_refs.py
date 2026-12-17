# -*- coding: utf-8 -*-
"""Corrects the PQC scan's algorithm knowledge in place (src/backend/knowledge/):

  pqc_x509_oids.json
    * CWE: quantum-vulnerable algorithms cited CWE-1240 under an invented name
      ("Use of a Risk-Prone Cryptographic Algorithm in Quantum Computing
      Context"). MITRE's CWE-1240 is "Use of a Cryptographic Primitive with a
      Risky Implementation". They now cite CWE-327, MITRE's "Use of a Broken
      or Risky Cryptographic Algorithm"; an MD5 or SHA-1 signature algorithm
      cites CWE-328 "Use of Weak Hash"; an 80-bit binary curve CWE-326.
    * status: an MD5 / SHA-1 signature algorithm or an 80-bit binary curve is
      broken today, so WEAK (classically), not only quantum-VULNERABLE.
    * role: what the algorithm does -- "kex" (key establishment), "sig"
      (signatures) or "pk" (a public key that may do either).
    * the SLH-DSA SHAKE OIDs were one arc too high: id-slh-dsa-shake-128s is
      2.16.840.1.101.3.4.3.26 (FIPS 205 / NIST CSOR), not .27.
    * 1.2.840.10040.4.2 was labelled SHA224withDSA; dsa-with-sha224 is
      2.16.840.1.101.3.4.3.1, already listed. Removed.
    * P-224 gives 112 bits of security and is not "disallowed after 2023".
    * Falcon / FN-DSA is FIPS 206, still a draft, not "NIST IR 8413".

  iana_tls_ciphersuites.json
    * every TLS 1.3 suite (TLS_AES_128_GCM_SHA256 ...) was "VULNERABLE": a TLS
      1.3 suite names no key exchange (the groups do), and its cipher and hash
      are quantum-resistant. SAFE now.
    * status, severity and CWE are worked out from the suite's own parts: NULL,
      export, anonymous, RC4, RC2 and single DES are broken (WEAK, CRITICAL);
      3DES and IDEA are 64-bit block ciphers (SWEET32: WEAK, HIGH); a
      public-key key exchange (RSA, DH, DHE, ECDH, ECDHE, SRP, GOST, ECCPWD,
      or PSK combined with one) is quantum-VULNERABLE; a CBC suite with a
      quantum-resistant key exchange (plain PSK, Kerberos) is WEAK, LOW; the
      rest SAFE.

    python dev_only/scripts/knowledge/build_pqc_crypto_refs.py        (idempotent)
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
K = os.path.join(ROOT, "src", "backend", "knowledge")

# The four SHAKE parameter sets that were one arc too high, and the two that
# moved into their place (FIPS 205 sigAlgs 26..31).
_SHAKE_OIDS = {
    "2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
    "2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
    "2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
    "2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
    "2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
    "2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
}


def _oid_role(name, category):
    n, c = name.upper(), category.upper()
    if "KEY ENCAPSULATION" in c or "KYBER" in n or "ML-KEM" in n or "DIFFIE" in n or n in ("X25519", "X448") \
            or "MLKEM" in n:
        return "kex"
    if "SIGNATURE" in c or "WITH" in n or "PSS" in n or "ECDSA" in n or n in ("ED25519", "ED448") or "DSA" in n:
        return "sig"
    return "pk"


def fix_oids():
    path = os.path.join(K, "pqc_x509_oids.json")
    d = json.load(open(path, encoding="utf-8"))
    d.pop("1.2.840.10040.4.2", None)
    # SHAKE: rebuild the six entries at their FIPS 205 arcs; drop the stray .32.
    template = next((v for k, v in d.items() if "SHAKE" in v.get("name", "")), None)
    for k in [k for k, v in d.items() if "SLH-DSA-SHAKE" in v.get("name", "")]:
        d.pop(k)
    if template:
        for oid, name in _SHAKE_OIDS.items():
            e = dict(template)
            e.update(name=name, nist_ref=f"FIPS 205 -- {name}")
            d[oid] = e
    for oid, v in d.items():
        name = v.get("name", "")
        up = name.upper()
        if v.get("quantum_status") == "VULNERABLE":
            v["cwe"] = "CWE-327"
        if up.startswith(("MD5WITH", "SHA1WITH")):
            v.update(quantum_status="WEAK", cwe="CWE-328",
                     severity="CRITICAL" if up.startswith("MD5") else "HIGH")
        if up.startswith("SECT163"):
            v.update(quantum_status="WEAK", cwe="CWE-326", severity="CRITICAL",
                     nist_ref="80-bit binary curve: disallowed (NIST SP 800-131A Rev. 2)")
        if up.startswith("P-224"):
            v.update(severity="HIGH",
                     nist_ref="112-bit security; quantum-vulnerable (NIST IR 8547: deprecated after 2030, "
                              "disallowed after 2035)")
        if "FALCON" in up or "FN-DSA" in up:
            v.update(category="PQC Digital Signature (FN-DSA, FIPS 206 draft)", standard="FIPS 206 (draft)",
                     nist_ref=f"{name}: FIPS 206 is still a draft, not an approved standard")
        if v.get("quantum_status") == "SAFE":
            v["cwe"] = None
        v["role"] = _oid_role(name, v.get("category", ""))
    json.dump(d, open(path, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
    print(f"pqc_x509_oids.json: {len(d)} OIDs")


_PUBLIC_KEY_KEX = ("RSA", "DH", "DHE", "ECDH", "ECDHE", "SRP", "GOST", "ECCPWD")


def _suite(v):
    """(quantum_status, severity, cwe) from a suite's own parts."""
    name = v.get("name", "").upper()
    kex, bulk, ver = v.get("kex", ""), v.get("bulk", "").upper(), v.get("tls_version", "")
    if ver == "TLS1.3":
        return "SAFE", "INFO", None
    if bulk == "NULL" or "_NULL_" in name or name.endswith("_NULL"):
        return "WEAK", "CRITICAL", "CWE-319"
    if ver == "EXPORT" or "EXPORT" in name:
        return "WEAK", "CRITICAL", "CWE-327"
    if kex == "DH_ANON" or "_ANON_" in name:
        return "WEAK", "CRITICAL", "CWE-327"
    if bulk.startswith(("RC4", "RC2")) or bulk.startswith("DES-") or bulk == "DES-CBC":
        return "WEAK", "CRITICAL", "CWE-327"
    if bulk.startswith(("3DES", "IDEA")):
        return "WEAK", "HIGH", "CWE-327"
    public_key = kex in _PUBLIC_KEY_KEX or any(p in name for p in ("_DHE_PSK_", "_ECDHE_PSK_", "_RSA_PSK_"))
    if public_key:
        return "VULNERABLE", "HIGH", "CWE-327"
    if "CBC" in bulk or v.get("mac") == "MD5":
        return "WEAK", "LOW", "CWE-327"
    return "SAFE", "INFO", None


def fix_iana():
    path = os.path.join(K, "iana_tls_ciphersuites.json")
    d = json.load(open(path, encoding="utf-8"))
    for code, v in d.items():
        qs, sev, cwe = _suite(v)
        v.update(quantum_status=qs, severity=sev, cwe=cwe, role="kex")
        if v.get("tls_version") == "TLS1.3":
            v["kex"] = "negotiated by the TLS 1.3 groups"
    json.dump(d, open(path, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
    import collections
    print("iana_tls_ciphersuites.json:", dict(collections.Counter((v["quantum_status"], v["severity"]) for v in d.values())))


if __name__ == "__main__":
    fix_oids()
    fix_iana()
    sys.exit(0)
