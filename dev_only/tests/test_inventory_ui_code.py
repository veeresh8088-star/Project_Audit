"""Front-end (UI) code read by the GitHub reader: WebCrypto, crypto-js, node-forge, JSEncrypt, elliptic.

Each sample goes through code_scan and then the PQC scanner, as discovery does, so the
verdict a card would show is what is pinned here.
"""
from src.backend.inventory import records as rec
from src.backend.inventory.collectors import code_scan, github
from src.backend.inventory.records import Doc


def _verdicts(path, text):
    items = code_scan.scan(path, text)
    doc = Doc(filename="realtime_a1_web_source-code.txt", header=["# test"], items=items,
              asset={"category": "Source Code", "platform": "source-code", "exposure": "unknown", "name": "web"})
    return {(r["what"], r["status"], r["where"].rsplit(":", 1)[-1]) for r in rec.records_for(doc)}


def test_crypto_js_calls():
    got = _verdicts("web/src/login.js", (
        "import CryptoJS from 'crypto-js';\n"
        "export const h = (p) => CryptoJS.MD5(p).toString();\n"
        "const m = CryptoJS.HmacSHA1(msg, k);\n"
        "const e = CryptoJS.TripleDES.encrypt(t, k);\n"
        "const a = CryptoJS.AES.encrypt(t, k);\n"
        "const b = CryptoJS.AES.encrypt(t, k, {\n"
        "  mode: CryptoJS.mode.ECB });\n"
        "const r = CryptoJS.RC4.encrypt(t, k);\n"
        "const s = CryptoJS.SHA256(t);\n"))
    assert ("MD5 hash", "WEAK", "2") in got
    assert ("HMAC-SHA1 MAC", "WEAK", "3") in got
    assert ("3DES encryption", "WEAK", "4") in got
    assert ("AES encryption in CBC mode", "WEAK", "5") in got          # crypto-js's default mode
    assert any(w.startswith("AES encryption in ECB mode") and n == "6" for w, _, n in got)   # its own options only
    assert ("RC4 encryption", "WEAK", "8") in got
    assert not any(n == "9" for _, _, n in got)                          # SHA-256: nothing to report


def test_webcrypto_across_lines_and_in_one():
    got = _verdicts("web/src/keys.ts", (
        "export async function mk() {\n"
        "  return await window.crypto.subtle.generateKey(\n"
        "    {\n"
        "      name: 'RSA-OAEP',\n"
        "      modulusLength: 2048,\n"
        "      hash: 'SHA-256' },\n"
        "    true, ['encrypt', 'decrypt']);\n}\n"))
    assert got == {("RSA 2048 encryption for key transport", "VULNERABLE", "4")}
    got = _verdicts("web/src/sign.tsx", (
        "const k = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, true, ['sign']);\n"
        "const d = await crypto.subtle.generateKey({ name: \"ECDH\", namedCurve: \"P-256\" }, true, ['deriveKey']);\n"
        "const s = await crypto.subtle.importKey('raw', raw, 'AES-CBC', false, ['encrypt']);\n"
        "const g = { name: 'AES-GCM', length: 256 };\n"
        "const v = { name: 'RSASSA-PKCS1-v1_5', modulusLength: 1024, hash: 'SHA-1' };\n"
        "const x = { name: 'X25519' };\n"
        "const h1 = await crypto.subtle.digest('SHA-1', buf);\n"))
    assert ("ECDSA signature on P-384", "VULNERABLE", "1") in got
    assert ("ECDH key exchange on P-256", "VULNERABLE", "2") in got
    assert ("AES encryption in CBC mode", "WEAK", "3") in got
    assert ("RSA 1024 signature", "VULNERABLE", "5") in got
    assert ("SHA-1 hash", "WEAK", "5") in got
    assert ("X25519 key exchange", "VULNERABLE", "6") in got
    assert ("SHA-1 hash", "WEAK", "7") in got


def test_forge_jsencrypt_elliptic():
    got = _verdicts("web/src/forge.js", (
        "const forge = require('node-forge');\n"
        "const kp = forge.pki.rsa.generateKeyPair({bits: 1024, e: 0x10001});\n"
        "const md = forge.md.md5.create();\n"
        "const c = forge.cipher.createCipher('3DES-CBC', key);\n"
        "const enc = new JSEncrypt({ default_key_size: 2048 });\n"
        "const ec = new EC('secp256k1');\n"))
    assert ("RSA 1024 key pair", "VULNERABLE", "2") in got
    assert ("MD5 hash", "WEAK", "3") in got
    assert ("3DES encryption", "WEAK", "4") in got
    assert ("RSA 2048 encryption for key transport", "VULNERABLE", "5") in got
    assert any(w.startswith("ECC secp256k1") and n == "6" for w, _, n in got)


def test_ui_text_that_only_names_an_algorithm_is_not_a_finding():
    assert code_scan.scan("web/src/clean.jsx", (
        "const options = [{ name: 'DES', value: 1 }];\n"
        "const label = 'ECDSA';\n"
        "// CryptoJS.MD5 is bad\n"
        "const title = 'AES-CBC explained';\n")) == []


def test_more_crypto_libraries_are_recorded():
    libs = {i.what for i in github._libraries("requirements.txt", "djangorestframework-simplejwt==5.3.1\n")}
    libs |= {i.what for i in github._libraries("package.json",
                                                '{"dependencies": {"jsencrypt": "3.3.2", "sjcl": "1.0.8"}}')}
    assert libs == {"Crypto library djangorestframework-simplejwt 5.3.1", "Crypto library jsencrypt 3.3.2",
                    "Crypto library sjcl 1.0.8"}
