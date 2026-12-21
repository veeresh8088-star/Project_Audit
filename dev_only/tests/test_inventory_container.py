"""Container images: uploaded ("docker save") and read from a registry (collectors/container.py).

Checked by hand on 2026-12-21 against a real Docker Registry 2 with an Alpine
image (OpenSSH, nginx with TLS) pushed to it, and the same image saved with
"docker save" and uploaded: both gave the same findings. Here the image is built
in the test and the registry is a small fake speaking the v2 API with token sign-in.
"""
import base64
import datetime
import gzip
import hashlib
import io
import json
import tarfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from src.backend.inventory import records as rec
from src.backend.inventory.collectors import CollectorError, container, for_source
from src.backend.vapt.pqc_evidence import to_evidence

NGINX_OLD = b"server {\n listen 443 ssl;\n ssl_protocols TLSv1 TLSv1.2;\n ssl_ciphers DES-CBC3-SHA;\n}\n"
NGINX_NEW = b"server {\n listen 443 ssl;\n ssl_protocols TLSv1.3;\n ssl_ecdh_curve X25519MLKEM768:X25519;\n}\n"
APK = b"P:openssl\nV:3.5.4-r0\n\nP:libcrypto3\nV:3.5.4-r0\n\nP:busybox\nV:1.37.0-r0\n"


def _cert_and_key():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "app.example.test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(9)
         .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=9)).sign(k, hashes.SHA256()))
    return (c.public_bytes(serialization.Encoding.PEM),
            k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


def _layer(files: dict, gz=False) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    raw = buf.getvalue()
    return gzip.compress(raw) if gz else raw


def _layers():
    crt, key = _cert_and_key()
    base = {"lib/apk/db/installed": APK, "etc/nginx/http.d/tls.conf": NGINX_OLD, "etc/old/secret.pem": crt,
            "etc/ssl/certs/ca-certificates.crt": crt, "etc/apk/keys/alpine.rsa.pub": b"-----BEGIN PUBLIC KEY-----\n"}
    top = {"etc/nginx/http.d/tls.conf": NGINX_NEW, "etc/old/.wh.secret.pem": b"", "etc/app/tls/app.crt": crt,
           "etc/app/tls/app.key": key}
    return _layer(base), _layer(top), key


def _saved_image() -> bytes:
    l1, l2, _key = _layers()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, data in (("l1/layer.tar", l1), ("l2/layer.tar", l2),
                           ("manifest.json", json.dumps([{"RepoTags": ["bank/app:2.1"], "Layers": ["l1/layer.tar",
                                                                                                    "l2/layer.tar"]}]).encode())):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _check(text):
    v = {x["name"]: x["status"] for x in rec.judge("img.conf", text)}
    # The top layer's nginx settings, not the base layer's (replaced); the deleted file is gone.
    assert v.get("TLS 1.0") is None and "3DES / Triple DES" not in v, v
    assert v["X25519MLKEM768"] == "SAFE" or any("MLKEM" in k for k in v), v
    assert "CN=app.example.test" in text and "secret.pem" not in text
    # Not the CA store, not the package-signing keys; a private key only as algorithm and size.
    assert "ca-certificates.crt" not in text and "apk/keys" not in text
    assert "PRIVATE KEY-----" not in text and "private key: RSA 2048" in text and "BEGIN" not in text
    assert "crypto library: openssl 3.5.4-r0" in text and "busybox" not in text


def test_an_uploaded_docker_save_image_is_read_as_the_container_sees_it():
    text = to_evidence("bank-app.tar", _saved_image())
    _check(text)
    assert "bank/app:2.1" in text


def test_an_archive_that_is_not_an_image_is_left_alone():
    assert to_evidence("backup.tar", _layer({"etc/motd": b"hello"})) == ""


# ── A registry ────────────────────────────────────────────────────────────────

class _Reg(BaseHTTPRequestHandler):
    blobs, manifest, seen = {}, {}, []

    def log_message(self, *a):
        pass

    def _send(self, code, body=b"", ctype="application/json", headers=None):
        body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.seen.append(self.path)
        port = self.server.server_address[1]
        if self.path.startswith("/token"):
            auth = self.headers.get("Authorization") or ""
            if auth and base64.b64decode(auth.split()[1]) != b"puller:right":
                return self._send(401, {"errors": [{"code": "UNAUTHORIZED"}]})
            return self._send(200, {"token": "t0k"})
        if self.headers.get("Authorization") != "Bearer t0k":
            return self._send(401, {"errors": []}, headers={
                "WWW-Authenticate": f'Bearer realm="http://127.0.0.1:{port}/token",service="reg"'})
        if self.path == "/v2/":
            return self._send(200, {})
        if self.path.startswith("/v2/_catalog"):
            return self._send(200, {"repositories": ["bank/app"]})
        if self.path == "/v2/bank/app/tags/list":
            return self._send(200, {"name": "bank/app", "tags": ["2.0", "2.1"]})
        if self.path == "/v2/bank/app/manifests/2.1":
            return self._send(200, self.manifest, "application/vnd.docker.distribution.manifest.v2+json")
        for digest, data in self.blobs.items():
            if self.path == f"/v2/bank/app/blobs/{digest}":
                return self._send(200, data, "application/octet-stream")
        self._send(404, {"errors": [{"code": "MANIFEST_UNKNOWN"}]})


@pytest.fixture
def registry():
    l1, l2, _key = _layers()
    blobs = {}
    layers = []
    for data in (gzip.compress(l1), gzip.compress(l2)):
        d = "sha256:" + hashlib.sha256(data).hexdigest()
        blobs[d] = data
        layers.append({"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", "digest": d, "size": len(data)})
    _Reg.blobs, _Reg.seen = blobs, []
    _Reg.manifest = {"schemaVersion": 2, "layers": layers, "config": {"digest": "sha256:0", "size": 2}}
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Reg)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def _asset(url, **kw):
    a = {"id": 7, "name": "harbor", "type": "container_registry", "url": url, "username": "puller", "details": {}}
    a.update(kw)
    return a


@pytest.mark.asset_network
def test_a_registry_is_read_with_a_pull_login(registry):
    assert "bank/app:2.1" in container.test_connection(_asset(registry), "right")       # newest tag, no "latest"
    out = container.collect(_asset(registry), "right", "PQC", lambda p, s: None)
    _check("\n".join(rec.doc_text(d) for d in out.docs))
    assert out.meta["images"] == ["bank/app:2.1"]
    assert all(p.startswith(("/v2/", "/token")) for p in _Reg.seen)                     # only reads


@pytest.mark.asset_network
def test_a_named_image_and_a_wrong_password(registry):
    with pytest.raises(CollectorError) as e:
        container.test_connection(_asset(registry, path="bank/app:9.9"), "right")
    assert e.value.step == "target"
    with pytest.raises(CollectorError) as e:
        container.test_connection(_asset(registry), "wrong")
    assert e.value.step == "login"


def test_a_registry_is_read_without_a_login_when_public():
    r = for_source("container_registry")
    assert r.login is container and r._signs_in({"username": ""}, "")
