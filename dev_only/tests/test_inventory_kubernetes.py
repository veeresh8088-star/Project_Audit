"""Kubernetes clusters read through their API with a token (collectors/kubernetes.py).

No real cluster was available on 2026-12-21: the API here is a fake answering
in the shapes of the Kubernetes and cert-manager references. Secrets are listed
by name only (metadata), never read: the test fails if the reader asks for one.
"""
import base64
import datetime
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from src.backend.inventory import records as rec
from src.backend.inventory.collectors import CollectorError, for_source, kubernetes

pytestmark = pytest.mark.asset_network


def _ca_pem():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    k = ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "webhook-ca")])
    now = datetime.datetime.now(datetime.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(5)
         .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=9)).sign(k, hashes.SHA256()))
    return c.public_bytes(serialization.Encoding.PEM)


ROUTES = {
    "/version": {"gitVersion": "v1.31.2"},
    "/apis/networking.k8s.io/v1/ingresses": {"items": [
        {"metadata": {"namespace": "pay", "name": "web",
                      "annotations": {"nginx.ingress.kubernetes.io/ssl-ciphers": "ECDHE-RSA-AES128-SHA:DES-CBC3-SHA"}},
         "spec": {"tls": [{"hosts": ["pay.example.test"], "secretName": "pay-tls"}],
                  "rules": [{"host": "pay.example.test"}, {"host": "status.example.test"}]}}]},
    "/api/v1/configmaps": {"items": [
        {"metadata": {"namespace": "ingress-nginx", "name": "ingress-nginx-controller"},
         "data": {"ssl-protocols": "TLSv1 TLSv1.2 TLSv1.3", "ssl-ecdh-curve": "X25519MLKEM768:X25519"}},
        {"metadata": {"namespace": "pay", "name": "app-settings"}, "data": {"ssl-protocols": "SSLv3"}}]},
    "/apis/cert-manager.io/v1/certificates": {"items": [
        {"metadata": {"namespace": "pay", "name": "pay-cert"}, "spec": {"dnsNames": ["pay.example.test"]}},
        {"metadata": {"namespace": "pay", "name": "api-cert"},
         "spec": {"dnsNames": ["api.example.test"], "privateKey": {"algorithm": "ECDSA", "size": 384}}}]},
    "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations": {"items": [
        {"metadata": {"name": "policy"}, "webhooks": [{"clientConfig": {"caBundle": base64.b64encode(_ca_pem()).decode()}}]}]},
    "/apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations": {"items": []},
    "/apis/apiregistration.k8s.io/v1/apiservices": None,                                 # 403
    "/api/v1/secrets": {"items": [{"metadata": {"namespace": "pay", "name": "pay-tls"}}]},
}


class _K8s(BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        self.seen.append((self.path, self.headers.get("Accept") or ""))
        if self.headers.get("Authorization") != "Bearer good-token":
            return self._send(401, {"kind": "Status", "code": 401})
        path = self.path.split("?")[0]
        if path not in ROUTES:
            return self._send(404, {"kind": "Status", "code": 404})
        if ROUTES[path] is None:
            return self._send(403, {"kind": "Status", "code": 403})
        self._send(200, ROUTES[path])

    def _send(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def cluster():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _K8s)
    _K8s.seen = []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield {"id": 4, "name": "prod-k8s", "type": "kubernetes", "url": f"http://127.0.0.1:{srv.server_address[1]}",
           "details": {}}
    srv.shutdown()


def test_the_cluster_objects_are_judged(cluster):
    assert "Kubernetes v1.31.2" in kubernetes.test_connection(cluster, "good-token")
    out = kubernetes.collect(cluster, "good-token", "PQC", lambda p, s: None)
    text = "\n".join(rec.doc_text(d) for d in out.docs)
    v = {x["name"]: x["status"] for x in rec.judge("k8s.conf", text)}
    assert v["TLS 1.0"] == "WEAK" and v["3DES / Triple DES"] == "WEAK"
    assert any("MLKEM" in k for k in v), v
    assert "SSLv3" not in text                                                    # not the controller's config map
    found = " | ".join(f"{r['status']} {r['what']}" for d in out.docs for r in rec.records_for(d))
    assert "Ingress pay/web serves status.example.test without TLS" in found
    assert "cert-manager certificate pay/pay-cert (pay.example.test): key RSA 2048 (cert-manager's default)" in found
    assert "key ECC P-384" in found and "webhook-ca" in found
    assert any("1 TLS secret(s) (pay/pay-tls)" in n for n in out.notes)
    assert any("API services" in n for n in out.notes)                            # 403, said so


def test_secrets_are_listed_by_name_only(cluster):
    kubernetes.collect(cluster, "good-token", "PQC", lambda p, s: None)
    asks = [(p, a) for p, a in _K8s.seen if "/secrets" in p]
    assert asks and all("PartialObjectMetadataList" in a for _p, a in asks)


def test_a_wrong_token_is_the_sign_in(cluster):
    with pytest.raises(CollectorError) as e:
        kubernetes.test_connection(cluster, "bad")
    assert e.value.step == "login"


def test_the_cluster_type_reads_the_network_and_the_api():
    r = for_source("kubernetes")
    assert r.login is kubernetes
