"""Cloud accounts read through their APIs (collectors/cloud.py): AWS, Azure, Google Cloud.

A local HTTP server answers as each cloud's API does. Checked by hand on
2026-12-21: AWS against moto 5.2.7 (a simulator), and the AWS Signature V4 this
module writes compared with botocore's on the same requests (identical). Azure
and Google Cloud were not reached for real: their answers here follow their
REST references.
"""
import base64
import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from src.backend.inventory import records as rec
from src.backend.inventory.collectors import CollectorError, cloud, for_source

pytestmark = pytest.mark.asset_network


def _rsa_n(bits):
    from cryptography.hazmat.primitives.asymmetric import rsa
    n = rsa.generate_private_key(public_exponent=65537, key_size=bits).public_key().public_numbers().n
    return base64.urlsafe_b64encode(n.to_bytes(bits // 8, "big")).rstrip(b"=").decode()


def _cert_der():
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    k = ec.generate_private_key(ec.SECP384R1())
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pay.example.test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(3)
         .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=30)).sign(k, hashes.SHA256()))
    return c.public_bytes(serialization.Encoding.DER), c.public_bytes(serialization.Encoding.PEM).decode()


ELB = "http://elasticloadbalancing.amazonaws.com/doc/2015-12-01/"


def _xml(action, inner):
    return (f'<{action}Response xmlns="{ELB}"><{action}Result>{inner}</{action}Result></{action}Response>').encode()


class _Cloud(BaseHTTPRequestHandler):
    routes = {}
    seen = []

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json"):
        body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.seen.append((self.path, {k.lower(): v for k, v in self.headers.items()}, data))
        target = self.headers.get("X-Amz-Target")
        if target or "Action=" in data.decode(errors="replace"):
            auth = self.headers.get("Authorization") or ""
            if "Credential=AKIAWRONG/" in auth:
                return self._send(403, b"<ErrorResponse><Error><Code>InvalidClientTokenId</Code></Error></ErrorResponse>",
                                  "text/xml")
            key = target or dict(urllib.parse.parse_qsl(data.decode()))["Action"]
            got = self.routes.get(key)
            if callable(got):
                got = got(data)
            if got is None:
                return self._send(400, {"__type": "UnknownOperation"})
            if isinstance(got, bytes):
                return self._send(200, got, "text/xml")
            return self._send(200, got)
        form = dict(urllib.parse.parse_qsl(data.decode()))
        if self.path.endswith("/token"):
            if form.get("client_secret") == "wrong":
                return self._send(401, {"error": "invalid_client", "error_description": "AADSTS7000215"})
            return self._send(200, {"access_token": "tok-" + (form.get("scope") or "gcp"), "expires_in": 3600})
        self._send(404, {})

    def do_GET(self):
        self.seen.append((self.path, dict(self.headers), b""))
        path = self.path.split("?")[0]
        for prefix, body in self.routes.items():
            if prefix.startswith("/") and path == prefix:
                return self._send(200, body)
        self._send(404, {"error": {"code": "NotFound"}})


@pytest.fixture
def fake_cloud(monkeypatch):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Cloud)
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    _Cloud.routes, _Cloud.seen = {}, []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setattr(cloud, "AWS_ENDPOINT", base)
    monkeypatch.setattr(cloud, "AZURE_LOGIN", base)
    monkeypatch.setattr(cloud, "AZURE_ARM", base + "/arm")
    monkeypatch.setattr(cloud, "AZURE_VAULT_URL", base + "/vault/{name}")
    monkeypatch.setattr(cloud, "GCP_KMS", base + "/kms/v1")
    monkeypatch.setattr(cloud, "GCP_COMPUTE", base + "/compute/v1")
    yield base, _Cloud.routes, _Cloud.seen
    srv.shutdown()


def _found(out):
    return " | ".join(f"{r['status']} {r['what']}" for d in out.docs for r in rec.records_for(d))


def test_cloud_types_have_a_reader_and_other_cloud_has_none():
    for code in ("aws", "azure", "gcp"):
        assert for_source(code) is cloud
    assert for_source("other_cloud") is None


# ── AWS ───────────────────────────────────────────────────────────────────────

def _aws_routes(routes):
    routes.update({
        "GetCallerIdentity": b'<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">'
                             b'<GetCallerIdentityResult><Account>123456789012</Account></GetCallerIdentityResult>'
                             b'</GetCallerIdentityResponse>',
        "TrentService.ListKeys": {"Keys": [{"KeyId": "k-rsa"}, {"KeyId": "k-aes"}, {"KeyId": "k-mldsa"}],
                                  "Truncated": False},
        "CertificateManager.ListCertificates": {"CertificateSummaryList": [{"CertificateArn": "arn:aws:acm:x:1:certificate/c1"}]},
        "CertificateManager.DescribeCertificate": {"Certificate": {
            "CertificateArn": "arn:aws:acm:x:1:certificate/c1", "DomainName": "shop.example.test",
            "KeyAlgorithm": "RSA-2048", "SignatureAlgorithm": "SHA256WITHRSA"}},
        "DescribeLoadBalancers": _xml("DescribeLoadBalancers",
                                      "<LoadBalancers><member><LoadBalancerArn>arn:lb/1</LoadBalancerArn>"
                                      "<LoadBalancerName>shop-alb</LoadBalancerName><Scheme>internet-facing</Scheme>"
                                      "</member></LoadBalancers>"),
        "DescribeListeners": _xml("DescribeListeners",
                                  "<Listeners><member><Protocol>HTTPS</Protocol><Port>443</Port>"
                                  "<SslPolicy>ELBSecurityPolicy-2016-08</SslPolicy></member>"
                                  "<member><Protocol>HTTP</Protocol><Port>80</Port></member></Listeners>"),
        "DescribeSSLPolicies": _xml("DescribeSSLPolicies",
                                    "<SslPolicies><member><Name>ELBSecurityPolicy-2016-08</Name><SslProtocols>"
                                    "<member>TLSv1</member><member>TLSv1.2</member></SslProtocols><Ciphers>"
                                    "<member><Name>ECDHE-RSA-AES128-GCM-SHA256</Name><Priority>1</Priority></member>"
                                    "<member><Name>AES128-SHA</Name><Priority>2</Priority></member></Ciphers></member>"
                                    "</SslPolicies>"),
    })
    keys = {"k-rsa": {"KeyId": "k-rsa", "KeySpec": "RSA_2048", "KeyUsage": "SIGN_VERIFY", "KeyState": "Enabled"},
            "k-aes": {"KeyId": "k-aes", "KeySpec": "SYMMETRIC_DEFAULT", "KeyUsage": "ENCRYPT_DECRYPT", "KeyState": "Enabled"},
            "k-mldsa": {"KeyId": "k-mldsa", "KeySpec": "ML_DSA_65", "KeyUsage": "SIGN_VERIFY", "KeyState": "Enabled"}}
    routes["TrentService.DescribeKey"] = lambda data: {"KeyMetadata": keys[json.loads(data)["KeyId"]]}


def test_aws_keys_certificates_and_load_balancers_are_judged(fake_cloud):
    base, routes, seen = fake_cloud
    _aws_routes(routes)
    asset = {"id": 1, "name": "aws-prod", "type": "aws", "username": "AKIALAB", "details": {"region": "ap-south-1"}}
    assert "123456789012" in cloud.test_connection(asset, "secret")
    out = cloud.collect(asset, "secret", "PQC", lambda p, s: None)
    found = _found(out)
    for want in ("VULNERABLE AWS KMS key k-rsa: RSA 2048-bit", "SAFE AWS KMS key k-aes: AES-256-GCM",
                 "SAFE AWS KMS key k-mldsa: ML-DSA-65", "VULNERABLE AWS ACM certificate shop.example.test: key RSA 2048-bit",
                 "WEAK AWS load balancer TLS policy ELBSecurityPolicy-2016-08", "WEAK AWS load balancer shop-alb listener port 80"):
        assert want in found, found
    # Every request is signed (Signature V4) and none changes anything.
    for path, headers, body in seen:
        assert headers["authorization"].startswith("AWS4-HMAC-SHA256 Credential=AKIALAB/")
        name = headers.get("x-amz-target") or dict(urllib.parse.parse_qsl(body.decode())).get("Action", "")
        assert name.split(".")[-1].startswith(("List", "Describe", "Get")), name


def test_aws_wrong_key_is_the_sign_in(fake_cloud):
    _base, routes, _seen = fake_cloud
    _aws_routes(routes)
    with pytest.raises(CollectorError) as e:
        cloud.test_connection({"type": "aws", "username": "AKIAWRONG", "details": {}}, "x")
    assert e.value.step == "login" and "access key" in str(e.value)


def test_aws_pq_policy_is_named_with_its_hybrid_groups(fake_cloud):
    _base, routes, _seen = fake_cloud
    _aws_routes(routes)
    pq = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
    routes["TrentService.ListKeys"] = {"Keys": []}
    routes["CertificateManager.ListCertificates"] = {"CertificateSummaryList": []}
    routes["DescribeListeners"] = _xml("DescribeListeners", f"<Listeners><member><Protocol>HTTPS</Protocol><Port>443</Port>"
                                                            f"<SslPolicy>{pq}</SslPolicy></member></Listeners>")
    routes["DescribeSSLPolicies"] = _xml("DescribeSSLPolicies", f"<SslPolicies><member><Name>{pq}</Name><SslProtocols>"
                                                                f"<member>TLSv1.3</member></SslProtocols><Ciphers><member>"
                                                                f"<Name>TLS_AES_128_GCM_SHA256</Name></member></Ciphers>"
                                                                f"</member></SslPolicies>")
    out = cloud.collect({"id": 1, "name": "a", "type": "aws", "username": "AKIALAB", "details": {}}, "s", "PQC",
                        lambda p, s: None)
    assert f"SAFE AWS load balancer TLS policy {pq}: key exchange groups X25519MLKEM768" in _found(out)


# ── Azure ─────────────────────────────────────────────────────────────────────

def test_azure_key_vault_and_gateways_are_judged(fake_cloud):
    base, routes, seen = fake_cloud
    der, _pem = _cert_der()
    routes.update({
        "/arm/subscriptions/sub-1/resources": {"value": [{"name": "kv1", "type": "Microsoft.KeyVault/vaults"}]},
        "/vault/kv1/keys": {"value": [{"kid": f"{base}/vault/kv1/keys/signing"}]},
        "/vault/kv1/keys/signing": {"key": {"kid": f"{base}/vault/kv1/keys/signing/v1", "kty": "RSA-HSM",
                                            "n": _rsa_n(3072), "e": "AQAB"}},
        "/vault/kv1/certificates": {"value": [{"id": f"{base}/vault/kv1/certificates/pay"}]},
        "/vault/kv1/certificates/pay": {"cer": base64.b64encode(der).decode()},
        "/arm/subscriptions/sub-1/providers/Microsoft.Network/applicationGateways": {"value": [
            {"name": "gw1", "properties": {"sslPolicy": {"policyType": "Custom", "minProtocolVersion": "TLSv1_0",
                                                         "cipherSuites": ["TLS_RSA_WITH_3DES_EDE_CBC_SHA"]}}}]},
    })
    asset = {"id": 2, "name": "azure-prod", "type": "azure", "username": "client-1",
             "details": {"account": "sub-1", "tenant": "tenant-1"}}
    out = cloud.collect(asset, "secret", "PQC", lambda p, s: None)
    found = _found(out)
    for want in ("VULNERABLE Azure Key Vault kv1 key signing: RSA 3072-bit", "CN=pay.example.test",
                 "WEAK Azure Application Gateway gw1 TLS policy Custom: tls_versions = minimum TLSv1.0"):
        assert want in found, found
    assert "TLS_RSA_WITH_3DES_EDE_CBC_SHA" in found
    with pytest.raises(CollectorError) as e:
        cloud.collect(asset, "wrong", "PQC", lambda p, s: None)
    assert e.value.step == "login"


def test_azure_needs_its_tenant():
    with pytest.raises(CollectorError) as e:
        cloud.collect({"type": "azure", "username": "c", "details": {"account": "s"}}, "x", "PQC", lambda p, s: None)
    assert e.value.step == "target" and "tenant" in str(e.value)


# ── Google Cloud ──────────────────────────────────────────────────────────────

def _gcp_key(base):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                          serialization.NoEncryption()).decode()
    return json.dumps({"type": "service_account", "project_id": "proj-1", "client_email": "audit@proj-1.iam.test",
                       "private_key": pem, "token_uri": f"{base}/token"})


def test_gcp_kms_ssl_policies_and_certificates_are_judged(fake_cloud):
    base, routes, seen = fake_cloud
    _der, pem = _cert_der()
    routes.update({
        "/kms/v1/projects/proj-1/locations/global/keyRings": {"keyRings": [
            {"name": "projects/proj-1/locations/global/keyRings/r1"}]},
        "/kms/v1/projects/proj-1/locations/global/keyRings/r1/cryptoKeys": {"cryptoKeys": [
            {"name": "projects/proj-1/locations/global/keyRings/r1/cryptoKeys/sig", "purpose": "ASYMMETRIC_SIGN",
             "versionTemplate": {"algorithm": "EC_SIGN_P256_SHA256"}},
            {"name": "projects/proj-1/locations/global/keyRings/r1/cryptoKeys/data", "purpose": "ENCRYPT_DECRYPT",
             "versionTemplate": {"algorithm": "GOOGLE_SYMMETRIC_ENCRYPTION"}}]},
        "/compute/v1/projects/proj-1/global/sslPolicies": {"items": [
            {"name": "legacy", "minTlsVersion": "TLS_1_0", "profile": "COMPATIBLE",
             "enabledFeatures": ["TLS_RSA_WITH_AES_128_CBC_SHA"]}]},
        "/compute/v1/projects/proj-1/global/sslCertificates": {"items": [{"name": "pay", "certificate": pem}]},
    })
    asset = {"id": 3, "name": "gcp-prod", "type": "gcp", "details": {"account": "proj-1"}}
    out = cloud.collect(asset, _gcp_key(base), "PQC", lambda p, s: None)
    found = _found(out)
    for want in ("VULNERABLE GCP Cloud KMS key sig: ECC P-256", "SAFE GCP Cloud KMS key data: AES-256-GCM",
                 "WEAK GCP SSL policy legacy: tls_versions = minimum TLSv1.0", "pay.example.test"):
        assert want in found, found
    # The sign-in is a JWT signed with the service account's key, asking for read-only scope.
    token_body = next(b for p, h, b in seen if p.endswith("/token"))
    assertion = dict(urllib.parse.parse_qsl(token_body.decode()))["assertion"]
    claims = json.loads(base64.urlsafe_b64decode(assertion.split(".")[1] + "=="))
    assert claims["scope"].endswith("cloud-platform.read-only") and claims["iss"] == "audit@proj-1.iam.test"


def test_gcp_secret_must_be_a_json_key():
    with pytest.raises(CollectorError) as e:
        cloud.collect({"type": "gcp", "details": {"account": "p"}}, "not json", "PQC", lambda p, s: None)
    assert e.value.step == "login" and "JSON" in str(e.value)
