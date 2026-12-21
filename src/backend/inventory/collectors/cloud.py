"""Cloud accounts, PQC profile: keys, certificates and load-balancer TLS policies. Read-only.

AWS   (access key ID + secret access key; the SecurityAudit or ReadOnlyAccess policy):
      KMS keys (KeySpec), ACM certificates (key and signature algorithm), Application /
      Network Load Balancer listeners and their TLS policies (versions, ciphers).
Azure (service principal: tenant, client ID, client secret; Reader + Key Vault Reader):
      Key Vault keys and certificates, Application Gateway TLS policies.
GCP   (service-account JSON key; Viewer or Cloud KMS Viewer + Compute Viewer):
      Cloud KMS keys, load-balancer SSL policies, SSL certificates.

Only list/describe calls are made, signed by this module (AWS Signature V4, OAuth2
client credentials, a JWT for Google): no cloud SDK is needed. Everything read is
written as the same lines an uploaded cloud export gives (vapt/pqc_evidence.py),
so the PQC scanner judges both alike.

AWS documents its post-quantum load-balancer policies (names with "PQ", e.g.
ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09) as offering SecP256r1MLKEM768,
SecP384r1MLKEM1024 and X25519MLKEM768 besides classical key exchange
(docs.aws.amazon.com elasticloadbalancing describe-ssl-policies, read 2026-12-21).
"""
import base64
import datetime
import hashlib
import hmac
import json
import re
import time
import urllib.parse
import xml.etree.ElementTree as ET
from typing import Dict, List, Optional

from src.backend.inventory import records as rec
from src.backend.inventory.records import Doc, Item
from .base import Collected, CollectorError, header

LOGIN_ADDS = ""
TIMEOUT = 20
MAX_ITEMS = 300

# Test servers replace these; a customer's cloud is always the public endpoint.
AWS_ENDPOINT: Optional[str] = None          # e.g. "http://127.0.0.1:5000" for every service
AZURE_LOGIN = "https://login.microsoftonline.com"
AZURE_ARM = "https://management.azure.com"
AZURE_VAULT_SCOPE = "https://vault.azure.net/.default"
AZURE_VAULT_URL = "https://{name}.vault.azure.net"
GCP_KMS = "https://cloudkms.googleapis.com/v1"
GCP_COMPUTE = "https://compute.googleapis.com/compute/v1"

PQ_GROUPS = "X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024"


def _session():
    import requests
    s = requests.Session()
    s.headers["User-Agent"] = "AISecurityAuditOps-discovery/1.0 (read-only)"
    return s


def _net_error(exc: Exception, where: str) -> CollectorError:
    return CollectorError(f"Cannot reach {where}: {exc}", "network",
                          "The appliance needs HTTPS (port 443) to the cloud's API endpoints; check the proxy and firewall.")


def _details(asset: dict) -> dict:
    return asset.get("details") or {}


def _regions(asset: dict, default: str) -> List[str]:
    got = [r.strip() for r in re.split(r"[,;\s]+", str(_details(asset).get("region") or "")) if r.strip()]
    return got or [default]


# ── AWS ───────────────────────────────────────────────────────────────────────

def _q(v: str) -> str:
    return urllib.parse.quote(str(v), safe="-_.~")


class _Aws:
    def __init__(self, key_id: str, secret: str):
        self.key_id, self.secret = key_id.strip(), secret.strip()
        self.s = _session()

    def _url(self, service: str, region: str) -> str:
        if AWS_ENDPOINT:
            return AWS_ENDPOINT.rstrip("/") + "/"
        return f"https://{service}.{region}.amazonaws.com/"

    def call(self, service: str, region: str, body: bytes, headers: Dict[str, str]):
        url = self._url(service, region)
        host = urllib.parse.urlsplit(url).netloc
        now = datetime.datetime.now(datetime.timezone.utc)
        amz, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
        h = {k.lower(): v for k, v in headers.items()}
        h.update({"host": host, "x-amz-date": amz})
        signed = ";".join(sorted(h))
        canonical = "\n".join(["POST", "/", "", "".join(f"{k}:{h[k].strip()}\n" for k in sorted(h)), signed,
                               hashlib.sha256(body).hexdigest()])
        scope = f"{day}/{region}/{service}/aws4_request"
        to_sign = "\n".join(["AWS4-HMAC-SHA256", amz, scope, hashlib.sha256(canonical.encode()).hexdigest()])
        k = ("AWS4" + self.secret).encode()
        for part in (day, region, service, "aws4_request"):
            k = hmac.new(k, part.encode(), hashlib.sha256).digest()
        sig = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
        h["authorization"] = f"AWS4-HMAC-SHA256 Credential={self.key_id}/{scope}, SignedHeaders={signed}, Signature={sig}"
        h.pop("host")
        try:
            r = self.s.post(url, data=body, headers=h, timeout=TIMEOUT)
        except Exception as exc:
            raise _net_error(exc, f"AWS {service} in {region}") from exc
        if r.status_code >= 400:
            raise _AwsError(r.status_code, r.text[:600])
        return r

    def json(self, service: str, region: str, target: str, payload: dict) -> dict:
        r = self.call(service, region, json.dumps(payload).encode(),
                      {"Content-Type": "application/x-amz-json-1.1", "X-Amz-Target": target})
        return r.json() if r.content else {}

    def query(self, service: str, region: str, action: str, version: str, params: dict) -> ET.Element:
        body = "&".join(f"{_q(k)}={_q(v)}" for k, v in [("Action", action), ("Version", version)] + list(params.items()))
        r = self.call(service, region, body.encode(),
                      {"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"})
        root = ET.fromstring(r.content)
        for el in root.iter():
            el.tag = el.tag.split("}", 1)[-1]
        return root


class _AwsError(Exception):
    def __init__(self, status: int, text: str):
        super().__init__(text)
        self.status, self.text = status, text
        m = re.search(r'"__type"\s*:\s*"(?:[^"#]*#)?([^"]+)"|<Code>([^<]+)</Code>', text)
        self.code = (m.group(1) or m.group(2)) if m else str(status)


def _aws_login_error(exc: "_AwsError") -> CollectorError:
    if exc.code in ("InvalidClientTokenId", "UnrecognizedClientException", "SignatureDoesNotMatch",
                    "IncompleteSignature", "InvalidSignatureException", "AuthFailure", "ExpiredToken"):
        return CollectorError("AWS rejected the access key ID or secret access key.", "login",
                              "Check both (the secret is shown only once, when the key is created). An inactive or "
                              "deleted key is rejected the same way.")
    return CollectorError(f"AWS refused the request: {exc.code}", "access",
                          "Attach the SecurityAudit (or ReadOnlyAccess) managed policy to this user or role.")


def _el_text(el: Optional[ET.Element], path: str) -> str:
    x = el.find(path) if el is not None else None
    return (x.text or "").strip() if x is not None and x.text else ""


def _aws_identity(aws: _Aws, region: str) -> str:
    try:
        root = aws.query("sts", region, "GetCallerIdentity", "2011-06-15", {})
    except _AwsError as exc:
        raise _aws_login_error(exc) from exc
    return _el_text(root, ".//Account")


def _aws_collect(asset: dict, secret: str, out: Collected, lines: List[tuple], progress) -> str:
    aws = _Aws(asset.get("username") or "", secret)
    regions = _regions(asset, "us-east-1")
    account = _aws_identity(aws, regions[0])
    want = str(_details(asset).get("account") or "").strip()
    if want and account and want != account:
        out.notes.append(f"The key belongs to account {account}, not {want}: account {account} was read.")
    denied = set()
    for i, region in enumerate(regions):
        base = 5 + int(85 * i / len(regions))
        progress(base, f"AWS {region}: KMS keys")
        try:
            keys, marker = [], None
            while len(keys) < MAX_ITEMS:
                page = aws.json("kms", region, "TrentService.ListKeys", {"Limit": 100, **({"Marker": marker} if marker else {})})
                keys += page.get("Keys") or []
                marker = page.get("NextMarker")
                if not page.get("Truncated"):
                    break
            for k in keys[:MAX_ITEMS]:
                meta = aws.json("kms", region, "TrentService.DescribeKey", {"KeyId": k["KeyId"]}).get("KeyMetadata") or {}
                if meta.get("KeyState") == "PendingDeletion":
                    continue
                for ln in _cloud_lines({"KeyMetadata": meta}):
                    lines.append(("key", ln, f"AWS KMS {region}"))
        except _AwsError as exc:
            if exc.status in (400, 403) and "AccessDenied" in exc.code:
                denied.add("kms:ListKeys / kms:DescribeKey")
            else:
                raise _aws_login_error(exc) from exc
        progress(base + 10, f"AWS {region}: ACM certificates")
        try:
            certs = aws.json("acm", region, "CertificateManager.ListCertificates",
                             {"MaxItems": 500, "Includes": {"keyTypes": [
                                 "RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096", "EC_prime256v1", "EC_secp384r1",
                                 "EC_secp521r1"]}}).get("CertificateSummaryList") or []
            for c in certs[:MAX_ITEMS]:
                d = aws.json("acm", region, "CertificateManager.DescribeCertificate",
                             {"CertificateArn": c["CertificateArn"]}).get("Certificate") or {}
                for ln in _cloud_lines({"Certificate": d}):
                    lines.append(("certificate", ln, f"AWS ACM {region}"))
        except _AwsError as exc:
            if "AccessDenied" in exc.code:
                denied.add("acm:ListCertificates / acm:DescribeCertificate")
            else:
                raise _aws_login_error(exc) from exc
        progress(base + 20, f"AWS {region}: load balancer TLS policies")
        try:
            _aws_elb(aws, region, lines)
        except _AwsError as exc:
            if "AccessDenied" in exc.code:
                denied.add("elasticloadbalancing:Describe*")
            else:
                raise _aws_login_error(exc) from exc
    if denied:
        out.notes.append("Not readable with this key: " + ", ".join(sorted(denied))
                         + ". Fix: attach the SecurityAudit managed policy.")
    out.notes.append("Read: KMS keys, ACM certificates, Application/Network Load Balancer listeners in "
                     + ", ".join(regions) + ". Not read: CloudFront, API Gateway, classic load balancers, IAM server "
                     "certificates (upload their exports).")
    return f"AWS account {account or want}"


def _aws_elb(aws: _Aws, region: str, lines: List[tuple]) -> None:
    v = "2015-12-01"
    root = aws.query("elasticloadbalancing", region, "DescribeLoadBalancers", v, {"PageSize": "400"})
    policies: Dict[str, List[str]] = {}
    for lb in root.iter("member"):
        arn, name = _el_text(lb, "LoadBalancerArn"), _el_text(lb, "LoadBalancerName")
        if not arn:
            continue
        scheme = _el_text(lb, "Scheme")
        lroot = aws.query("elasticloadbalancing", region, "DescribeListeners", v, {"LoadBalancerArn": arn})
        for ls in lroot.iter("member"):
            proto, pol, port = _el_text(ls, "Protocol"), _el_text(ls, "SslPolicy"), _el_text(ls, "Port")
            if not proto:
                continue
            where = f"load balancer {name} ({scheme or 'scheme ?'}), port {port}"
            if proto in ("HTTP", "TCP", "UDP", "TCP_UDP"):
                if proto == "HTTP":
                    lines.append(("plain", f"AWS load balancer {name} listener port {port}: HTTP without TLS", where))
                continue
            if pol:
                policies.setdefault(pol, []).append(where)
    if not policies:
        return
    params = {f"Names.member.{i + 1}": p for i, p in enumerate(sorted(policies))}
    proot = aws.query("elasticloadbalancing", region, "DescribeSSLPolicies", v, params)
    for p in proot.iter("member"):
        pname = _el_text(p, "Name")
        if not pname or pname not in policies:
            continue
        doc = {"Name": pname, "SslProtocols": [x.text for x in p.findall("SslProtocols/member") if x.text],
               "Ciphers": [{"Name": _el_text(c, "Name")} for c in p.findall("Ciphers/member")]}
        used = "; ".join(policies[pname][:5])
        for ln in _cloud_lines(doc):
            lines.append(("protocol", ln, f"AWS {region}: {used}"))
        if re.search(r"-PQ-", pname):
            lines.append(("protocol", f"AWS load balancer TLS policy {pname}: key exchange groups {PQ_GROUPS} "
                                      f"(hybrid post-quantum, as AWS documents for its PQ policies)",
                          f"AWS {region}: {used}"))


# ── Azure ─────────────────────────────────────────────────────────────────────

def _azure_token(s, tenant: str, client: str, secret: str, scope: str) -> str:
    try:
        r = s.post(f"{AZURE_LOGIN}/{tenant}/oauth2/v2.0/token", timeout=TIMEOUT,
                   data={"grant_type": "client_credentials", "client_id": client, "client_secret": secret,
                         "scope": scope})
    except Exception as exc:
        raise _net_error(exc, "Azure sign-in (login.microsoftonline.com)") from exc
    if r.status_code != 200:
        text = r.text[:400]
        if "AADSTS90002" in text or "AADSTS900023" in text:
            raise CollectorError("Azure does not know this tenant ID.", "target", "Check the tenant ID (a GUID).")
        if "AADSTS700016" in text:
            raise CollectorError("Azure does not know this client ID in the tenant.", "login",
                                 "Check the client (application) ID of the service principal.")
        raise CollectorError("Azure rejected the client ID or client secret.", "login",
                             "Check both; a client secret expires (Certificates & secrets in the app registration).")
    return r.json()["access_token"]


def _azure_get(s, url: str, token: str) -> dict:
    try:
        r = s.get(url, headers={"Authorization": f"Bearer {token}"}, timeout=TIMEOUT)
    except Exception as exc:
        raise _net_error(exc, url.split("/")[2]) from exc
    if r.status_code in (401, 403):
        raise _Denied(url)
    if r.status_code == 404:
        raise CollectorError("Azure does not know this subscription, or the service principal cannot see it.",
                             "target", "Check the subscription ID, and give the service principal the Reader role on it.")
    r.raise_for_status()
    return r.json()


class _Denied(Exception):
    pass


def _azure_list(s, url: str, token: str) -> List[dict]:
    out = []
    while url and len(out) < MAX_ITEMS:
        page = _azure_get(s, url, token)
        out += page.get("value") or []
        url = page.get("nextLink")
    return out


def _azure_collect(asset: dict, secret: str, out: Collected, lines: List[tuple], progress) -> str:
    d = _details(asset)
    tenant, sub = str(d.get("tenant") or "").strip(), str(d.get("account") or "").strip()
    if not tenant:
        raise CollectorError("The tenant ID is needed to sign in to Azure.", "target",
                             "Enter the tenant (directory) ID in the asset's details.")
    s = _session()
    client = asset.get("username") or ""
    progress(5, "Signing in to Azure")
    arm = _azure_token(s, tenant, client, secret, f"{AZURE_ARM}/.default")
    denied = []
    progress(20, "Listing key vaults")
    try:
        vaults = _azure_list(s, f"{AZURE_ARM}/subscriptions/{sub}/resources?$filter=resourceType%20eq%20"
                                f"'Microsoft.KeyVault/vaults'&api-version=2021-04-01", arm)
    except _Denied:
        raise CollectorError("Signed in, but the service principal may not read this subscription.", "access",
                             "Give it the Reader role on the subscription.")
    vault_token = _azure_token(s, tenant, client, secret, AZURE_VAULT_SCOPE) if vaults else ""
    for i, v in enumerate(vaults):
        progress(25 + int(50 * i / max(1, len(vaults))), f"Key vault {v.get('name')}")
        base = AZURE_VAULT_URL.format(name=v["name"]).rstrip("/")
        try:
            for k in _azure_list(s, f"{base}/keys?api-version=7.4", vault_token):
                full = _azure_get(s, f"{k['kid']}?api-version=7.4", vault_token)
                for ln in _cloud_lines(full):
                    lines.append(("key", ln.replace("Azure Key Vault key", f"Azure Key Vault {v['name']} key"),
                                  f"Key Vault {v['name']}"))
            for c in _azure_list(s, f"{base}/certificates?api-version=7.4", vault_token):
                full = _azure_get(s, f"{c['id']}?api-version=7.4", vault_token)
                if full.get("cer"):
                    lines.append(("certificate-der", base64.b64decode(full["cer"]), f"Key Vault {v['name']}: "
                                                                                     f"{c['id'].rsplit('/', 1)[-1]}"))
        except _Denied:
            denied.append(f"key vault {v.get('name')}")
    progress(80, "Application Gateway TLS policies")
    try:
        for gw in _azure_list(s, f"{AZURE_ARM}/subscriptions/{sub}/providers/Microsoft.Network/applicationGateways"
                                 f"?api-version=2023-09-01", arm):
            p = (gw.get("properties") or {}).get("sslPolicy") or {}
            name = gw.get("name")
            label = p.get("policyName") or p.get("policyType") or "default"
            words = []
            if p.get("minProtocolVersion"):
                words.append(f"tls_versions = minimum {p['minProtocolVersion'].replace('v1_', 'v1.')}")
            if not p:
                words.append("no TLS policy set: the gateway's default policy (check its TLS versions in Azure)")
            lines.append(("protocol", f"Azure Application Gateway {name} TLS policy {label}: " + "; ".join(words),
                          f"Application Gateway {name}"))
            for c in p.get("cipherSuites") or []:
                lines.append(("protocol", f"TLS cipher suite: {c}", f"Application Gateway {name}"))
    except _Denied:
        denied.append("Application Gateways")
    if denied:
        out.notes.append("Not readable by this service principal: " + ", ".join(denied)
                         + ". Fix: Reader on the subscription and Key Vault Reader on each vault (or an access policy "
                           "with List/Get on keys and certificates).")
    out.notes.append("Read: Key Vault keys and certificates, Application Gateway TLS policies. Not read: Front Door, "
                     "API Management, App Service certificates (upload their exports).")
    return f"Azure subscription {sub}"


# ── Google Cloud ──────────────────────────────────────────────────────────────

def _gcp_token(s, key: dict) -> str:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    def b64(b: bytes) -> str:
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    now = int(time.time())
    uri = key.get("token_uri") or "https://oauth2.googleapis.com/token"
    claims = {"iss": key["client_email"], "scope": "https://www.googleapis.com/auth/cloud-platform.read-only",
              "aud": uri, "iat": now, "exp": now + 600}
    signing = b64(json.dumps({"alg": "RS256", "typ": "JWT"}).encode()) + "." + b64(json.dumps(claims).encode())
    pk = serialization.load_pem_private_key(key["private_key"].encode(), password=None)
    sig = pk.sign(signing.encode(), padding.PKCS1v15(), hashes.SHA256())
    try:
        r = s.post(uri, timeout=TIMEOUT, data={"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                                                "assertion": signing + "." + b64(sig)})
    except Exception as exc:
        raise _net_error(exc, "Google sign-in (oauth2.googleapis.com)") from exc
    if r.status_code != 200:
        raise CollectorError("Google rejected the service-account key.", "login",
                             "Check that the key is current (IAM > Service accounts > Keys) and the account is enabled.")
    return r.json()["access_token"]


def _gcp_list(s, url: str, token: str, field: str) -> List[dict]:
    out, page = [], None
    while len(out) < MAX_ITEMS:
        u = url + (("&" if "?" in url else "?") + f"pageToken={page}" if page else "")
        try:
            r = s.get(u, headers={"Authorization": f"Bearer {token}"}, timeout=TIMEOUT)
        except Exception as exc:
            raise _net_error(exc, u.split("/")[2]) from exc
        if r.status_code in (401, 403):
            raise _Denied(r.text[:300])
        if r.status_code == 404:
            return out
        r.raise_for_status()
        got = r.json()
        out += got.get(field) or []
        page = got.get("nextPageToken")
        if not page:
            break
    return out


def _gcp_collect(asset: dict, secret: str, out: Collected, lines: List[tuple], progress) -> str:
    try:
        key = json.loads(secret)
        assert key.get("private_key") and key.get("client_email")
    except Exception as exc:
        raise CollectorError("The secret is not a service-account JSON key.", "login",
                             "Paste the whole JSON key file (IAM > Service accounts > Keys > Add key > JSON).") from exc
    project = str(_details(asset).get("account") or key.get("project_id") or "").strip()
    s = _session()
    progress(5, "Signing in to Google Cloud")
    token = _gcp_token(s, key)
    denied = []
    locations = ["global"] + [r for r in _regions(asset, "") if r and r != "global"]
    for i, loc in enumerate(locations):
        progress(15 + int(40 * i / len(locations)), f"Cloud KMS in {loc}")
        try:
            for ring in _gcp_list(s, f"{GCP_KMS}/projects/{project}/locations/{loc}/keyRings", token, "keyRings"):
                for ck in _gcp_list(s, f"{GCP_KMS}/{ring['name']}/cryptoKeys", token, "cryptoKeys"):
                    for ln in _cloud_lines(ck):
                        lines.append(("key", ln, f"Cloud KMS {loc}"))
        except _Denied:
            denied.append(f"Cloud KMS ({loc})")
    progress(60, "Load balancer SSL policies and certificates")
    try:
        for p in _gcp_list(s, f"{GCP_COMPUTE}/projects/{project}/global/sslPolicies", token, "items"):
            lines.append(("protocol", f"GCP SSL policy {p.get('name')}: tls_versions = minimum "
                                      f"{(p.get('minTlsVersion') or 'TLS_1_0').replace('TLS_1_', 'TLSv1.')}, profile "
                                      f"{p.get('profile', 'COMPATIBLE')}", f"SSL policy {p.get('name')}"))
            for c in p.get("enabledFeatures") or []:
                lines.append(("protocol", f"TLS cipher suite: {c}", f"SSL policy {p.get('name')}"))
        for c in _gcp_list(s, f"{GCP_COMPUTE}/projects/{project}/global/sslCertificates", token, "items"):
            lines.append(("certificate-pem", c.get("certificate") or "", f"SSL certificate {c.get('name')}"))
    except _Denied:
        denied.append("Compute (SSL policies, certificates)")
    if denied:
        out.notes.append("Not readable by this service account: " + ", ".join(denied)
                         + ". Fix: Cloud KMS Viewer and Compute Viewer on the project.")
    out.notes.append("Read: Cloud KMS keys in " + ", ".join(locations) + ", global SSL policies and SSL certificates. "
                     "A load balancer with no SSL policy uses Google's default (TLS 1.0 and up, COMPATIBLE).")
    return f"GCP project {project}"


# ── The reader ────────────────────────────────────────────────────────────────

from src.backend.vapt.pqc_evidence import _cloud_lines  # noqa: E402  (one converter for uploads and the API)

_PROVIDERS = {"aws": _aws_collect, "azure": _azure_collect, "gcp": _gcp_collect}
# A cloud key service added as its own asset (HSM / KMS / PKI) is read through its cloud's API.
_PROVIDER_OF = {"aws_kms": "aws", "azure_key_vault": "azure", "gcp_kms": "gcp"}


def _as_provider(asset: dict) -> dict:
    t = asset.get("type") or ""
    return dict(asset, type=_PROVIDER_OF.get(t, t))


def _need(asset: dict, secret: str) -> None:
    code = asset.get("type") or ""
    if code not in _PROVIDERS:
        raise CollectorError("This cloud has no reader yet.", "target", "Upload its key and certificate exports instead.")
    if not secret or (code != "gcp" and not (asset.get("username") or "").strip()):
        what = {"aws": "access key ID and secret access key", "azure": "client ID and client secret",
                "gcp": "service-account JSON key"}[code]
        raise CollectorError(f"A cloud account is read only through its API: enter the {what}.", "login",
                             "Create a read-only identity (see the hint under the form).")


def _gather(asset: dict, secret: str, progress) -> tuple:
    _need(asset, secret)
    out, lines = Collected(), []
    label = _PROVIDERS[asset["type"]](asset, secret, out, lines, progress)
    return out, lines, label


def test_connection(asset: dict, secret: str) -> str:
    asset = _as_provider(asset)
    _need(asset, secret)
    code = asset["type"]
    if code == "aws":
        aws = _Aws(asset.get("username") or "", secret)
        account = _aws_identity(aws, _regions(asset, "us-east-1")[0])
        return f"Signed in to AWS account {account} · read access is checked during discovery"
    out, lines, label = _gather(asset, secret, lambda p, s: None)
    limited = [n for n in out.notes if n.startswith("Not readable")]
    return (f"Signed in · {label} · {len(lines)} item(s) found · "
            + ("read access LIMITED: " + limited[0] if limited else "read access confirmed"))


def collect(asset: dict, secret: str, profile: str, progress) -> Collected:
    from cryptography import x509
    from src.backend.inventory import asset_types
    category = asset_types.scan_category(asset.get("type") or "")
    asset = _as_provider(asset)
    out, lines, label = _gather(asset, secret, progress)
    out.meta["account"] = label
    progress(92, "Writing the evidence")
    doc = Doc(filename=f"realtime_a{asset.get('id') or 0}_{rec.slug(asset.get('name') or label)}_cloud.conf",
              header=header(asset, label, label, asset.get("username") or "", profile),
              asset={"category": category, "platform": asset.get("type"), "name": asset.get("name") or label})
    from .github import _key_items
    for kind, text, where in lines:
        if kind == "certificate-der":
            try:
                cert = x509.load_der_x509_certificate(text)
                doc.items.append(Item("certificate", rec.cert_what(cert), where, rec.cert_dump(cert),
                                      comment=f"{where}: {rec.cert_names(cert)}"))
            except Exception as exc:
                out.notes.append(f"{where}: the certificate could not be decoded ({exc}).")
            continue
        if kind == "plain":                                 # the scanner's own words for a service without TLS
            doc.items.append(Item("protocol", text, where, "Encryption in transit: none", comment=f"{where}: {text}"))
            continue
        if kind == "certificate-pem":
            doc.items.extend(_key_items(where, text.encode()))
            continue
        doc.items.append(Item({"certificate": "certificate", "key": "related-crypto-material"}.get(kind, "protocol"),
                              text, where, text, comment=where))
    if not doc.items:
        out.notes.append(f"{label}: no keys, certificates or TLS policies were found in what was read.")
    else:
        out.docs.append(doc)
    progress(100, "Done")
    return out
