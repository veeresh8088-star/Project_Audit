"""Kubernetes / OpenShift, PQC profile: what the cluster's objects say about its TLS. Read-only.

Read with a service-account token (the built-in "view" role, plus list on
cert-manager certificates and webhook configurations if they are to be read):
  - Ingresses: which hosts are served over TLS, and per-ingress TLS annotations
  - the ingress controller's configuration (ingress-nginx ConfigMap: ssl-protocols,
    ssl-ciphers, ssl-ecdh-curve)
  - cert-manager Certificates: the key algorithm and size each certificate gets
  - webhook and API-service CA bundles (public CA certificates)
  - TLS Secrets by name only: reading one from the API returns its private key too,
    so its certificate is not read here (its ingress host is read from the network)
The API server's own TLS is read from the network, as for every asset.
"""
import base64
import re
from typing import List, Optional

from src.backend.inventory import records as rec
from src.backend.inventory.records import Doc, Item
from .base import Collected, CollectorError, header

LOGIN_ADDS = "its ingresses' TLS, the ingress controller's TLS settings, cert-manager key settings and CA bundles"
TIMEOUT = 20
_CONTROLLER_CM = re.compile(r"ingress-nginx-controller|nginx-configuration|nginx-ingress-controller|"
                            r"rke2-ingress-nginx-controller", re.I)
_NGINX_KEYS = {"ssl-protocols": "ssl_protocols", "ssl-ciphers": "ssl_ciphers", "ssl-ecdh-curve": "ssl_ecdh_curve",
               "ssl-dh-param": "ssl_dhparam"}
_ANNOTATIONS = {"nginx.ingress.kubernetes.io/ssl-ciphers": "ssl_ciphers",
                "nginx.ingress.kubernetes.io/ssl-protocols": "ssl_protocols",
                "nginx.ingress.kubernetes.io/backend-protocol": "backend_protocol"}


class _Api:
    def __init__(self, url: str, token: str):
        import requests
        u = (url or "").strip().rstrip("/")
        self.base = u if re.match(r"https?://", u) else "https://" + u
        self.s = requests.Session()
        self.s.verify = False                               # the certificate is read from the network, not trusted here
        self.s.headers.update({"Authorization": f"Bearer {token.strip()}",
                               "User-Agent": "AISecurityAuditOps-discovery/1.0 (read-only)"})
        self.denied: List[str] = []

    def get(self, path: str, what: str, partial: bool = False) -> Optional[dict]:
        import requests
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        headers = {"Accept": "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1,application/json"} \
            if partial else {}
        try:
            r = self.s.get(self.base + path, headers=headers, timeout=TIMEOUT)
        except requests.RequestException as exc:
            raise CollectorError(f"Cannot reach the API server {self.base}: {exc}", "network",
                                 "Check the API server URL (usually port 6443) and the firewall.") from exc
        if r.status_code == 401:
            raise CollectorError("The API server rejected the token.", "login",
                                 "Check the token (a service account's token, e.g. kubectl create token <sa>); it may "
                                 "have expired.")
        if r.status_code == 403:
            self.denied.append(what)
            return None
        if r.status_code == 404:
            return None
        r.raise_for_status()
        return r.json()


def _ns_path(asset: dict, group: str, kind: str) -> str:
    ns = (asset.get("path") or "").strip()
    pre = "/api/v1" if not group else f"/apis/{group}"
    return f"{pre}/namespaces/{ns}/{kind}" if ns and ns.lower() != "all" else f"{pre}/{kind}"


def _name(o: dict) -> str:
    m = o.get("metadata") or {}
    return f"{m.get('namespace')}/{m.get('name')}" if m.get("namespace") else str(m.get("name"))


def _api(asset: dict, secret: str) -> _Api:
    if not (secret or "").strip():
        raise CollectorError("A service-account token is needed to read the cluster's objects.", "login",
                             "Create one: kubectl create token <service-account> --duration=24h")
    return _Api(asset.get("url") or asset.get("host") or "", secret)


def test_connection(asset: dict, secret: str) -> str:
    api = _api(asset, secret)
    v = api.get("/version", "version") or {}
    api.get(_ns_path(asset, "networking.k8s.io/v1", "ingresses"), "ingresses")
    api.get(_ns_path(asset, "", "configmaps"), "config maps")
    access = ("read access confirmed" if not api.denied else
              f"read access LIMITED: the token may not list {', '.join(api.denied)}. Fix: bind the 'view' ClusterRole "
              f"to the service account.")
    return f"Connected · Kubernetes {v.get('gitVersion', '?')} · {access}"


def collect(asset: dict, secret: str, profile: str, progress) -> Collected:
    from .github import _key_items
    api = _api(asset, secret)
    out = Collected()
    progress(5, "Reading the cluster version")
    v = api.get("/version", "version") or {}
    out.meta["version"] = f"Kubernetes {v.get('gitVersion', '?')}"
    items: List[Item] = []

    progress(20, "Reading ingresses")
    for ing in ((api.get(_ns_path(asset, "networking.k8s.io/v1", "ingresses"), "ingresses") or {}).get("items") or []):
        name = _name(ing)
        tls = (ing.get("spec") or {}).get("tls") or []
        hosts = sorted({h for t in tls for h in (t.get("hosts") or [])})
        rules = sorted({r.get("host") for r in (ing.get("spec") or {}).get("rules") or [] if r.get("host")})
        plain = [h for h in rules if h not in hosts]
        if tls:
            items.append(Item("protocol", f"Ingress {name} serves {', '.join(hosts) or 'its hosts'} over TLS "
                                          f"(secret {', '.join(t.get('secretName') or '-' for t in tls)})",
                              f"Ingress {name}", f"# ingress {name}: TLS for {', '.join(hosts)}",
                              comment=f"Ingress {name}: spec.tls"))
        if plain:
            items.append(Item("protocol", f"Ingress {name} serves {', '.join(plain)} without TLS", f"Ingress {name}",
                              "Encryption in transit: none", comment=f"Ingress {name}: hosts with no spec.tls entry"))
        for key, directive in _ANNOTATIONS.items():
            val = ((ing.get("metadata") or {}).get("annotations") or {}).get(key)
            if val and directive != "backend_protocol":
                items.append(Item("protocol", f"Ingress {name}: {key} = {val}", f"Ingress {name} annotation",
                                  f"{directive} {val};", comment=f"Ingress {name}: annotation {key}"))

    progress(40, "Reading the ingress controller's TLS settings")
    for cm in ((api.get(_ns_path(asset, "", "configmaps"), "config maps") or {}).get("items") or []):
        if not _CONTROLLER_CM.search((cm.get("metadata") or {}).get("name") or ""):
            continue
        data = cm.get("data") or {}
        lines = [f"{_NGINX_KEYS[k]} {data[k]};" for k in _NGINX_KEYS if data.get(k)]
        name = _name(cm)
        if lines:
            items.append(Item("protocol", f"Ingress controller {name}: " + "; ".join(l.rstrip(';') for l in lines),
                              f"ConfigMap {name}", "\n".join(lines), comment=f"ConfigMap {name}"))
        else:
            items.append(Item("protocol", f"Ingress controller {name}: no TLS settings, so ingress-nginx's defaults "
                                          f"(TLS 1.2 and 1.3)", f"ConfigMap {name}",
                              "ssl_protocols TLSv1.2 TLSv1.3;", comment=f"ConfigMap {name}: ingress-nginx defaults"))

    progress(60, "Reading cert-manager certificates")
    for c in ((api.get(_ns_path(asset, "cert-manager.io/v1", "certificates"), "cert-manager certificates") or {})
              .get("items") or []):
        spec = c.get("spec") or {}
        pk = spec.get("privateKey") or {}
        alg = (pk.get("algorithm") or "RSA").upper()
        size = pk.get("size") or {"RSA": 2048, "ECDSA": 256}.get(alg, "")
        key = {"RSA": f"RSA {size}", "ECDSA": f"ECC P-{size}", "ED25519": "Ed25519"}.get(alg, f"{alg} {size}".strip())
        default = "" if pk.get("algorithm") else " (cert-manager's default)"
        name = _name(c)
        items.append(Item("certificate", f"cert-manager certificate {name} ({', '.join(spec.get('dnsNames') or [])}): "
                                         f"key {key}{default}", f"Certificate {name}",
                          f"certificate key: {key}", comment=f"cert-manager Certificate {name}: spec.privateKey"))

    progress(75, "Reading CA bundles of webhooks and API services")
    seen = set()
    for path, what in (("/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations", "webhook configurations"),
                       ("/apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations", "webhook configurations"),
                       ("/apis/apiregistration.k8s.io/v1/apiservices", "API services")):
        for o in ((api.get(path, what) or {}).get("items") or []):
            bundles = [((w.get("clientConfig") or {}).get("caBundle")) for w in o.get("webhooks") or []]
            bundles.append((o.get("spec") or {}).get("caBundle"))
            for b in filter(None, bundles):
                if b in seen:
                    continue
                seen.add(b)
                try:
                    pem = base64.b64decode(b)
                except Exception:
                    continue
                items.extend(_key_items(f"{what[:-1]} {_name(o)} caBundle", pem))

    progress(85, "Listing TLS secrets (names only)")
    secrets = api.get(_ns_path(asset, "", "secrets") + "?fieldSelector=type%3Dkubernetes.io%2Ftls",
                      "secrets (names only)", partial=True)
    names = [_name(s) for s in (secrets or {}).get("items") or []]
    if names:
        out.notes.append(f"{len(names)} TLS secret(s) ({', '.join(names[:8])}{' ...' if len(names) > 8 else ''}): their "
                         f"certificates are not read through the API, which would return the private keys too. "
                         f"Add the ingress hosts as Web assets to read their certificates from the network.")
    if api.denied:
        out.notes.append(f"Not readable with this token: {', '.join(sorted(set(api.denied)))}. Fix: bind the 'view' "
                         f"ClusterRole, and list on certificates.cert-manager.io and webhook configurations.")
    if items:
        url = api.base
        out.docs.append(Doc(filename=f"realtime_a{asset.get('id') or 0}_{rec.slug(asset.get('name') or 'cluster')}_k8s.conf",
                            header=header(asset, out.meta["version"], url, "service-account token", profile),
                            items=items, asset={"category": "Container", "platform": "kubernetes",
                                                "name": asset.get("name") or url}))
    else:
        out.notes.append("No ingress, controller TLS setting, cert-manager certificate or CA bundle was found.")
    progress(100, "Done")
    return out
