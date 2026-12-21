"""Container images and registries, PQC profile. Read-only.

An image is read layer by layer, as the container sees its files (a later layer
replaces or deletes an earlier one's file):
  - crypto settings: sshd_config, nginx / Apache / HAProxy TLS, openssl.cnf, the
    crypto policy, java.security, strongSwan
  - certificates and keys outside the CA bundle (a private key: only its algorithm
    and size, as everywhere)
  - the installed OpenSSL / GnuTLS / NSS / libgcrypt / OpenSSH / Java packages
    (Alpine and Debian/Ubuntu package lists; an RPM database is not read)
Two ways in: an image saved with "docker save" and uploaded to a PQC session
(vapt/pqc_evidence.py), or images pulled from a registry (Docker Registry v2 API:
Docker Hub, Harbor, GitLab, ECR with a token ...) with a pull-only login.
"""
import fnmatch
import gzip
import io
import json
import re
import tarfile
from typing import Dict, Iterable, List, Optional, Tuple

from src.backend.inventory import records as rec
from src.backend.inventory.records import Doc, Item
from .base import Collected, CollectorError, header

LOGIN_ADDS = "the images' crypto settings, certificates, keys and crypto library versions"
ANONYMOUS_OK = True                         # a public registry is read without a login

MAX_FILE = 256 * 1024
MAX_LAYER_BYTES = 1024 * 1024 * 1024        # a layer larger than this is not read
MAX_IMAGES = 20

CONFIG_FILES = ["etc/ssh/sshd_config", "etc/ssh/sshd_config.d/*", "etc/ssh/ssh_config", "etc/ssl/openssl.cnf",
                "usr/lib/ssl/openssl.cnf", "etc/pki/tls/openssl.cnf", "etc/crypto-policies/config",
                "etc/nginx/nginx.conf", "etc/nginx/conf.d/*", "etc/nginx/http.d/*", "etc/nginx/sites-enabled/*",
                "usr/local/nginx/conf/nginx.conf", "etc/apache2/mods-enabled/ssl.conf", "etc/apache2/sites-enabled/*",
                "etc/httpd/conf.d/*", "usr/local/apache2/conf/httpd.conf", "usr/local/apache2/conf/extra/httpd-ssl.conf",
                "etc/haproxy/haproxy.cfg", "usr/local/etc/haproxy/haproxy.cfg", "etc/strongswan/swanctl/conf.d/*",
                "etc/swanctl/conf.d/*", "etc/ipsec.conf", "etc/postfix/main.cf", "etc/dovecot/conf.d/10-ssl.conf",
                "etc/mysql/my.cnf", "etc/mysql/conf.d/*", "etc/redis/redis.conf", "etc/mongod.conf",
                "*/conf/security/java.security", "*/lib/security/java.security", "*/conf/server.xml",
                "app/*.properties", "app/*.yml", "app/*.yaml", "opt/*/config/*.properties",
                "opt/*/config/application*.yml"]
KEY_EXT = (".pem", ".crt", ".cer", ".key", ".pub")
KEY_DIRS = ("etc/", "opt/", "app/", "srv/", "usr/local/", "home/", "root/", "var/lib/")
# The public CA store and the distribution's package-signing keys are not the asset's own certificates.
CA_BUNDLES = re.compile(r"(^|/)(ca-certificates[^/]*|ca-bundle[^/]*|tls-ca-bundle\.pem|cert\.pem|cacert\.pem|"
                        r"share/ca-certificates|ca-trust|mozilla|trust-source|certifi|apk/keys|apt/trusted\.gpg\.d|"
                        r"rpm-gpg|python3?\.\d+/site-packages|node_modules|test|tests|examples?|docs?)(/|$)")
PACKAGE_DBS = ("lib/apk/db/installed", "var/lib/dpkg/status")
CRYPTO_PACKAGES = re.compile(r"^(openssl|libssl\S*|libcrypto\S*|openssh(?:-server|-client)?|gnutls|libgnutls\S*|"
                             r"libgcrypt\S*|libnss3|nss|bouncycastle\S*|openjdk\S*|libsodium\S*|boringssl|wolfssl|"
                             r"mbedtls|libmbedtls\S*|liboqs\S*|oqs-provider)$")


def _wanted(path: str) -> str:
    """"config", "key", "packages" or ""."""
    p = path.lstrip("./")
    if p in PACKAGE_DBS:
        return "packages"
    if any(fnmatch.fnmatch(p, pat) for pat in CONFIG_FILES):
        return "config"
    if p.lower().endswith(KEY_EXT) and p.startswith(KEY_DIRS) and not CA_BUNDLES.search(p):
        return "key"
    return ""


class ImageFiles:
    """The files of an image as its container sees them, for the paths this reader wants."""

    def __init__(self):
        self.files: Dict[str, bytes] = {}
        self.skipped: List[str] = []

    def add_layer(self, fileobj) -> None:
        try:
            tf = tarfile.open(fileobj=fileobj, mode="r|*")
        except tarfile.TarError:
            return
        with tf:
            for m in tf:
                name = m.name.lstrip("./")
                base = name.rsplit("/", 1)[-1]
                if base == ".wh..wh..opq":                     # opaque directory: earlier layers' files are gone
                    d = name[: -len(base)]
                    for k in [k for k in self.files if k.startswith(d)]:
                        del self.files[k]
                    continue
                if base.startswith(".wh."):                     # whiteout: deleted in this layer
                    self.files.pop(name[: -len(base)] + base[4:], None)
                    continue
                if not m.isfile() or not _wanted(name):
                    continue
                if m.size > MAX_FILE and _wanted(name) != "packages":
                    self.skipped.append(name)
                    continue
                f = tf.extractfile(m)
                if f is not None:
                    self.files[name] = f.read(8 * 1024 * 1024)


def _packages(files: Dict[str, bytes]) -> List[str]:
    out = []
    apk = files.get("lib/apk/db/installed")
    if apk:
        for block in apk.decode("utf-8", "replace").split("\n\n"):
            f = dict(ln.split(":", 1) for ln in block.splitlines() if len(ln) > 2 and ln[1] == ":")
            if CRYPTO_PACKAGES.match(f.get("P", "")):
                out.append(f"{f['P']} {f.get('V', '')}".strip())
    dpkg = files.get("var/lib/dpkg/status")
    if dpkg:
        for block in dpkg.decode("utf-8", "replace").split("\n\n"):
            f = {}
            for ln in block.splitlines():
                if ":" in ln and not ln.startswith(" "):
                    k, v = ln.split(":", 1)
                    f[k.strip()] = v.strip()
            if CRYPTO_PACKAGES.match(f.get("Package", "")) and "installed" in f.get("Status", ""):
                out.append(f"{f['Package']} {f.get('Version', '')}".strip())
    return sorted(set(out))


def image_docs(files: ImageFiles, image: str, stem: str, asset: dict, account: str, profile: str) -> Tuple[List[Doc], List[str]]:
    """Evidence files for one image: its config files as they are, one for its certificates and keys and libraries."""
    from .github import _key_items
    docs, notes = [], []
    meta = {"category": "Container", "name": image}
    for path in sorted(files.files):
        kind = _wanted(path)
        data = files.files[path]
        if kind == "config":
            text = data.decode("utf-8", "replace")
            if "PRIVATE KEY-----" in text:
                notes.append(f"{image}: /{path} holds a private key and was not copied.")
                continue
            name = re.sub(r"[^\w.\-]+", "_", path)[-60:]
            docs.append(Doc(filename=f"{stem}_{name}.conf", header=header(asset, "Container image", f"{image}: /{path}",
                                                                          account, profile),
                            raw=rec.redact_secrets(text), raw_where=f"{image}: /{path}", asset=dict(meta)))
    items: List[Item] = []
    for path in sorted(files.files):
        if _wanted(path) == "key":
            for it in _key_items(f"/{path}", files.files[path]):
                it.what = it.what.replace("committed to the repository", "in the image")
                it.where = f"{image}: {it.where}"
                items.append(it)
    pk = _packages(files.files)
    for p in pk:
        items.append(Item("related-crypto-material", f"Crypto library: {p}", f"{image}: installed packages",
                          f"# crypto library: {p}", comment="installed crypto library or runtime"))
    if not pk and not any(p in files.files for p in PACKAGE_DBS):
        notes.append(f"{image}: no Alpine or Debian package list in the image (an RPM-based or distroless image): "
                     f"its crypto library versions are not read.")
    if items:
        docs.append(Doc(filename=f"{stem}_certificates_keys_libraries.conf",
                        header=header(asset, "Container image", f"{image}: certificates, keys, libraries", account, profile),
                        items=items, asset=dict(meta)))
    if files.skipped:
        notes.append(f"{image}: {len(files.skipped)} file(s) over {MAX_FILE // 1024} KB not read.")
    return docs, notes


# ── An image saved with "docker save" (uploaded) ──────────────────────────────

def files_of_saved_image(data: bytes) -> Tuple[str, ImageFiles]:
    """(image name, its files) of a "docker save" / OCI archive, or ("", None) when it is not one."""
    try:
        outer = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
    except tarfile.TarError:
        return "", None
    with outer:
        names = outer.getnames()
        if "manifest.json" not in names:
            return "", None
        manifest = json.loads(outer.extractfile("manifest.json").read())
        if not manifest:
            return "", None
        m = manifest[0]
        image = (m.get("RepoTags") or ["image"])[0]
        files = ImageFiles()
        for layer in m.get("Layers") or []:
            f = outer.extractfile(layer)
            if f is not None:
                files.add_layer(io.BytesIO(f.read()))
        return image, files


# ── A registry (Docker Registry HTTP API v2) ───────────────────────────────────

_ACCEPT = ", ".join(["application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json",
                     "application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"])


class _Registry:
    def __init__(self, url: str, user: str, secret: str):
        import requests
        u = url.strip().rstrip("/")
        self.base = u if re.match(r"https?://", u) else "https://" + u
        self.s = requests.Session()
        self.s.headers["User-Agent"] = "AISecurityAuditOps-discovery/1.0 (read-only)"
        self.user, self.secret, self.token = user, secret, None

    def get(self, path: str, scope: str = "", **kw):
        import requests
        url = self.base + path
        headers = dict(kw.pop("headers", {}))
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        try:
            r = self.s.get(url, headers=headers, timeout=30, **kw)
            if r.status_code == 401 and "WWW-Authenticate" in r.headers:
                self._auth(r.headers["WWW-Authenticate"], scope)
                headers["Authorization"] = f"Bearer {self.token}" if self.token else headers.get("Authorization", "")
                if not self.token:
                    r = self.s.get(url, headers=headers, timeout=30, auth=(self.user, self.secret), **kw)
                else:
                    r = self.s.get(url, headers=headers, timeout=30, **kw)
        except requests.RequestException as exc:
            raise CollectorError(f"Cannot reach the registry {self.base}: {exc}", "network",
                                 "Check the URL and that a firewall allows this appliance through (HTTPS).") from exc
        if r.status_code == 401:
            raise CollectorError("The registry rejected the user ID or password (or needs one).", "login",
                                 "Check both; a robot / service account with pull access is enough.")
        if r.status_code == 403:
            raise CollectorError(f"Signed in, but the account may not pull {path.split('/manifests')[0][4:]}.", "access",
                                 "Give the account pull (read) access to the repositories to inventory.")
        return r

    def _auth(self, challenge: str, scope: str) -> None:
        if not challenge.lower().startswith("bearer"):
            self.token = None
            return
        params = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
        q = {"service": params.get("service", "")}
        if scope or params.get("scope"):
            q["scope"] = scope or params["scope"]
        auth = (self.user, self.secret) if self.user or self.secret else None
        r = self.s.get(params["realm"], params=q, auth=auth, timeout=30)
        if r.status_code in (401, 403):
            raise CollectorError("The registry rejected the user ID or password.", "login",
                                 "Check both; a robot / service account with pull access is enough.")
        r.raise_for_status()
        j = r.json()
        self.token = j.get("token") or j.get("access_token")

    def manifest(self, repo: str, ref: str) -> dict:
        scope = f"repository:{repo}:pull"
        r = self.get(f"/v2/{repo}/manifests/{ref}", scope, headers={"Accept": _ACCEPT})
        if r.status_code == 404:
            raise CollectorError(f"The registry has no image {repo}:{ref}.", "target", "Check the image name and tag.")
        r.raise_for_status()
        m = r.json()
        if m.get("manifests"):                                   # an index: the linux/amd64 image, else the first
            pick = next((x for x in m["manifests"] if (x.get("platform") or {}).get("os") == "linux"
                         and (x.get("platform") or {}).get("architecture") == "amd64"), m["manifests"][0])
            return self.manifest(repo, pick["digest"])
        return m

    def layer(self, repo: str, digest: str):
        r = self.get(f"/v2/{repo}/blobs/{digest}", f"repository:{repo}:pull", stream=True)
        r.raise_for_status()
        return r


def _images(asset: dict, reg: _Registry, out: Collected) -> List[Tuple[str, str]]:
    wanted = [x.strip() for x in re.split(r"[,\s]+", asset.get("path") or "") if x.strip()]
    if not wanted:
        r = reg.get("/v2/_catalog?n=100", "registry:catalog:*")
        repos = (r.json().get("repositories") or []) if r.status_code == 200 else []
        if not repos:
            raise CollectorError("The registry does not list its repositories to this account.", "target",
                                 "Enter the image(s) to read in the asset's 'Image(s)' field, e.g. payments/api:latest.")
        if len(repos) > MAX_IMAGES:
            out.notes.append(f"The registry has {len(repos)} repositories: the first {MAX_IMAGES} were read. "
                             f"Name the images to read in the asset to choose others.")
        wanted = []
        for repo in repos[:MAX_IMAGES]:                         # "latest" when it has one, else its last tag
            t = reg.get(f"/v2/{repo}/tags/list", f"repository:{repo}:pull")
            tags = (t.json().get("tags") or []) if t.status_code == 200 else []
            if tags:
                wanted.append(f"{repo}:{'latest' if 'latest' in tags else sorted(tags)[-1]}")
    pairs = []
    for w in wanted[:MAX_IMAGES]:
        if "@" in w:                                            # payments/api@sha256:...
            repo, ref = w.split("@", 1)
        elif ":" in w.split("/")[-1]:                           # payments/api:1.4
            repo, ref = w.rsplit(":", 1)
        else:
            repo, ref = w, "latest"
        pairs.append((repo, ref))
    return pairs


def test_connection(asset: dict, secret: str) -> str:
    reg = _Registry(asset.get("url") or asset.get("host") or "", asset.get("username") or "", secret or "")
    r = reg.get("/v2/")
    if r.status_code not in (200, 401):
        raise CollectorError(f"{reg.base} does not answer as a container registry (HTTP {r.status_code}).", "target",
                             "Enter the registry's address, e.g. https://registry.example.local (not a web page in it).")
    pairs = _images(asset, reg, Collected())
    repo, tag = pairs[0]
    reg.manifest(repo, tag)
    return f"Connected · {reg.base} · {len(pairs)} image(s) to read, e.g. {repo}:{tag} · read access confirmed"


def collect(asset: dict, secret: str, profile: str, progress) -> Collected:
    out = Collected()
    reg = _Registry(asset.get("url") or asset.get("host") or "", asset.get("username") or "", secret or "")
    progress(5, "Listing images")
    pairs = _images(asset, reg, out)
    account = asset.get("username") or "anonymous"
    for i, (repo, tag) in enumerate(pairs):
        image = f"{repo}:{tag}"
        progress(10 + int(85 * i / len(pairs)), f"Reading {image}")
        try:
            m = reg.manifest(repo, tag)
        except CollectorError as exc:
            if exc.step in ("login", "network"):
                raise
            out.notes.append(f"{image}: {exc}")
            continue
        files = ImageFiles()
        for layer in m.get("layers") or []:
            if (layer.get("size") or 0) > MAX_LAYER_BYTES:
                out.notes.append(f"{image}: a layer of {layer['size'] // 2**20} MB was not read (over the limit).")
                continue
            r = reg.layer(repo, layer["digest"])
            r.raw.decode_content = True
            files.add_layer(r.raw)                              # streamed: a layer is never held whole
        stem = f"realtime_a{asset.get('id') or 0}_{rec.slug(asset.get('name') or 'registry')}_{rec.slug(image, 30)}"
        docs, notes = image_docs(files, image, stem, asset, account, profile)
        out.docs += docs
        out.notes += notes
        out.meta.setdefault("images", []).append(image)
    progress(100, "Done")
    return out
