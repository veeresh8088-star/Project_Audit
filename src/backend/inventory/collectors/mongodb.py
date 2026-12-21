"""MongoDB, PQC profile: its TLS settings and how accounts sign in. Read-only.

Read with an account holding the clusterMonitor role (getCmdLineOpts, getParameter,
buildInfo). The sign-in is SCRAM, which proves the password without sending it,
so a server without TLS is still read: "TLS is off" is then the finding. A
sign-in that would send the password as it is (PLAIN, LDAP) is not attempted.

Settings are written as mongod.conf lines, so the PQC scanner reads them exactly
as it reads an uploaded mongod.conf.
"""
from typing import Dict, List

from src.backend.inventory import records as rec
from src.backend.inventory.records import Doc, Item
from .base import Collected, CollectorError, header, reach

LOGIN_ADDS = "the server's TLS settings, the sign-in methods it allows and its TLS library"

_PARAMS = ("authenticationMechanisms", "opensslCipherConfig", "opensslCipherSuiteConfig", "tlsCATrusts",
           "opensslDiffieHellmanParameters", "tlsWithholdClientCertificate", "tlsUseSystemCA")
_TLS_KEYS = ("mode", "disabledProtocols", "allowInvalidCertificates", "allowConnectionsWithoutCertificates",
             "FIPSMode", "clusterAuthX509")
_WHAT = {"mode": "TLS mode", "disabledProtocols": "TLS versions turned off",
         "allowInvalidCertificates": "Invalid certificates accepted", "FIPSMode": "FIPS mode",
         "allowConnectionsWithoutCertificates": "Clients without certificates accepted",
         "authenticationMechanisms": "Sign-in methods allowed", "opensslCipherConfig": "TLS 1.2 cipher list",
         "opensslCipherSuiteConfig": "TLS 1.3 suites", "opensslDiffieHellmanParameters": "Diffie-Hellman parameters file",
         "clusterAuthMode": "Cluster member sign-in", "clusterAuthX509": "Cluster X.509 settings"}


def _classify(exc: Exception, asset: dict) -> CollectorError:
    if isinstance(exc, CollectorError):
        return exc
    msg = str(exc).split(", full error")[0]
    low = msg.lower()
    where = f"{asset.get('host')}:{asset.get('port') or 27017}"
    if "authentication failed" in low or "auth failed" in low:
        return CollectorError("The database rejected the user ID or password.", "login",
                              "Check both, and the auth database (where the account was created, usually 'admin').")
    if "not authorized" in low or "unauthorized" in low or "requires authentication" in low:
        return CollectorError(f"Signed in, but this account may not read the server's settings: {msg}", "access",
                              "Give the account the clusterMonitor role: db.grantRolesToUser('<user>', "
                              "[{role: 'clusterMonitor', db: 'admin'}])")
    if "ssl" in low or "tls" in low or "certificate" in low:
        return CollectorError(f"The secure connection (TLS) to {where} failed: {msg}", "tls",
                              "Check the server's TLS settings (net.tls) and its certificate.")
    if "timed out" in low or "serverselectiontimeout" in low or "connection refused" in low:
        return CollectorError(f"Cannot reach MongoDB on {where}: {msg}", "network",
                              "Check the host and port, and that a firewall allows this appliance through.")
    return CollectorError(msg)


def _client(asset: dict, password: str, tls: bool):
    from pymongo import MongoClient
    extra = {"tlsAllowInvalidCertificates": True, "tlsAllowInvalidHostnames": True} if tls else {}
    return MongoClient(host=asset.get("host"), port=int(asset.get("port") or 27017), username=asset.get("username"),
                       password=password, authSource=asset.get("database") or "admin", tls=tls, directConnection=True,
                       serverSelectionTimeoutMS=8000, connectTimeoutMS=8000, appname="AISecurityAuditOps discovery",
                       **extra)


def _offers_tls(host: str, port: int) -> bool:
    import socket
    import ssl
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=5) as raw, ctx.wrap_socket(raw, server_hostname=host):
            return True
    except (ssl.SSLError, OSError):
        return False


def _connect(asset: dict, password: str):
    """(client, over TLS). TLS is tried first; without it only SCRAM is used."""
    try:
        import pymongo  # noqa: F401
    except ImportError as exc:                              # pragma: no cover - shipped in the image
        raise CollectorError("The MongoDB driver (pymongo) is not installed on this appliance.") from exc
    host, port = asset.get("host") or "", int(asset.get("port") or 27017)
    reach(host, port, "MongoDB", 27017)
    first = None
    for tls in ((True, False) if _offers_tls(host, port) else (False,)):
        client = _client(asset, password, tls)
        try:
            client.admin.command("ping")
            return client, tls
        except Exception as exc:
            client.close()
            err = _classify(exc, asset)
            if err.step == "login":
                raise err from exc
            first = first or exc
    raise _classify(first, asset)


def _read(client) -> Dict[str, object]:
    admin = client.admin
    build = admin.command("buildInfo")
    opts, denied = {}, []
    try:
        opts = admin.command("getCmdLineOpts").get("parsed", {})
    except Exception:
        denied.append("getCmdLineOpts")
    params = {}
    try:
        got = admin.command({"getParameter": 1, **{p: 1 for p in _PARAMS}})
        params = {k: v for k, v in got.items() if k in _PARAMS}
    except Exception:
        try:
            got = admin.command({"getParameter": 1, "authenticationMechanisms": 1})
            params = {"authenticationMechanisms": got.get("authenticationMechanisms")}
        except Exception:
            denied.append("getParameter")
    status = admin.command("connectionStatus")
    return {"build": build, "opts": opts, "params": params, "denied": denied, "status": status}


def test_connection(asset: dict, secret: str) -> str:
    client, tls = _connect(asset, secret)
    try:
        got = _read(client)
    except Exception as exc:
        raise _classify(exc, asset) from exc
    finally:
        client.close()
    access = ("read access confirmed" if not got["denied"] else
              "read access LIMITED: the account may not read the server's settings. Fix: give it the "
              "clusterMonitor role.")
    return (f"Connected · MongoDB {got['build'].get('version')} · "
            + ("connection over TLS" if tls else "connection NOT encrypted (SCRAM sign-in: the password was not sent)")
            + f" · {access}")


def collect(asset: dict, secret: str, profile: str, progress) -> Collected:
    host, port = asset.get("host"), int(asset.get("port") or 27017)
    out = Collected()
    progress(10, "Signing in")
    client, tls = _connect(asset, secret)
    try:
        progress(40, "Reading TLS and sign-in settings")
        got = _read(client)
    except Exception as exc:
        raise _classify(exc, asset) from exc
    finally:
        client.close()
    build = got["build"]
    out.meta["version"] = f"MongoDB {build.get('version')}"
    if got["denied"]:
        out.notes.append("Not readable by this account: " + ", ".join(got["denied"])
                         + ". Give it the clusterMonitor role to include the TLS settings.")
    doc = Doc(filename=f"realtime_a{asset['id']}_{rec.slug(asset.get('name'))}_mongod.conf",
              header=header(asset, out.meta["version"], f"{host}:{port}", asset.get("username") or "", profile),
              asset={"category": "Database", "platform": "mongodb", "port": port,
                     "name": f"{asset.get('name')} (MongoDB)"})
    net = (got["opts"].get("net") or {})
    tls_opts = dict(net.get("tls") or net.get("ssl") or {})
    if "mode" not in tls_opts and not got["denied"]:
        tls_opts["mode"] = "disabled"
    for key in _TLS_KEYS:
        if key in tls_opts and key not in ("certificateKeyFilePassword",):
            v = tls_opts[key]
            doc.items.append(Item("protocol" if key in ("mode", "disabledProtocols") else "algorithm",
                                  f"{_WHAT.get(key, key)}: {v}", f"net.tls.{key}", f"net.tls.{key}: {v}",
                                  comment=f"getCmdLineOpts: net.tls.{key}"))
    sec = got["opts"].get("security") or {}
    if sec.get("clusterAuthMode"):
        doc.items.append(Item("algorithm", f"Cluster member sign-in: {sec['clusterAuthMode']}",
                              "security.clusterAuthMode", f"security.clusterAuthMode: {sec['clusterAuthMode']}",
                              comment="getCmdLineOpts: security.clusterAuthMode"))
    for key, v in got["params"].items():
        if v in (None, "", []):
            continue
        value = ",".join(v) if isinstance(v, list) else v
        doc.items.append(Item("algorithm", f"{_WHAT.get(key, key)}: {value}", f"setParameter {key}",
                              f"setParameter.{key}: {value}", comment=f"getParameter: {key}"))
    ssl_lib = (build.get("openssl") or {}).get("running")
    if ssl_lib:
        doc.items.append(Item("related-crypto-material", f"TLS library: {ssl_lib}", "buildInfo",
                              f"# TLS library: {ssl_lib}", comment="buildInfo: openssl.running"))
    if not tls:
        out.notes.append("TLS is off on this server: connections to it are not encrypted (the appliance signed in "
                         "with SCRAM, which does not send the password).")
    out.docs.append(doc)
    progress(100, "Done")
    return out
