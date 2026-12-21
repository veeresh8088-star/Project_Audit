"""One reader per asset type. Each offers:

    test_connection(asset, secret) -> str, or {"message", "steps", "warn"}
    collect(asset, secret, profile, progress) -> Collected

`asset` is a plain dict (id, name, type, source_label, type_label, details, url,
branch, host, port, database, username, path); `secret` the decrypted token or
password; `profile` what the framework needs ("PQC"); `progress(percent, step)`
reports where it is. Every reader only reads.

Every type with an address is read from the network without a login (TLS, SSH,
IPSec: collectors/network.py, wrapped in reader.Reader). A type with a login
reader adds what that login reads. GitHub is read by its API alone: github.com
is GitHub's server, not the customer's.
"""
import importlib

from .base import CollectorError, Collected  # noqa: F401

# type code -> the module that signs in and reads more than the network shows
LOGIN_READERS = {"postgresql": "postgres", "mssql": "mssql", "mysql": "mysql", "mariadb": "mysql",
                 "redis": "redis_db", "mongodb": "mongodb",
                 "container_registry": "container", "container_image": "container",
                 "kubernetes": "kubernetes", "managed_kubernetes": "kubernetes"}
# Servers and devices read over SSH (ssh_host.py): their files, or a device's "show" commands.
for _code in ("linux_server", "other_server", "laptop", "web_server", "app_server", "mail_server", "other_web",
              "payment_system", "middleware", "directory", "cicd", "other_app", "other_container", "other_endpoint",
              "firewall", "router", "switch", "load_balancer", "vpn_gateway", "waf", "wireless_controller",
              "other_network", "nas", "san", "backup", "other_storage", "microservice", "service_mesh",
              "iot_device", "embedded_firmware", "other_iot"):
    LOGIN_READERS[_code] = "ssh_host"
# read by their login reader alone (no network part)
LOGIN_ONLY = {"github": "github", "aws": "cloud", "azure": "cloud", "gcp": "cloud",
              "aws_kms": "cloud", "azure_key_vault": "cloud", "gcp_kms": "cloud"}
# no address to read from the network, and no reader yet: kept as inventory, their exports uploaded
NO_READER = {"other_cloud", "crypto_library", "mobile_device", "hybrid_cloud"}


def for_source(code: str):
    """The reader for an asset type, or None when the type has none yet."""
    from src.backend.inventory import asset_types
    code = (code or "").strip().lower()
    if code in LOGIN_ONLY:
        return importlib.import_module(f"{__name__}.{LOGIN_ONLY[code]}")
    spec = asset_types.spec(code)
    if spec is None or code in NO_READER:
        return None
    from .reader import Reader
    login = importlib.import_module(f"{__name__}.{LOGIN_READERS[code]}") if code in LOGIN_READERS else None
    return Reader(code, login, spec["label"])


def has_login_reader(code: str) -> bool:
    code = (code or "").strip().lower()
    return code in LOGIN_READERS or code in LOGIN_ONLY
