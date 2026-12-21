"""Every kind of asset the inventory takes, what it is located by, and what login it needs.

The owner (2026-12-16): "i must be able to add any asset no matter, like firewall,
any". So every type here can be added -- by Add asset or by the Excel import --
and saved to the inventory. Only some have a reader that discovers them
(collectors.for_source: GitHub, PostgreSQL, SQL Server); the rest are kept as
inventory, and their configs or scans are uploaded as evidence, which the PQC
scanner judges as it judges any upload. A type with no fitting entry is added
as "Other ..." with its own name typed in.

One table drives the form (inventory.js), the template and reader (importer.py)
and the checks (api/inventory.py), so a type added here appears everywhere.

Field keys and where they are stored (InventoryAsset):
  url, branch, path, host, port, username        -> columns of the same name
  database                                       -> database_name
  type_label                                     -> type_label (what an "Other" asset is)
  vendor, model, version, protocol, region,
  account, tenant                                -> details_json
  secret                                         -> secret_enc (encrypted, never returned)
"""
from typing import Dict, List, Optional

# code, label, what a CBOM records for it, order
# The owner (2026-12-21) gave the list and its order: 14 categories, HSM / KMS / PKI and
# IoT / OT their own. Category labels follow this list (catalog.ensure_catalog renames rows).
CATEGORIES = [
    ("source_code", "Source Code", "Algorithms and keys used by the code", 1),
    ("application", "Application / API", "Protocols, certificates and crypto libraries users and partners reach", 2),
    ("database", "Database", "Protocols, certificates and keys of the server", 3),
    ("web", "Web / TLS Server", "Certificates and TLS settings it offers", 4),
    ("network", "Network & Security Device", "Protocols, ciphers, keys and certificates it uses", 5),
    ("crypto", "Key & Certificate Store", "Keys, certificates and algorithms it holds", 6),
    ("hsm_pki", "HSM / KMS / PKI Infrastructure", "Master keys, CA keys, certificates and the algorithms they sign with", 7),
    ("server", "Server / Operating System", "SSH, TLS and crypto libraries on the host", 8),
    ("endpoint", "Endpoint / Client Device", "Disk encryption, VPN client and remote access settings", 9),
    ("container", "Container / Orchestration", "TLS secrets, ingress and mesh settings, crypto in images", 10),
    ("storage", "Storage / Backup", "Encryption in transit and at rest", 11),
    ("cloud", "Cloud Account", "Managed keys, certificates and TLS policies", 12),
    ("iot", "IoT / OT / Embedded Devices", "Protocols, certificates and firmware crypto of the device", 13),
    ("other", "Other", "Whatever cryptography it uses", 14),
]

DETAIL_KEYS = ("vendor", "model", "version", "protocol", "region", "account", "tenant", "exposure", "migration")
COLUMN_KEYS = ("url", "branch", "path", "host", "port", "database", "username", "type_label")
ALL_KEYS = COLUMN_KEYS + DETAIL_KEYS

# Who can reach it decides how urgent its key exchange is. Asked of every asset with an address.
EXPOSURES = ("", "Internet-facing", "Internal only")

# Where the asset's move to post-quantum cryptography stands: the auditor says so, nothing infers it.
MIGRATIONS = ("Not started", "In progress", "Migrated")


def migration_word(text) -> Optional[str]:
    """What a person wrote for the migration status as one of MIGRATIONS; "" when empty, None when neither."""
    t = " ".join(str(text or "").strip().lower().replace("-", " ").replace("_", " ").split())
    if not t:
        return ""
    if t in ("not started", "none", "no", "pending", "to do", "todo", "planned", "not begun"):
        return "Not started"
    if t in ("in progress", "ongoing", "started", "partial", "partly", "underway", "in hand"):
        return "In progress"
    if t in ("migrated", "done", "complete", "completed", "yes", "pqc ready", "finished"):
        return "Migrated"
    return None


def exposure_word(text) -> Optional[str]:
    """What a person wrote for "Who can reach it" as one of EXPOSURES; None when it is neither."""
    t = str(text or "").strip().lower()
    if not t:
        return ""
    if t.startswith(("internet", "external", "public", "dmz", "outside")):
        return "Internet-facing"
    if t.startswith(("internal", "private", "intranet", "lan", "inside")):
        return "Internal only"
    return None

# What the PQC scanner calls each kind of asset (the report's "Asset Category").
_SCAN_CATEGORY = {"source_code": "Source Code", "database": "Database", "web": "Web / App", "application": "Web / App",
                  "server": "Server", "cloud": "Cloud", "crypto": "PKI / HSM", "hsm_pki": "PKI / HSM",
                  "container": "Container", "storage": "Storage", "endpoint": "Endpoint", "network": "Network Device",
                  "iot": "IoT / OT", "other": "Other"}
_SCAN_CATEGORY_OF = {"firewall": "Firewall", "waf": "Firewall", "vpn_gateway": "VPN", "load_balancer": "Load Balancer"}

# Login kinds: what the secret is, whether there is a user, whether the account
# must be a service account without MFA (discovery runs unattended).
LOGINS = {
    "token": {"user": None, "secret": "Access token", "mfa": False},
    "password": {"user": "User ID (service account)", "secret": "Password", "mfa": True},
    "ssh": {"user": "User ID (read-only)", "secret": "Password or SSH private key", "mfa": True},
    "api": {"user": None, "secret": "API key / token", "mfa": False},
    # Cloud API identities: keys and secrets of a machine identity, which no MFA prompt guards.
    "aws_key": {"user": "Access key ID", "secret": "Secret access key", "mfa": False},
    "azure_sp": {"user": "Client (application) ID", "secret": "Client secret", "mfa": False},
    "gcp_json": {"user": None, "secret": "Service-account JSON key", "mfa": False},
    "none": {"user": None, "secret": None, "mfa": False},
}


def F(key, label, required=False, placeholder=""):
    return {"key": key, "label": label, "required": required, "placeholder": placeholder}


def _repo(placeholder):
    return [F("url", "Repository URL", True, placeholder), F("branch", "Branch", False, "default"),
            F("path", "Folder (optional)", False, "whole repository, or e.g. services/payments")]


def _db(port, database="Database", db_ph=""):
    return [F("host", "Host", True, "db.example.local"), F("port", "Port", False, str(port or "")),
            F("database", database, False, db_ph)]


def _device(port_ph="22"):
    return [F("host", "Management IP / hostname", True, "10.0.0.1"), F("port", "Port", False, port_ph),
            F("protocol", "Access", False, "SSH / HTTPS API / SNMPv3"), F("vendor", "Vendor", False, ""),
            F("model", "Model", False, ""), F("version", "Firmware / OS version", False, ""),
            F("path", "Config path (optional)", False, "")]


def _host(port_ph, path_ph=""):
    return [F("host", "Host", True, "server.example.local"), F("port", "Port", False, port_ph),
            F("vendor", "Product / vendor", False, ""), F("version", "Version", False, ""),
            F("path", "Config path (optional)", False, path_ph)]


def _url(placeholder):
    return [F("url", "Address (URL)", True, placeholder), F("vendor", "Product / vendor", False, ""),
            F("version", "Version", False, "")]


def _other_label(example):
    return F("type_label", "What it is", True, example)


_READ_ONLY_ADMIN = "A read-only administrator account for this device, with MFA disabled for it."

# category, code, label, default port, login kind, fields, what login it needs
TYPES: List[tuple] = [
    # Source code
    ("source_code", "github", "GitHub", None, "token", _repo("https://github.com/team/payments-api"),
     "A read-only token: repository Contents and Metadata (read). None for a public repository."),
    ("source_code", "gitlab", "GitLab", None, "token", _repo("https://gitlab.example.com/team/payments-api"),
     "A personal or project access token with the read_repository scope. None for a public project."),
    ("source_code", "bitbucket", "Bitbucket", None, "token", _repo("https://bitbucket.org/team/payments-api"),
     "An access token (or app password) with Repositories: Read. None for a public repository."),
    ("source_code", "azure_devops", "Azure DevOps Repos", None, "token",
     _repo("https://dev.azure.com/org/project/_git/repo"),
     "A personal access token with Code (Read)."),
    ("source_code", "git", "Git (any server)", None, "ssh", _repo("https://git.example.local/team/repo.git"),
     "A read-only user: a password, a token or an SSH private key."),
    ("source_code", "svn", "SVN", None, "password",
     [F("url", "Repository URL", True, "https://svn.example.local/repo"),
      F("path", "Path in the repository (optional)", False, "trunk")],
     "A read-only SVN user."),
    ("source_code", "other_code", "Other code repository", None, "token",
     [_other_label("e.g. Gitea, Perforce")] + _repo("https://code.example.local/team/repo"),
     "A read-only login or token, if the repository needs one."),
    # Databases
    ("database", "postgresql", "PostgreSQL", 5432, "password", _db(5432, "Database", "postgres"),
     "A read-only login with the pg_monitor role, MFA disabled."),
    ("database", "mssql", "Microsoft SQL Server", 1433, "password", _db(1433, "Database", "master"),
     "A read-only login with VIEW SERVER STATE and VIEW ANY DEFINITION, MFA disabled."),
    ("database", "mysql", "MySQL", 3306, "password", _db(3306, "Database", "mysql"),
     "A read-only user that can read performance_schema and the server's TLS variables, MFA disabled."),
    ("database", "mariadb", "MariaDB", 3306, "password", _db(3306, "Database", "mysql"),
     "A read-only user that can read the server's TLS variables, MFA disabled."),
    ("database", "oracle", "Oracle Database", 1521, "password", _db(1521, "Service name / SID", "ORCLPDB1"),
     "A read-only user with SELECT_CATALOG_ROLE (network encryption and wallet settings), MFA disabled."),
    ("database", "mongodb", "MongoDB", 27017, "password", _db(27017, "Auth database", "admin"),
     "A user with the clusterMonitor role, MFA disabled."),
    ("database", "redis", "Redis", 6379, "password", _db(6379, "Database number", "0"),
     "An ACL user allowed CONFIG GET and INFO (or the server's password). Leave the user empty for "
     "password-only Redis."),
    ("database", "db2", "IBM Db2", 50000, "password", _db(50000, "Database", "SAMPLE"),
     "A read-only user with SYSMON authority, MFA disabled."),
    ("database", "cassandra", "Apache Cassandra", 9042, "password", _db(9042, "Keyspace", ""),
     "A read-only role, MFA disabled."),
    ("database", "elasticsearch", "Elasticsearch / OpenSearch", 9200, "password", _db(9200, "Index (optional)", ""),
     "A user with the monitor cluster privilege, MFA disabled."),
    ("database", "other_db", "Other database", None, "password",
     [_other_label("e.g. SAP HANA, Sybase, Teradata")] + _db(None),
     "A read-only login, MFA disabled."),
    # Web / TLS servers
    ("web", "web_server", "Web server (Nginx, Apache, IIS)", 443, "ssh", _host("443", "/etc/nginx/nginx.conf"),
     "An SSH (or RDP) login that can read the server's config. Optional: the TLS endpoint itself needs none."),
    ("web", "app_server", "Application server (Tomcat, WebLogic, JBoss)", 8443, "ssh",
     _host("8443", "conf/server.xml"), "A login that can read the server's config and keystore list."),
    ("web", "api_gateway", "API gateway", 443, "api", _host("443"),
     "An admin API key with read-only rights."),
    ("web", "mail_server", "Mail server", 25, "ssh", _host("25"),
     "A login that can read the mail server's TLS settings."),
    ("web", "other_web", "Other web / TLS service", 443, "ssh", [_other_label("e.g. FTPS server")] + _host("443"),
     "A read-only login, if it offers one."),
    # Network and security devices
    ("network", "firewall", "Firewall", 22, "ssh", _device(), _READ_ONLY_ADMIN),
    ("network", "router", "Router", 22, "ssh", _device(), _READ_ONLY_ADMIN),
    ("network", "switch", "Switch", 22, "ssh", _device(), _READ_ONLY_ADMIN),
    ("network", "load_balancer", "Load balancer", 22, "ssh", _device(), _READ_ONLY_ADMIN),
    ("network", "vpn_gateway", "VPN gateway", 22, "ssh", _device(), _READ_ONLY_ADMIN),
    ("network", "waf", "Web application firewall (WAF)", 22, "ssh", _device(), _READ_ONLY_ADMIN),
    ("network", "wireless_controller", "Wireless controller", 22, "ssh", _device(), _READ_ONLY_ADMIN),
    ("network", "other_network", "Other network device", 22, "ssh", [_other_label("e.g. SD-WAN edge")] + _device(),
     _READ_ONLY_ADMIN),
    # HSM / KMS / PKI infrastructure
    ("hsm_pki", "hsm", "Hardware security module (HSM)", None, "password",
     [F("host", "Host", True, "hsm.example.local"), F("port", "Port", False, ""),
      F("vendor", "Vendor", False, "e.g. Thales, Entrust, Utimaco"), F("model", "Model", False, ""),
      F("version", "Firmware version", False, "")],
     "An auditor or read-only role on the HSM, MFA disabled for it."),
    ("hsm_pki", "kms", "Key management system (KMS)", 443, "api",
     [F("url", "Endpoint URL", True, "https://kms.example.local"), F("vendor", "Product / vendor", False, ""),
      F("version", "Version", False, "")],
     "API credentials that can only list and describe keys."),
    ("hsm_pki", "pki_ca", "Certificate authority / PKI", None, "password",
     [F("host", "Host", True, "ca.example.local"), F("port", "Port", False, ""),
      F("vendor", "Product", False, "e.g. AD CS, EJBCA"), F("version", "Version", False, "")],
     "A read-only (auditor) login on the CA, MFA disabled."),
    ("hsm_pki", "aws_kms", "AWS KMS / CloudHSM", None, "aws_key",
     [F("account", "Account ID", True, "123456789012"), F("region", "Region(s)", False, "e.g. ap-south-1")],
     "An IAM user or role allowed kms:ListKeys and kms:DescribeKey (for example the SecurityAudit managed policy). "
     "User ID = access key ID, password = secret access key. CloudHSM clusters: add the HSM's IP as an HSM."),
    ("hsm_pki", "azure_key_vault", "Azure Key Vault / Managed HSM", None, "azure_sp",
     [F("account", "Subscription ID", True, ""), F("tenant", "Tenant ID", True, "")],
     "A service principal with Reader and Key Vault Reader. User ID = client ID, password = client secret."),
    ("hsm_pki", "gcp_kms", "Google Cloud KMS / Cloud HSM", None, "gcp_json",
     [F("account", "Project ID", True, ""), F("region", "Region(s)", False, "")],
     "A service account with Cloud KMS Viewer: paste its JSON key."),
    ("hsm_pki", "other_hsm_pki", "Other HSM / KMS / PKI", None, "password",
     [_other_label("e.g. Thales CipherTrust, Entrust nShield, payment HSM"), F("host", "Host", False, ""),
      F("url", "Address", False, ""), F("vendor", "Vendor", False, ""), F("model", "Model", False, ""),
      F("version", "Firmware / version", False, "")],
     "A read-only (auditor) login, if it offers one."),
    # Key and certificate stores
    ("crypto", "secrets_vault", "Secrets vault", 8200, "api",
     [F("url", "Address", True, "https://vault.example.local:8200"), F("vendor", "Product", False, "e.g. HashiCorp Vault, CyberArk"),
      F("version", "Version", False, "")],
     "A token with a read-only policy on the mounts to inventory."),
    ("crypto", "other_crypto", "Other key / certificate store", None, "password",
     [_other_label("e.g. Java keystore server"), F("host", "Host", False, ""), F("url", "Address", False, ""),
      F("vendor", "Product / vendor", False, "")],
     "A read-only login, if it offers one."),
    # Servers and operating systems
    ("server", "linux_server", "Linux / Unix server", 22, "ssh",
     [F("host", "Host", True, "app01.example.local"), F("port", "SSH port", False, "22"),
      F("version", "OS and version", False, "e.g. RHEL 9.4"), F("path", "Config path (optional)", False, "/etc/ssh/sshd_config")],
     "A non-root SSH user that can read /etc/ssh, /etc/ssl and the crypto policy, MFA disabled."),
    ("server", "windows_server", "Windows server", 5985, "password",
     [F("host", "Host", True, "win01.example.local"), F("port", "WinRM port", False, "5985"),
      F("version", "Windows version", False, "e.g. Windows Server 2022")],
     "A user in Remote Management Users that can read the SCHANNEL registry keys, MFA disabled."),
    ("server", "mainframe", "Mainframe", None, "password",
     [F("host", "Host", True, ""), F("port", "Port", False, ""), F("vendor", "System", False, "e.g. IBM z/OS"),
      F("version", "Version", False, "")],
     "A read-only user ID, MFA disabled."),
    ("server", "hypervisor", "Virtualisation host (ESXi, Hyper-V)", 443, "password",
     [F("host", "Host", True, ""), F("port", "Port", False, "443"), F("vendor", "Product", False, ""),
      F("version", "Version", False, "")],
     "A read-only role, MFA disabled."),
    ("server", "other_server", "Other server", 22, "ssh",
     [_other_label("e.g. AIX, mainframe LPAR"), F("host", "Host", True, ""), F("port", "Port", False, ""),
      F("version", "OS and version", False, ""), F("path", "Config path (optional)", False, "")],
     "A read-only login, MFA disabled."),
    # Cloud accounts
    ("cloud", "aws", "Amazon Web Services (AWS)", None, "aws_key",
     [F("account", "Account ID", True, "123456789012"), F("region", "Region(s)", False, "e.g. ap-south-1")],
     "An IAM user or role with read-only access to KMS, ACM and load balancer TLS policies (for example the "
     "SecurityAudit managed policy). User ID = access key ID, password = secret access key."),
    ("cloud", "azure", "Microsoft Azure", None, "azure_sp",
     [F("account", "Subscription ID", True, ""), F("tenant", "Tenant ID", True, "")],
     "A service principal with the Reader role (and Key Vault Reader for vault keys). User ID = client ID, "
     "password = client secret."),
    ("cloud", "gcp", "Google Cloud (GCP)", None, "gcp_json",
     [F("account", "Project ID", True, ""), F("region", "Region(s)", False, "")],
     "A service account with the Viewer role (or Cloud KMS Viewer for keys): paste its JSON key."),
    ("cloud", "private_cloud", "Private cloud (OpenStack, VMware)", 443, "password",
     [F("url", "API / console address", True, "https://vcenter.example.local"), F("vendor", "Platform", False,
                                                                                "e.g. VMware vSphere, OpenStack"),
      F("version", "Version", False, "")],
     "None for the network test. A read-only user is recorded for later readers."),
    ("cloud", "hybrid_cloud", "Hybrid cloud (on-premises + cloud)", None, "none",
     [_other_label("e.g. Azure Arc, AWS Outposts, Anthos"), F("account", "Account / subscription ID", False, ""),
      F("url", "Address (optional)", False, ""), F("region", "Region(s)", False, "")],
     "No login. Add each cloud account and each on-premises server as its own asset; this row groups them."),
    ("cloud", "on_premises", "On-premises data centre", None, "none",
     [_other_label("e.g. Mumbai DC, DR site"), F("host", "Gateway / perimeter address (optional)", False, ""),
      F("vendor", "Operator", False, "")],
     "No login. Add its servers, devices and databases as their own assets; a gateway address is read from the network."),
    ("cloud", "other_cloud", "Other cloud", None, "password",
     [_other_label("e.g. Oracle Cloud, private cloud"), F("account", "Account / tenancy ID", False, ""),
      F("region", "Region(s)", False, "")],
     "Read-only API credentials."),
    # Applications and digital channels
    ("application", "microservice", "Microservice", 443, "ssh", _host("443"),
     "None for the network test. An SSH login to its host adds configuration files, keys and libraries."),
    ("application", "crypto_library", "SDK / crypto library", None, "none",
     [F("vendor", "Library", True, "e.g. OpenSSL, BoringSSL, Bouncy Castle, Java JCA"),
      F("version", "Version", False, "e.g. 3.0.13"), F("url", "Where it is used (repository or app)", False, ""),
      F("path", "Path (optional)", False, "")],
     "No login. Recorded as inventory; upload the code or a CBOM that uses it, or add its repository."),
    ("application", "web_app", "Web application / portal", 443, "none", _url("https://netbanking.example.com"),
     "No login: what its address offers is read from the network."),
    ("application", "api", "API / web service", 443, "none", _url("https://api.example.com"),
     "No login: what its address offers is read from the network."),
    ("application", "mobile_backend", "Mobile app backend", 443, "none", _url("https://mobile-api.example.com"),
     "No login: what its address offers is read from the network."),
    ("application", "payment_system", "Payment system (UPI, card, SWIFT, ATM switch)", 443, "ssh", _host("443"),
     "None for the network test. An SSH login to its server adds configuration files, keys and libraries."),
    ("application", "middleware", "Middleware / message broker (Kafka, MQ, ESB)", 9093, "ssh",
     _host("9093", "/opt/kafka/config/server.properties"),
     "None for the network test. An SSH login to its server adds configuration files, keys and libraries."),
    ("application", "directory", "Directory / identity (Active Directory, LDAP, SSO)", 636, "ssh", _host("636"),
     "None for the network test. An SSH login to its server adds configuration files, keys and libraries."),
    ("application", "cicd", "CI/CD server (Jenkins, GitLab CI, Azure Pipelines)", 443, "ssh", _host("443"),
     "None for the network test. An SSH login to its server adds configuration files, keys and libraries."),
    ("application", "saas", "SaaS / third-party service", 443, "none", _url("https://service.example.com"),
     "No login: what the provider's address offers is read from the network."),
    ("application", "external_link", "External connection (partner, third party)", 443, "none",
     [F("host", "Partner's address", True, "sftp.partner.example"), F("port", "Port", False, "443"),
      F("protocol", "How it is connected", False, "VPN / SFTP / API / leased line"), F("vendor", "Partner", False, "")],
     "No login: what the connection offers (TLS, SSH or IPSec) is read from the network."),
    ("application", "other_app", "Other application", 443, "ssh", [_other_label("e.g. core banking, HRMS")] + _host("443"),
     "None for the network test. An SSH login to its server adds configuration files, keys and libraries."),
    # Containers
    ("container", "kubernetes", "Kubernetes / OpenShift cluster", 6443, "api",
     [F("url", "API server URL", True, "https://k8s.example.local:6443"), F("path", "Namespace (optional)", False, "all"),
      F("version", "Version", False, "")],
     "A service-account token with the built-in view role (plus list on cert-manager certificates and webhook "
     "configurations). Secrets are not read. Without a token, the API server's own TLS is read."),
    ("container", "managed_kubernetes", "Managed Kubernetes (EKS, AKS, GKE)", 443, "api",
     [F("url", "API server URL", True, "https://ABC123.gr7.ap-south-1.eks.amazonaws.com"),
      F("path", "Namespace (optional)", False, "all"), F("version", "Version", False, "")],
     "A service-account token with the built-in view role. Secrets are not read. Without a token, the API "
     "server's own TLS is read."),
    ("container", "service_mesh", "Service mesh (Istio, Linkerd)", 15012, "ssh", _host("15012"),
     "None for the network test (the control plane's TLS). An SSH login to a node adds its mesh configuration."),
    ("container", "container_image", "Container image", 443, "password",
     [F("url", "Registry URL", True, "https://registry.example.local"),
      F("path", "Image", True, "payments/api:1.4"), F("vendor", "Product", False, "")],
     "A read-only (pull) user, or none for a public image. A saved image (docker save) can be uploaded instead."),
    ("container", "container_registry", "Container registry (Harbor, Docker Registry)", 443, "password",
     [F("url", "Registry URL", True, "https://registry.example.local"),
      F("path", "Image(s) to read (optional)", False, "payments/api:latest"), F("vendor", "Product", False, "")],
     "A read-only (pull) user, or none for a public registry."),
    ("container", "other_container", "Other container platform", 443, "ssh",
     [_other_label("e.g. Docker Swarm, Nomad")] + _host("443"),
     "None for the network test. An SSH login to the host adds configuration files, keys and libraries."),
    # Storage
    ("storage", "nas", "NAS / file storage", 443, "ssh", _device("443"), _READ_ONLY_ADMIN),
    ("storage", "san", "SAN / disk array", 443, "ssh", _device("443"), _READ_ONLY_ADMIN),
    ("storage", "object_storage", "Object storage (S3, MinIO)", 443, "none", _url("https://s3.example.local:9000"),
     "No login: what its address offers is read from the network."),
    ("storage", "backup", "Backup system", 443, "ssh", _device("443"), _READ_ONLY_ADMIN),
    ("storage", "other_storage", "Other storage", 443, "ssh", [_other_label("e.g. tape library")] + _device("443"),
     _READ_ONLY_ADMIN),
    # Endpoints
    ("endpoint", "laptop", "Laptop / desktop", 22, "ssh",
     [F("host", "Host", True, "lt-0421.example.local"), F("port", "SSH port", False, "22"),
      F("version", "OS and version", False, "e.g. Ubuntu 24.04, macOS 15")],
     "A non-root SSH user that can read /etc/ssh and /etc/ssl, MFA disabled. A Windows laptop: add it as a Windows server."),
    ("endpoint", "mobile_device", "Mobile device (Android, iOS)", None, "none",
     [F("vendor", "Platform", True, "e.g. Android 15, iOS 18"), F("model", "Model / fleet", False, ""),
      F("version", "MDM / app version", False, "")],
     "No login. Recorded as inventory; upload its MDM or app TLS configuration as evidence."),
    ("endpoint", "vpn_client", "VPN client", 443, "none",
     [F("host", "VPN gateway it connects to", True, "vpn.example.com"), F("port", "Port", False, "443"),
      F("vendor", "Client", False, "e.g. GlobalProtect, AnyConnect, WireGuard"), F("version", "Version", False, "")],
     "No login: what the gateway offers the client (TLS, IKE) is read from the network."),
    ("endpoint", "other_endpoint", "Other endpoint (ATM, POS, kiosk)", 443, "ssh",
     [_other_label("e.g. ATM, POS terminal, kiosk")] + _host("443"),
     "None for the network test. An SSH login adds configuration files, keys and libraries."),
    # IoT / OT / embedded
    ("iot", "iot_device", "IoT device (camera, sensor, smart device)", 443, "ssh", _device("443"),
     "None for the network test. An SSH or admin login adds its configuration."),
    ("iot", "ot_scada", "OT / SCADA / PLC", 4840, "password", _device("4840"),
     "None for the network test (OPC UA, TLS, SSH). A read-only engineering login, MFA disabled."),
    ("iot", "embedded_firmware", "Embedded device / firmware", 443, "ssh", _device("443"),
     "None for the network test. An SSH login, or an uploaded firmware configuration, adds more."),
    ("iot", "other_iot", "Other IoT / OT device", 443, "ssh", [_other_label("e.g. smart meter, BMS controller")] + _device("443"),
     "None for the network test. A read-only login, if it offers one."),
    # Anything else
    ("other", "other", "Any other asset", None, "password",
     [_other_label("e.g. SCADA gateway, payment terminal, IoT hub"), F("host", "Host", False, ""),
      F("port", "Port", False, ""), F("url", "Address / URL", False, ""), F("vendor", "Vendor", False, ""),
      F("model", "Model", False, ""), F("version", "Version", False, ""), F("path", "Path (optional)", False, "")],
     "Whatever read-only login it offers, if any."),
]

# Asked of everything that has an address: it decides how urgent the key exchange is.
_EXPOSURE = {"key": "exposure", "label": "Who can reach it", "required": False, "placeholder": "", "options": list(EXPOSURES)}
# Asked of every asset: set by the auditor, carried into the CBOM and the readiness table.
_MIGRATION = {"key": "migration", "label": "PQC migration status", "required": False, "placeholder": "",
              "options": list(MIGRATIONS)}
_NO_EXPOSURE = ("source_code", "cloud")
_ADDRESSLESS = ("crypto_library", "mobile_device", "hybrid_cloud", "aws_kms", "azure_key_vault", "gcp_kms")
TYPES = [(_c, _code, _label, _port, _login,
          _fields + ([] if _c in _NO_EXPOSURE or _code in _ADDRESSLESS else [_EXPOSURE]) + [_MIGRATION], _need)
         for _c, _code, _label, _port, _login, _fields, _need in TYPES]

_BY_CODE: Dict[str, dict] = {}
for _cat, _code, _label, _port, _login, _fields, _need in TYPES:
    _BY_CODE[_code] = {"category": _cat, "code": _code, "label": _label, "default_port": _port,
                       "login": _login, "fields": _fields, "need": _need}


def spec(code: str) -> Optional[dict]:
    return _BY_CODE.get((code or "").strip().lower())


def scan_category(code: str) -> str:
    """The asset's category in the PQC scanner's and the report's words."""
    s = spec(code)
    return _SCAN_CATEGORY_OF.get(code) or _SCAN_CATEGORY.get(s["category"] if s else "other", "Other")


def has_reader(code: str) -> bool:
    from src.backend.inventory.collectors import for_source
    return for_source(code) is not None


def reads_network(code: str) -> bool:
    """Whether its address is read from the network without a login (collectors/network.py)."""
    from src.backend.inventory.collectors import LOGIN_ONLY
    return has_reader(code) and code not in LOGIN_ONLY


def login_reads(code: str) -> bool:
    """Whether a login, when given, reads more than the network shows."""
    from src.backend.inventory.collectors import has_login_reader
    return has_login_reader(code)


def login(code: str) -> dict:
    s = spec(code)
    return LOGINS.get(s["login"] if s else "password", LOGINS["password"])


def needs_mfa_tick(code: str, has_secret: bool) -> bool:
    """A stored login an unattended reader would use must be a service account without MFA.

    Only when a credential is stored at all: without one, the asset is read from the
    network, and no account signs in.
    """
    return bool(login(code)["mfa"] and has_secret)


def public_spec(code: str) -> dict:
    """What the page needs to draw a type's form."""
    s = spec(code) or {}
    lg = login(code)
    return {"fields": s.get("fields", []), "need": s.get("need", ""), "login": s.get("login", "password"),
            "user_label": lg["user"], "secret_label": lg["secret"], "mfa": lg["mfa"],
            "reader": has_reader(code), "network": reads_network(code), "login_reads": login_reads(code)}


def location(code: str, url=None, branch=None, path=None, host=None, port=None, database=None,
             type_label=None, details: Optional[dict] = None) -> str:
    """One line saying where an asset is: shown in lists, never containing a secret."""
    import re
    details = details or {}
    if url:
        out = re.sub(r"^https?://", "", url)
        if code in ("github", "gitlab", "bitbucket", "azure_devops", "git", "other_code") or branch:
            out += f" · {branch or 'default branch'}"
    elif host:
        out = f"{host}:{port}" if port else host
        if database:
            out += f"/{database}"
    elif details.get("account"):
        out = f"account {details['account']}" + (f" · {details['region']}" if details.get("region") else "")
    else:
        out = type_label or ""
    if path:
        out += f" · {path}"
    return out
